"""Deterministic municipal dispatch tools exposed to Gemini function calling."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Awaitable, Callable

import httpx

from app.config import Settings
from app.db import ALLOWED_HAZARD_TYPES, VALID_INCIDENT_RE, DispatchDB
from app.security import validate_e164, validate_outbound_phone

_VALID_TWILIO_SMS_SID_RE = re.compile(r"^(?:SM|MM)[0-9a-fA-F]{32}$", re.ASCII)


def _require_scalar_str(val: Any, default: str = "", max_len: int = 300) -> str | None:
    """Reject non-scalar container values and unpaired UTF-8 surrogates before execution/persistence."""
    if isinstance(val, (dict, list, set, tuple)):
        return None
    if val is None:
        return default
    out = str(val).strip()[:max_len] or default
    try:
        out.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return out

logger = logging.getLogger(__name__)

TOOL_DECLARATIONS: list[dict[str, Any]] = [
    {
        "name": "lookup_sector_outages",
        "description": "Look up active utility outages, emergency incidents, and nearby field units in a street location or municipal sector.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "location": {
                    "type": "STRING",
                    "description": "Street address, intersection, or sector name reported by caller.",
                }
            },
            "required": ["location"],
        },
    },
    {
        "name": "create_or_merge_incident",
        "description": "Create a new emergency incident or merge caller's report into an existing matching outage cluster in the same sector.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "location": {"type": "STRING", "description": "Address or sector of the emergency."},
                "hazard_type": {
                    "type": "STRING",
                    "description": "Normalized hazard type: downed_power_line, gas_leak, transformer_fire, water_main_break, or medical_hazard.",
                },
                "severity": {
                    "type": "STRING",
                    "description": "CRITICAL, HIGH, MEDIUM, or LOW.",
                },
                "details": {"type": "STRING", "description": "Concise summary of caller observation."},
                "injuries_reported": {
                    "type": "BOOLEAN",
                    "description": "True if any injuries, trapped persons, or active flames/sparking threaten life.",
                },
            },
            "required": ["location", "hazard_type", "severity", "details"],
        },
    },
    {
        "name": "dispatch_nearest_unit",
        "description": "Assign the nearest available municipal crew or EMS unit to an incident and compute ETA in minutes.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "incident_id": {"type": "STRING", "description": "Target incident ID like INC-1041."},
                "unit_type": {
                    "type": "STRING",
                    "description": "One of: electrical, gas, water, medical, clearance.",
                },
            },
            "required": ["incident_id", "unit_type"],
        },
    },
    {
        "name": "send_caller_sms_receipt",
        "description": "Send or record an SMS ticket confirmation receipt with the incident ID and crew ETA to the caller.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "incident_id": {"type": "STRING", "description": "Incident ticket ID."},
            },
            "required": ["incident_id"],
        },
    },
    {
        "name": "escalate_to_supervisor",
        "description": "Escalate life-safety emergencies or direct supervisor requests and prepare live human handoff.",
        "parameters": {
            "type": "OBJECT",
            "properties": {
                "incident_id": {"type": "STRING", "description": "Incident ID (or GENERAL)."},
                "reason": {"type": "STRING", "description": "Reason for human supervisor transfer."},
            },
            "required": ["incident_id", "reason"],
        },
    },
]


class ToolExecutor:
    """Executes Gemini function calls against SQLite state and Twilio REST SMS when configured."""

    def __init__(
        self,
        db: DispatchDB,
        settings: Settings,
        http_client: httpx.AsyncClient,
        on_state_change: Callable[[dict[str, Any]], Awaitable[None]] | None = None,
        is_simulator: bool = False,
    ) -> None:
        self.db = db
        self.settings = settings
        self.http_client = http_client
        self.on_state_change = on_state_change
        self.is_simulator = is_simulator

    async def execute(
        self,
        name: str,
        args: dict[str, Any],
        default_caller_phone: str,
        call_sid: str = "",
        *,
        board_generation: int | None = None,
        caller_attested: bool = False,
    ) -> dict[str, Any]:
        """Run a named dispatch tool and return structured JSON result."""
        bound_caller = default_caller_phone
        if name == "lookup_sector_outages":
            loc = _require_scalar_str(args.get("location"), "")
            if loc is None:
                return {"ok": False, "error": "Invalid container argument"}
            result = await asyncio.to_thread(
                self.db.lookup_sector_outages,
                loc,
                is_simulator=self.is_simulator,
                caller_phone=bound_caller,
            )
        elif name == "create_or_merge_incident":
            loc = _require_scalar_str(args.get("location"), "Unspecified location")
            haz = _require_scalar_str(args.get("hazard_type"), "utility_hazard", 64)
            sev = _require_scalar_str(args.get("severity"), "HIGH", 16)
            det = _require_scalar_str(args.get("details"), "Reported by caller.", 600)
            if None in (loc, haz, sev, det):
                return {"ok": False, "error": "Invalid container argument"}
            norm_haz = haz.strip().lower().replace(" ", "_")
            if norm_haz not in ALLOWED_HAZARD_TYPES:
                norm_haz = "utility_hazard"
            raw_inj = args.get("injuries_reported", False)
            if not isinstance(raw_inj, bool):
                return {"ok": False, "error": "Invalid injuries_reported argument"}
            result = await asyncio.to_thread(
                self.db.create_or_merge_incident,
                caller_phone=bound_caller,
                location=loc,
                hazard_type=norm_haz,
                severity=sev,
                details=det,
                injuries_reported=raw_inj,
                is_simulator=self.is_simulator,
                expected_board_generation=board_generation,
            )
        elif name == "dispatch_nearest_unit":
            inc_id = _require_scalar_str(args.get("incident_id"), "", 32)
            u_type = _require_scalar_str(args.get("unit_type"), "", 32)
            if inc_id is None or u_type is None:
                return {"ok": False, "error": "Invalid container argument"}
            if not VALID_INCIDENT_RE.fullmatch(inc_id):
                return {"ok": False, "error": "Unknown or invalid incident_id"}
            result = await asyncio.to_thread(
                self.db.dispatch_nearest_unit,
                incident_id=inc_id,
                unit_type=u_type,
                is_simulator=self.is_simulator,
                caller_phone=bound_caller,
                expected_board_generation=board_generation,
            )
        elif name == "send_caller_sms_receipt":
            inc_id = _require_scalar_str(args.get("incident_id"), "", 32)
            if inc_id is None:
                return {"ok": False, "error": "Invalid container argument"}
            result = await self._send_sms(
                incident_id=inc_id,
                phone_number=bound_caller,
                call_sid=call_sid,
                board_generation=board_generation,
                caller_attested=caller_attested,
            )
        elif name == "escalate_to_supervisor":
            inc_id = _require_scalar_str(args.get("incident_id"), "GENERAL", 32)
            reason = _require_scalar_str(args.get("reason"), "Supervisor requested", 240)
            if inc_id is None or reason is None:
                return {"ok": False, "error": "Invalid container argument"}
            if inc_id != "GENERAL" and not VALID_INCIDENT_RE.fullmatch(inc_id):
                return {"ok": False, "error": "Unknown or invalid incident_id", "trigger_handoff": False}
            result = await asyncio.to_thread(
                self.db.escalate_incident,
                incident_id=inc_id,
                reason=reason,
                is_simulator=self.is_simulator,
                caller_phone=None if inc_id == "GENERAL" else bound_caller,
                expected_board_generation=board_generation,
            )
            handoff_eligible = (
                bool(result.get("ok"))
                and not self.is_simulator
                and bool(self.settings.supervisor_phone_number)
                and validate_e164(self.settings.supervisor_phone_number)
            )
            # Capacity and the decision are committed together when the session ends.
            result["trigger_handoff"] = handoff_eligible
            if bool(result.get("ok")) and not handoff_eligible:
                result["handoff_eligible"] = False
        else:
            result = {"ok": False, "error": f"Unknown tool: {name}"}

        if self.on_state_change is not None:
            await self.on_state_change({"tool": name})
        return result

    async def _send_sms(
        self,
        incident_id: str,
        phone_number: str,
        call_sid: str = "",
        *,
        board_generation: int | None = None,
        caller_attested: bool = False,
    ) -> dict[str, Any]:
        if not VALID_INCIDENT_RE.fullmatch(incident_id):
            return {"ok": False, "error": "Unknown or invalid incident_id"}
        inc = await asyncio.to_thread(
            self.db.get_incident,
            incident_id,
            is_simulator=self.is_simulator,
            expected_board_generation=board_generation,
        )
        if not inc:
            return {"ok": False, "error": "Unknown or invalid incident_id"}
        owns = await asyncio.to_thread(
            self.db.incident_belongs_to_caller,
            incident_id,
            phone_number,
            is_simulator=self.is_simulator,
            allow_reporter=True,
        )
        if not owns:
            return {"ok": False, "error": "Incident does not belong to this caller"}
        effective_call_sid = call_sid or f"CALL-{phone_number}"
        previous = await asyncio.to_thread(
            self.db.sms_outcome,
            effective_call_sid,
            incident_id,
            expected_board_generation=board_generation,
        )
        if previous is not None:
            return previous
        if not self.is_simulator and self.settings.max_daily_live_sms <= 0:
            return {"ok": False, "error": "Live SMS is disabled for this demo.", "delivery_mode": "DISABLED"}
        unit_label = inc.get("assigned_unit_id") or "pending assignment"
        template_msg = (
            f"DispatchZero Demo Ticket {incident_id} ({inc['sector']} / {inc['status']}, unit {unit_label}). "
            f"Simulated triage confirmation — for real emergencies call 911."
        )

        delivery_mode = "SIMULATED"
        twilio_sid: str | None = None
        can_attempt_live = (
            not self.is_simulator
            and self.settings.twilio_rest_configured
            and not phone_number.startswith("SIM-")
            and not phone_number.startswith("ANON-")
            and not phone_number.startswith("UNVERIFIED-")
        )
        if can_attempt_live:
            if not caller_attested or not call_sid:
                return {
                    "ok": False,
                    "error": "Live SMS requires verified voice caller ID or operator outbound confirmation.",
                }
            if not validate_outbound_phone(phone_number):
                return {"ok": False, "error": "Live SMS supports non-premium US/CA (+1) geographic numbers only"}
            if not await asyncio.to_thread(self.db.has_sms_opt_in, phone_number, effective_call_sid):
                return {
                    "ok": False,
                    "error": "Live SMS requires recorded recipient opt-in for this call (press 2 on the call or confirm consent on outbound dial).",
                }
            ok_slot, slot_info = await asyncio.to_thread(
                self.db.reserve_live_sms_slot,
                effective_call_sid,
                incident_id,
                phone_number,
                self.settings.max_daily_live_sms,
                self.settings.sms_dest_cooldown_sec,
                caller_phone=phone_number,
                is_simulator=self.is_simulator,
                expected_board_generation=board_generation,
                caller_attested=caller_attested,
            )
            if not ok_slot:
                if slot_info == "duplicate_call_incident":
                    prior = await asyncio.to_thread(self.db.sms_outcome, effective_call_sid, incident_id,
                                                    expected_board_generation=board_generation)
                    if prior is not None:
                        return prior
                return {"ok": False, "error": f"Live SMS rate limit or duplicate guard blocked ({slot_info})"}
            url = (
                f"https://api.twilio.com/2010-04-01/Accounts/"
                f"{self.settings.twilio_account_sid}/Messages.json"
            )
            try:
                async with asyncio.timeout(8):
                    resp = await self.http_client.post(
                        url,
                        data={
                            "To": phone_number,
                            "From": self.settings.twilio_phone_number,
                            "Body": template_msg[:320],
                        },
                        auth=(self.settings.twilio_account_sid, self.settings.twilio_auth_token),
                        timeout=8.0,
                    )
                if resp.status_code in (200, 201):
                    delivery_mode = "QUEUED_TWILIO"
                    try:
                        body = resp.json()
                    except Exception:
                        body = None
                    raw_sid = body.get("sid") if isinstance(body, dict) else None
                    if isinstance(raw_sid, str):
                        cand_sid = raw_sid.strip()
                        if _VALID_TWILIO_SMS_SID_RE.fullmatch(cand_sid):
                            twilio_sid = cand_sid
                else:
                    if resp.status_code in (400, 401, 403, 404, 422):
                        await asyncio.to_thread(self.db.release_live_sms_slot, slot_info)
                    delivery_mode = f"FAILED_HTTP_{resp.status_code}"
            except asyncio.CancelledError:
                await asyncio.shield(
                    asyncio.to_thread(
                        self.db.record_sms_receipt,
                        incident_id=incident_id,
                        phone_number=phone_number,
                        message=template_msg[:320],
                        delivery_mode="UNKNOWN_CANCELLED",
                        twilio_sid=None,
                        call_sid=effective_call_sid,
                        expected_board_generation=board_generation,
                        keep_audit_on_stale=True,
                    )
                )
                raise
            except Exception as exc:
                logger.warning("Twilio SMS outcome unknown (%s)", type(exc).__name__)
                delivery_mode = "UNKNOWN_TRANSPORT"

        return await asyncio.to_thread(
            self.db.record_sms_receipt,
            incident_id=incident_id,
            phone_number=phone_number,
            message=template_msg[:320],
            delivery_mode=delivery_mode,
            twilio_sid=twilio_sid,
            call_sid=effective_call_sid,
            expected_board_generation=board_generation,
            keep_audit_on_stale=can_attempt_live,
        )
