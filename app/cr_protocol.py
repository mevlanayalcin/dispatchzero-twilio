"""Twilio ConversationRelay WebSocket session state machine for DispatchZero."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Protocol

from fastapi import WebSocket

from app.voice_copy import MESSAGES, ticket_status
from app.config import LanguageProfile, Settings
from app.db import VALID_INCIDENT_RE, VALID_UNIT_TYPES, DispatchDB
from app.security import (
    hash_token,
    mask_call_sid,
    mask_phone,
    validate_call_sid,
    validate_e164,
    validate_outbound_phone,
    verify_ws_setup_token,
)
from app.tools import TOOL_DECLARATIONS, ToolExecutor

_ANON_VALUES = frozenset({"", "anonymous", "private", "restricted", "unknown", "unavailable"})


def _normalize_caller_phone(raw_phone: str, call_sid: str, *, allow_unverified_e164: bool = True) -> str:
    """Assign collision-resistant call-scoped identity to anonymous or unattested callers."""
    cleaned = (raw_phone or "").strip()
    sid_clean = call_sid.strip() if isinstance(call_sid, str) else ""
    if cleaned.lower() in _ANON_VALUES or not validate_e164(cleaned):
        if validate_call_sid(sid_clean):
            return f"ANON-{sid_clean}"
        digest = (
            hashlib.sha256(sid_clean.encode("utf-8", errors="ignore")).hexdigest()[:24].upper()
            if sid_clean
            else secrets.token_hex(8).upper()
        )
        return f"ANON-{digest}"
    if not allow_unverified_e164:
        ident = (
            sid_clean
            if validate_call_sid(sid_clean)
            else (
                hashlib.sha256(sid_clean.encode("utf-8", errors="ignore")).hexdigest()[:24].upper()
                if sid_clean
                else secrets.token_hex(8).upper()
            )
        )
        return f"UNVERIFIED-{ident}"
    return cleaned


def _verified_spoken_prefix(full_text: str, claimed_utterance: str) -> str | None:
    """Verify claimed interrupt text against server-emitted speech without accepting arbitrary client strings."""
    if not full_text or not claimed_utterance:
        return None
    emitted = " ".join(full_text.split())
    claim = " ".join(claimed_utterance.split())
    prefix = emitted[:len(claim)]
    if not claim or prefix.lower() != claim.lower():
        return None
    return prefix


logger = logging.getLogger(__name__)

_DZ_TOOL_HUD_SCHEMA: dict[str, str] = {
    "ok": "bool",
    "action": "str:64",
    "incident_id": "str:32",
    "sector": "str:64",
    "hazard_type": "str:64",
    "severity": "str:32",
    "report_count": "int",
    "status": "str:32",
    "unit_id": "str:32",
    "callsign": "str:80",
    "unit_type": "str:32",
    "eta_minutes": "int",
    "already_dispatched": "bool",
    "sms_status": "str:32",
    "trigger_handoff": "bool",
    "error_code": "str:64",
}


def _is_utf8_encodable(val: str) -> bool:
    try:
        val.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False


def _safe_scalar_str(val: Any, max_len: int = 160) -> str:
    """Convert scalar values to UTF-8-safe bounded strings without stringifying container objects."""
    if isinstance(val, bool) or isinstance(val, (str, int)):
        out = str(val)[:max_len]
        return out if _is_utf8_encodable(out) else ""
    if isinstance(val, float) and math.isfinite(val):
        return str(val)[:max_len]
    return ""


def _safe_optional_float(val: Any) -> float | None:
    """Convert numeric values safely to finite float or None."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        fval = float(val)
    except (OverflowError, ValueError, TypeError):
        return None
    return round(fval, 1) if math.isfinite(fval) else None


def _sanitize_tool_hud_result(res: dict[str, Any]) -> dict[str, Any]:
    """Allowlist only safe field-typed scalar operational fields for public HUD telemetry."""
    if not isinstance(res, dict):
        return {}
    safe: dict[str, Any] = {}
    for k, spec in _DZ_TOOL_HUD_SCHEMA.items():
        if k not in res:
            continue
        v = res[k]
        if k == "unit_type" and (not isinstance(v, str) or v not in VALID_UNIT_TYPES):
            continue
        if spec == "bool":
            if isinstance(v, bool):
                safe[k] = v
        elif spec == "int":
            if isinstance(v, int) and not isinstance(v, bool):
                safe[k] = v
        elif spec.startswith("str:"):
            max_len = int(spec.split(":", 1)[1])
            if isinstance(v, str) and _is_utf8_encodable(v):
                safe[k] = v[:max_len]
    return safe


def _sanitize_cr_event_payload(msg: dict[str, Any]) -> dict[str, str]:
    """Allowlist only non-sensitive scalar ConversationRelay diagnostic fields for HUD telemetry."""
    return {
        "type": _safe_scalar_str(msg.get("type"), 32),
        "code": _safe_scalar_str(msg.get("code"), 64),
        "description": _safe_scalar_str(msg.get("description"), 160),
    }


def _safe_int(val: Any, default: int = 0, lo: int = 0, hi: int = 600_000) -> int:
    """Parse finite integers safely with bounds clamping, catching OverflowError and non-finite inputs."""
    if isinstance(val, bool) or val is None:
        return default
    if isinstance(val, float) and not math.isfinite(val):
        return default
    try:
        parsed = int(val)
    except (ValueError, TypeError, OverflowError):
        return default
    return max(lo, min(hi, parsed))


_HUD_EVENT_SCHEMAS: dict[str, dict[str, str]] = {
    "call_setup": {"sessionId": "str:64", "callType": "str:32", "direction": "str:32"},
    "caller_interim": {"text": "str:1000", "turnState": "str:32"},
    "caller_final": {"text": "str:1000", "turnState": "str:32"},
    "tool_call": {"tool": "str:64", "result": "tool_result"},
    "agent_token": {"token": "str:1000", "ttftMs": "opt_float"},
    "agent_done": {"fullText": "str:4000", "ttftMs": "opt_float", "totalMs": "opt_float"},
    "agent_error": {"error": "str:64"},
    "barge_in": {"utteranceUntilInterrupt": "str:240", "durationUntilInterruptMs": "int"},
    "dtmf": {"digit": "str:8"},
    "config_updated": {"language": "str:16", "voice": "str:64"},
    "call_ended": {"reasonCode": "str:48"},
    "call_disconnected": {},
    "cr_info": {"payload": "cr_payload"},
    "cr_error": {"payload": "cr_payload"},
}


def _coerce_hud_field(spec: str, val: Any) -> Any:
    """Enforce strict per-event field type and nested-key allowlist before emitting HUD events."""
    if spec.startswith("str:"):
        max_len = int(spec.split(":", 1)[1])
        if isinstance(val, str) and _is_utf8_encodable(val):
            return val[:max_len]
        return ""
    if spec == "opt_float":
        return _safe_optional_float(val)
    if spec == "int":
        return _safe_int(val, 0, 0, 600_000)
    if spec == "bool":
        return val if isinstance(val, bool) else False
    if spec == "tool_result":
        return _sanitize_tool_hud_result(val) if isinstance(val, dict) else {}
    if spec == "cr_payload":
        return _sanitize_cr_event_payload(val) if isinstance(val, dict) else {"type": "", "code": "", "description": ""}
    return None


class StreamingLLM(Protocol):
    """Protocol implemented by VertexStreamingClient and offline test doubles."""

    def stream_turn(
        self,
        *,
        system_prompt: str,
        contents: list[dict[str, Any]],
        tool_declarations: list[dict[str, Any]],
        tool_runner: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
        max_tool_rounds: int = 3,
    ): ...


class DispatchCallSession:
    """Manages one active ConversationRelay voice call over WebSocket."""

    def __init__(
        self,
        *,
        websocket: WebSocket,
        db: DispatchDB,
        settings: Settings,
        llm: StreamingLLM,
        tool_executor: ToolExecutor,
        broadcast_hud: Callable[[dict[str, Any]], Awaitable[None]],
        is_simulator: bool = False,
    ) -> None:
        self.ws = websocket
        self.db = db
        self.settings = settings
        self.llm = llm
        self.tool_executor = tool_executor
        self.broadcast_hud = broadcast_hud
        self.is_simulator = is_simulator

        self.setup_done = False
        self.ended = False
        self.call_sid = "SIM-UNINIT"
        self.session_id = ""
        self.caller_phone = ""
        self.caller_attested = False
        self.board_generation = 1
        self.lang_index = 0
        self.history: list[dict[str, Any]] = []
        self.active_incident_id: str | None = None
        self.turn_task: asyncio.Task[None] | None = None
        self._handoff_task: asyncio.Task[Any] | None = None
        self._warmup_task: asyncio.Task[Any] | None = None
        self._closing = False
        self.terminal = asyncio.Event()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self.current_spoken_chunks: list[str] = []
        self.pending_handoff_reason: str | None = None
        self.turn_seq = 0
        self.completed_turns = 0
        self._active_model_turn_idx: int | None = None
        self._last_model_turn_idx: int | None = None
        self._last_model_text: str = ""
        self._non_history_utterance_active = False

    def _spawn_bg(self, coro: Awaitable[Any]) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task[Any]) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                _ = t.exception()

        task.add_done_callback(_done)
        return task

    @property
    def current_language(self) -> LanguageProfile:
        return self.settings.language_profiles[self.lang_index]

    async def _build_system_prompt(self) -> str:
        lang = self.current_language
        active_incidents = (await asyncio.to_thread(self.db.list_incidents, is_simulator=self.is_simulator, limit=6))[:6]
        sms_guidance = (
            "Live SMS is disabled. Do not offer or claim to send an SMS. Offer a spoken ticket summary instead."
            if not self.is_simulator and self.settings.max_daily_live_sms <= 0 else
            "Offer an SMS receipt only on request. Explain key 2 for opt-in. Never claim delivery from a simulation or failed tool."
        )
        incident_brief = "; ".join(
            f"{i['incident_id']} [{i['sector']}/{i['hazard_type']}/{i['severity']}/reports={i['report_count']}/unit={i['assigned_unit_id'] or 'PENDING'}]"
            for i in active_incidents
        )
        return (
            f"You are DispatchZero, a demonstration prototype municipal utility outage triage voice simulator.\n"
            f"IMPORTANT SAFETY NOTICE: No real crews are dispatched. If a caller reports immediate life danger, tell them to call 911 immediately.\n"
            f"Active ConversationRelay language: {lang.label} ({lang.code}). Speak strictly in {lang.label}.\n"
            f"STYLE RULES FOR LIVE VOICE CALL:\n"
            f"- Be calm, clear, fast, and concise (2 to 3 short spoken sentences per turn).\n"
            f"- Never use markdown, bullet points, asterisks, hashes, or code formatting.\n"
            f"- Ask at most ONE direct safety or location question at a time.\n"
            f"- If location or sector is unknown, ask for a street/sector before logging an incident.\n"
            f"- When caller states a location and hazard, you may batch lookup_sector_outages and create_or_merge_incident together "
            f", then call dispatch_nearest_unit once. {sms_guidance}\n"
            f"- Clearly refer to units and tickets as simulated demo dispatch records.\n"
            f"Current active grid board snapshot: {incident_brief or 'No active outages'}"
        )

    async def _send_ws(self, payload: dict[str, Any]) -> None:
        await self.ws.send_json(payload)

    async def _send_ws_safe(self, payload: dict[str, Any]) -> None:
        try:
            await self.ws.send_json(payload)
        except Exception:
            pass

    async def _emit_hud(self, event_type: str, data: dict[str, Any]) -> None:
        schema = _HUD_EVENT_SCHEMAS.get(event_type)
        if schema is None:
            return
        event_payload: dict[str, Any] = {
            "type": event_type,
            "callSid": mask_call_sid(self.call_sid),
            "callerPhone": mask_phone(self.caller_phone),
            "language": self.current_language.code,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        }
        for key, spec in schema.items():
            if key in data:
                event_payload[key] = _coerce_hud_field(spec, data[key])
        await self.broadcast_hud(event_payload)

    async def handle_message(self, msg: dict[str, Any]) -> None:
        """Route one parsed ConversationRelay WebSocket message."""
        if not isinstance(msg, dict) or self.ended or self._closing or self._handoff_task is not None:
            return
        mtype = msg.get("type", "")
        if mtype == "setup":
            if self.setup_done:
                return
            await self._on_setup(msg)
            return
        if not self.setup_done:
            await self._send_ws({"type": "text", "token": "Call setup required first.", "last": True})
            return
        if mtype == "prompt":
            await self._on_prompt(msg)
        elif mtype == "interrupt":
            await self._on_interrupt(msg)
        elif mtype == "dtmf":
            await self._on_dtmf(msg)
        elif mtype in ("info", "error"):
            safe_payload = _sanitize_cr_event_payload(msg)
            await asyncio.to_thread(self.db.log_call_event, self.call_sid, mtype, safe_payload)
            await self._emit_hud(f"cr_{mtype}", {"payload": safe_payload})
        else:
            await asyncio.to_thread(self.db.log_call_event, self.call_sid, "unknown", {"type": _safe_scalar_str(mtype, 32)})

    async def _on_setup(self, msg: dict[str, Any]) -> None:
        candidate_session = _safe_scalar_str(msg.get("sessionId"), 64) or f"VX-{secrets.token_hex(4).upper()}"
        direction = "inbound" if self.is_simulator else (_safe_scalar_str(msg.get("direction"), 32) or "inbound")
        if self.is_simulator:
            candidate_sid = f"SIM-{secrets.token_hex(6).upper()}"
            candidate_phone = f"SIM-{secrets.token_hex(8).upper()}"
            self.caller_attested = False
        elif self.settings.require_twilio_signature:
            raw_sid = _safe_scalar_str(msg.get("callSid"), 64).strip()
            if not validate_call_sid(raw_sid):
                await self._send_ws_safe({"type": "text", "token": "Invalid call session identifier.", "last": True})
                return
            custom_params = msg.get("customParameters")
            ws_token = _safe_scalar_str(custom_params.get("wsToken"), 256).strip() if isinstance(custom_params, dict) else ""
            if not verify_ws_setup_token(self.settings.twilio_auth_token, raw_sid, ws_token):
                await self._send_ws_safe({"type": "text", "token": "Invalid session setup token.", "last": True})
                return
            handshake = await asyncio.to_thread(
                self.db.consume_twiml_handshake, raw_sid, hash_token(ws_token), int(time.time())
            )
            if handshake is None:
                await self._send_ws_safe({"type": "text", "token": "Expired or replayed call setup token.", "last": True})
                return
            # A valid one-use token alone cannot authorize a different setup frame.
            if (
                msg.get("to") != handshake["to_phone"]
                or msg.get("direction") != handshake["direction"]
                or not handshake["from_phone"]
                or msg.get("from") != handshake["from_phone"]
                or msg.get("callSid") != handshake["call_sid"]
                or not self.settings.twilio_account_sid
                or msg.get("accountSid") != self.settings.twilio_account_sid
                or handshake["account_sid"] != self.settings.twilio_account_sid
            ):
                await self._send_ws_safe({"type": "text", "token": "Call route not authorized.", "last": True})
                return
            candidate_sid = handshake["call_sid"]
            direction = handshake["direction"]
            service = self.settings.twilio_phone_number
            if direction == "inbound" and validate_e164(service) and handshake["to_phone"] == service:
                self.caller_attested = handshake["stir_verstat"] == "TN-Validation-Passed-A"
                candidate_phone = _normalize_caller_phone(
                    handshake["from_phone"], candidate_sid, allow_unverified_e164=self.caller_attested
                )
            elif direction == "outbound-api" and self.settings.enable_outbound_calls:
                target = await asyncio.to_thread(self.db.resolve_outbound_target, candidate_sid)
                if not target or not validate_e164(target) or handshake["to_phone"] != target or handshake["from_phone"] != service:
                    await self._send_ws_safe({"type": "text", "token": "Call route not authorized.", "last": True})
                    return
                candidate_phone = target
                self.caller_attested = True
            else:
                await self._send_ws_safe({"type": "text", "token": "Call route not authorized.", "last": True})
                return
        else:
            # The unsigned development transport is exclusively /ws/sim.
            await self._send_ws_safe({"type": "text", "token": "Signed phone session required.", "last": True})
            return
        ok = await asyncio.to_thread(
            self.db.upsert_call,
            call_sid=candidate_sid,
            session_id=candidate_session,
            caller_phone=candidate_phone,
            direction=direction,
            language=self.current_language.code,
            status="ACTIVE",
            is_simulator=self.is_simulator,
        )
        if not ok:
            self.setup_done = False
            self.call_sid = "SIM-UNINIT"
            await self._send_ws_safe({"type": "text", "token": "Unable to initialize call session.", "last": True})
            return
        self.setup_done = True
        self.call_sid = candidate_sid
        self.session_id = candidate_session
        self.caller_phone = candidate_phone
        call = await asyncio.to_thread(self.db.get_call, candidate_sid, include_simulator=True)
        if not call:
            self.setup_done = False
            return
        self.board_generation = call["board_generation"]
        await asyncio.to_thread(
            self.db.log_call_event,
            self.call_sid,
            "setup",
            {"callSid": mask_call_sid(self.call_sid), "direction": direction, "isSimulator": self.is_simulator},
        )
        if hasattr(self.llm, "warmup"):
            self._warmup_task = self._spawn_bg(self.llm.warmup())
        await self._emit_hud(
            "call_setup",
            {
                "sessionId": self.session_id,
                "callType": "WEB_SIMULATOR" if self.is_simulator else (_safe_scalar_str(msg.get("callType"), 32) or "PSTN"),
                "direction": direction,
            },
        )

    async def _on_prompt(self, msg: dict[str, Any]) -> None:
        text = _safe_scalar_str(msg.get("voicePrompt"), 1000).strip()
        is_last = bool(msg.get("last", True))
        turn_state = _safe_scalar_str(msg.get("turnState"), 32) or ("end" if is_last else "interim")

        if not is_last:
            await self._emit_hud(
                "caller_interim",
                {"text": text, "turnState": turn_state},
            )
            return

        if not text:
            return
        if self.completed_turns >= 40:
            self.ended = True
            await self._cancel_active_turn()
            await self._send_text_utterance(MESSAGES[self.current_language.code]["limit"])
            await self._send_ws_safe({"type": "end", "handoffData": json.dumps({"reasonCode": "turn-limit"})})
            self.terminal.set()
            await self._emit_hud("call_ended", {"reasonCode": "turn-limit"})
            return
        self.completed_turns += 1

        await asyncio.to_thread(
            self.db.log_call_event,
            self.call_sid,
            "prompt",
            {"voicePrompt": text[:500], "turnState": turn_state},
        )
        await self._emit_hud("caller_final", {"text": text, "turnState": turn_state})

        await self._cancel_active_turn()
        if self.ended or self._handoff_task is not None:
            return
        seq = self.turn_seq
        self.turn_task = asyncio.create_task(self._run_prompt_turn(text, seq))

    async def _cancel_active_turn(self) -> None:
        self.turn_seq += 1
        if self.turn_task and not self.turn_task.done():
            self.turn_task.cancel()
            try:
                await self.turn_task
            except asyncio.CancelledError:
                cur = asyncio.current_task()
                if cur is not None and cur.cancelling():
                    raise
        self.turn_task = None

    async def _run_prompt_turn(self, caller_text: str, seq: int) -> None:
        self.current_spoken_chunks = []
        self._non_history_utterance_active = False
        self.history.append({"role": "user", "parts": [{"text": caller_text}]})
        model_turn_idx = len(self.history)
        self.history.append({"role": "model", "parts": [{"text": ""}]})
        self._active_model_turn_idx = model_turn_idx
        self._last_model_turn_idx = model_turn_idx
        self._last_model_text = ""

        def _ensure_nonempty_model_turn() -> None:
            if 0 <= model_turn_idx < len(self.history):
                parts = self.history[model_turn_idx].get("parts")
                if isinstance(parts, list) and parts and isinstance(parts[0], dict):
                    if not str(parts[0].get("text") or "").strip():
                        parts[0]["text"] = "[Interrupted before reply started]"

        def turn_is_current() -> bool:
            return seq == self.turn_seq and not self.ended and not self._closing and self._handoff_task is None

        async def _execute_tool_side_effects(name: str, args: dict[str, Any]) -> dict[str, Any]:
            res = await self.tool_executor.execute(
                name,
                args,
                self.caller_phone,
                call_sid=self.call_sid,
                board_generation=self.board_generation,
                caller_attested=self.caller_attested,
            )
            raw_inc = res.get("incident_id")
            if (turn_is_current() and res.get("ok") is True
                    and isinstance(raw_inc, str) and VALID_INCIDENT_RE.fullmatch(raw_inc)):
                linked = await asyncio.to_thread(
                    self.db.update_call_metrics, self.call_sid, incident_id=raw_inc,
                    expected_board_generation=self.board_generation, turn_is_current=turn_is_current,
                )
                if linked and turn_is_current():
                    self.active_incident_id = raw_inc
            if turn_is_current() and res.get("ok") is True and res.get("trigger_handoff"):
                self.pending_handoff_reason = _safe_scalar_str(res.get("reason"), 120) or "Supervisor transfer"
            await asyncio.to_thread(
                self.db.log_call_event,
                self.call_sid,
                "tool",
                {"name": name, "args": args, "result": res},
            )
            await self._emit_hud(
                "tool_call",
                {"tool": name, "result": _sanitize_tool_hud_result(res)},
            )
            return res

        async def _run_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
            if not turn_is_current():
                raise asyncio.CancelledError
            task = self._spawn_bg(_execute_tool_side_effects(name, args))
            return await asyncio.shield(task)

        try:
            ttft_ms: float | None = None
            system_prompt = await self._build_system_prompt()
            async with contextlib.aclosing(
                self.llm.stream_turn(
                    system_prompt=system_prompt,
                    contents=self.history[:model_turn_idx],
                    tool_declarations=TOOL_DECLARATIONS,
                    tool_runner=_run_tool,
                )
            ) as stream:
                async for event in stream:
                    if seq != self.turn_seq:
                        return
                    if event.kind == "text" and event.text:
                        await self._send_ws(
                            {
                                "type": "text",
                                "token": event.text,
                                "last": False,
                                "interruptible": True,
                                "preemptible": False,
                            }
                        )
                        self.current_spoken_chunks.append(event.text)
                        spoken_so_far = "".join(self.current_spoken_chunks)
                        self._last_model_text = spoken_so_far
                        self.history[model_turn_idx]["parts"][0]["text"] = spoken_so_far
                        if ttft_ms is None and event.ttft_ms is not None:
                            ttft_ms = event.ttft_ms
                        await self._emit_hud(
                            "agent_token",
                            {
                                "token": event.text,
                                "ttftMs": _safe_optional_float(event.ttft_ms),
                            },
                        )
                    elif event.kind == "done":
                        full_spoken = "".join(self.current_spoken_chunks).strip()
                        if not full_spoken:
                            fallback = MESSAGES[self.current_language.code]["retry"]
                            await self._send_ws(
                                {
                                    "type": "text",
                                    "token": fallback,
                                    "last": False,
                                    "interruptible": True,
                                    "preemptible": False,
                                }
                            )
                            self.history[model_turn_idx]["parts"][0]["text"] = fallback
                            self._last_model_text = fallback
                            self.current_spoken_chunks.append(fallback)
                            full_spoken = fallback
                        final_ttft = _safe_optional_float(event.ttft_ms) or _safe_optional_float(ttft_ms)
                        final_total = _safe_optional_float(event.total_ms)
                        await asyncio.to_thread(
                            self.db.update_call_metrics,
                            self.call_sid,
                            last_ttft_ms=final_ttft,
                        )
                        await self._send_ws({"type": "text", "token": "", "last": True})
                        await self._emit_hud(
                            "agent_done",
                            {
                                "fullText": full_spoken,
                                "ttftMs": final_ttft if final_ttft is not None else 0.0,
                                "totalMs": final_total if final_total is not None else 0.0,
                            },
                        )
                        if self.pending_handoff_reason:
                            await self._end_handoff(
                                reason_code="supervisor-escalation",
                                reason=self.pending_handoff_reason,
                            )
                        return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Dispatch turn error (%s)", type(exc).__name__)
            err_reply = MESSAGES[self.current_language.code]["offline"]
            self.history[model_turn_idx]["parts"][0]["text"] = err_reply
            self._last_model_text = err_reply
            await self._send_ws_safe(
                {
                    "type": "text",
                    "token": err_reply,
                    "last": False,
                    "interruptible": True,
                    "preemptible": False,
                }
            )
            await self._send_ws_safe({"type": "text", "token": "", "last": True})
            await self._emit_hud("agent_error", {"error": "upstream_unavailable"})
        finally:
            self._active_model_turn_idx = None
            _ensure_nonempty_model_turn()

    async def _on_interrupt(self, msg: dict[str, Any]) -> None:
        was_active = self._active_model_turn_idx is not None
        await self._cancel_active_turn()
        utterance = _safe_scalar_str(msg.get("utteranceUntilInterrupt"), 240).strip()
        duration_ms = _safe_int(msg.get("durationUntilInterruptMs"), 0, 0, 600_000)

        target_idx = self._last_model_turn_idx
        if (
            not self._non_history_utterance_active
            and target_idx is not None
            and 0 <= target_idx < len(self.history)
            and self.history[target_idx].get("role") == "model"
        ):
            spoken_ref = "".join(self.current_spoken_chunks) if was_active else self._last_model_text
            verified = _verified_spoken_prefix(spoken_ref, utterance)
            if verified is not None:
                self._last_model_text = verified
                self.history[target_idx]["parts"] = [{"text": verified}]
            elif was_active:
                self.history[target_idx]["parts"] = [
                    {"text": spoken_ref.strip() or "[Caller barged in before speech started]"}
                ]

        self._last_model_turn_idx = None
        await asyncio.to_thread(self.db.update_call_metrics, self.call_sid, barge_in_delta=1)
        await asyncio.to_thread(
            self.db.log_call_event,
            self.call_sid,
            "interrupt",
            {"utteranceUntilInterrupt": utterance[:240], "durationUntilInterruptMs": duration_ms},
        )
        await self._emit_hud(
            "barge_in",
            {
                "utteranceUntilInterrupt": utterance,
                "durationUntilInterruptMs": duration_ms,
            },
        )

    async def _on_dtmf(self, msg: dict[str, Any]) -> None:
        digit = _safe_scalar_str(msg.get("digit"), 8).strip()
        await asyncio.to_thread(self.db.log_call_event, self.call_sid, "dtmf", {"digit": digit})
        await self._emit_hud("dtmf", {"digit": digit})

        if digit == "0":
            await self._cancel_active_turn()
            await self._end_handoff(
                reason_code="dtmf-supervisor-handoff",
                reason="Caller pressed 0 for live supervisor",
            )
            return

        if digit == "1":
            await self._cancel_active_turn()
            target = None
            if self.active_incident_id:
                target = await asyncio.to_thread(
                    self.db.get_incident,
                    self.active_incident_id,
                    is_simulator=self.is_simulator,
                    expected_board_generation=self.board_generation,
                )
            if target:
                status_msg = ticket_status(self.current_language.code, target)
            else:
                self.active_incident_id = None
                status_msg = MESSAGES[self.current_language.code]["empty"]
            await self._send_text_utterance(status_msg)
            return

        if digit == "2":
            await self._cancel_active_turn()
            if not self.is_simulator and self.settings.max_daily_live_sms <= 0:
                await self._send_text_utterance(MESSAGES[self.current_language.code]["sms_disabled"])
                return
            if not self.is_simulator and self.caller_attested and validate_outbound_phone(self.caller_phone):
                await asyncio.to_thread(
                    self.db.record_sms_opt_in,
                    self.caller_phone,
                    self.call_sid,
                    "dtmf_2_caller_opt_in",
                )
                await self._send_text_utterance(
                    MESSAGES[self.current_language.code]["consent"]
                )
            else:
                await self._send_text_utterance(
                    MESSAGES[self.current_language.code]["no_sms"]
                )
            return

        if digit == "9":
            await self._cancel_active_turn()
            self.lang_index = (self.lang_index + 1) % len(self.settings.language_profiles)
            lang = self.current_language
            config_msg = {
                "type": "config",
                "language": {
                    "code": lang.code,
                    "ttsProvider": lang.tts_provider,
                    "voice": lang.voice,
                    "transcriptionProvider": lang.transcription_provider,
                    "speechModel": lang.speech_model,
                    "hints": lang.hints,
                },
                "session": {
                    "ttsLanguage": lang.code,
                    "transcriptionLanguage": lang.code,
                },
            }
            await self._send_ws(config_msg)
            await asyncio.to_thread(self.db.update_call_metrics, self.call_sid, language=lang.code)
            await self._emit_hud("config_updated", {"language": lang.code, "voice": lang.voice})
            await self._send_text_utterance(MESSAGES[lang.code]["greeting"])
            return

    async def _send_text_utterance(self, text: str) -> None:
        self._non_history_utterance_active = True
        await self._send_ws(
            {
                "type": "text",
                "token": text,
                "last": False,
                "interruptible": True,
                "preemptible": False,
            }
        )
        await self._send_ws({"type": "text", "token": "", "last": True})
        await self._emit_hud("agent_done", {"fullText": text})

    async def _end_handoff(self, reason_code: str, reason: str) -> None:
        """Once started, transfer commitment and end delivery belong to the session."""
        if self.ended or self._closing or not self.setup_done:
            return
        if self._handoff_task is None:
            self.pending_handoff_reason = reason
            self._handoff_task = self._spawn_bg(self._deliver_handoff(reason_code, reason))
        await asyncio.shield(self._handoff_task)

    async def _deliver_handoff(self, reason_code: str, reason: str) -> None:
        try:
            target = self.settings.supervisor_phone_number
            incident_id = self.active_incident_id
            authorized = not self.is_simulator and validate_e164(target) and await asyncio.to_thread(
                self.db.grant_transfer_authorization, self.call_sid, incident_id or "GENERAL",
                reason_code, target, expected_board_generation=self.board_generation,
            )
            if not authorized:
                # A rejected reservation is terminal for this request, not for the call.
                self.pending_handoff_reason = None
                await self._send_text_utterance(
                    MESSAGES[self.current_language.code]["no_supervisor"]
                )
                return
            self.ended = True
            handoff = {"reasonCode": reason_code, "reason": reason, "callerPhone": mask_phone(self.caller_phone)}
            if incident_id:
                handoff["incidentId"] = incident_id
            if reason_code == "dtmf-supervisor-handoff":
                with contextlib.suppress(Exception):
                    async with asyncio.timeout(2):
                        await self._send_text_utterance(
                            MESSAGES[self.current_language.code]["transfer"]
                        )
            # Never retry a possibly delivered end frame.
            with contextlib.suppress(TimeoutError):
                async with asyncio.timeout(3):
                    await self._send_ws_safe({"type": "end", "handoffData": json.dumps(handoff)})
            self.pending_handoff_reason = None
            self.terminal.set()
            await self._emit_hud("call_ended", {"reasonCode": reason_code})
        finally:
            self._handoff_task = None

    async def close(self) -> None:
        self._closing = True
        await self._cancel_active_turn()
        if self._warmup_task is not None:
            self._warmup_task.cancel()
        # Do not cancel to_thread reservations or receipt writes. The worker would
        # keep running after its awaiter disappeared. Network operations have deadlines.
        if self._bg_tasks:
            await asyncio.shield(asyncio.gather(*self._bg_tasks, return_exceptions=True))
        if self.setup_done and self.call_sid != "SIM-UNINIT":
            status = await asyncio.to_thread(self.db.get_call_status, self.call_sid)
            if status != "HANDED_OFF":
                await asyncio.to_thread(self.db.update_call_metrics, self.call_sid, status="COMPLETED", ended=True)
            await self._emit_hud("call_disconnected", {})
