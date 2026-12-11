"""Twilio ConversationRelay WebSocket session state machine for DispatchZero."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Protocol

from fastapi import WebSocket

from app.config import LanguageProfile, Settings
from app.db import VALID_INCIDENT_RE, DispatchDB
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


def _normalize_caller_phone(raw_phone: str, call_sid: str) -> str:
    """Ensure anonymous, withheld, or non-E.164 callers receive an isolated call-scoped identity."""
    cleaned = (raw_phone or "").strip()
    if cleaned.lower() in _ANON_VALUES or not validate_e164(cleaned):
        suffix = re.sub(r"[^A-Za-z0-9]", "", call_sid)[-8:] or secrets.token_hex(4).upper()
        return f"ANON-{suffix}"
    return cleaned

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
        self.call_sid = "SIM-UNINIT"
        self.session_id = ""
        self.caller_phone = ""
        self.caller_attested = False
        self.board_generation = 1
        self.lang_index = 0
        self.history: list[dict[str, Any]] = []
        self.active_incident_id: str | None = None
        self.turn_task: asyncio.Task[None] | None = None
        self.turn_lock = asyncio.Lock()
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
        incident_brief = "; ".join(
            f"{i['incident_id']} [{i['sector']}/{i['hazard_type']}/{i['severity']}/reports={i['report_count']}/unit={i['assigned_unit_id'] or 'PENDING'}]"
            for i in active_incidents
        )
        return (
            f"You are DispatchZero, a demonstration prototype municipal utility outage triage voice simulator.\n"
            f"IMPORTANT SAFETY NOTICE: No real crews are dispatched. If a caller reports immediate life danger, tell them to call 911 immediately.\n"
            f"Session phone: {mask_phone(self.caller_phone)}. Call SID: {self.call_sid}.\n"
            f"Active ConversationRelay language: {lang.label} ({lang.code}). Speak strictly in {lang.label}.\n"
            f"STYLE RULES FOR LIVE VOICE CALL:\n"
            f"- Be calm, clear, fast, and concise (2 to 3 short spoken sentences per turn).\n"
            f"- Never use markdown, bullet points, asterisks, hashes, or code formatting.\n"
            f"- Ask at most ONE direct safety or location question at a time.\n"
            f"- If location or sector is unknown, ask for a street/sector before logging an incident.\n"
            f"- When caller states a location and hazard, you may batch lookup_sector_outages and create_or_merge_incident together "
            f", then call dispatch_nearest_unit ONCE and send_caller_sms_receipt ONCE with simulated ticket ID and ETA.\n"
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
        if not isinstance(msg, dict):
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
            candidate_phone = f"SIM-{candidate_sid[-8:]}"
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
            candidate_sid = handshake["call_sid"]
            direction = handshake["direction"] or direction
            if direction.startswith("outbound"):
                resolved = await asyncio.to_thread(self.db.resolve_outbound_target, candidate_sid)
                candidate_phone = _normalize_caller_phone(resolved or handshake["to_phone"], candidate_sid)
                self.caller_attested = True
            else:
                candidate_phone = _normalize_caller_phone(handshake["from_phone"], candidate_sid)
                self.caller_attested = handshake["stir_verstat"] == "TN-Validation-Passed-A"
        else:
            raw_sid = _safe_scalar_str(msg.get("callSid"), 64).strip()
            candidate_sid = raw_sid or f"CA-{secrets.token_hex(8).upper()}"
            if direction.startswith("outbound"):
                resolved = await asyncio.to_thread(self.db.resolve_outbound_target, candidate_sid)
                candidate_phone = _normalize_caller_phone(resolved or _safe_scalar_str(msg.get("to"), 32), candidate_sid)
            else:
                candidate_phone = _normalize_caller_phone(_safe_scalar_str(msg.get("from"), 32), candidate_sid)
            self.caller_attested = True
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
        self.board_generation = await asyncio.to_thread(self.db.get_board_generation)
        await asyncio.to_thread(
            self.db.log_call_event,
            self.call_sid,
            "setup",
            {"callSid": mask_call_sid(self.call_sid), "direction": direction, "isSimulator": self.is_simulator},
        )
        if hasattr(self.llm, "warmup"):
            self._spawn_bg(self.llm.warmup())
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
            await self._cancel_active_turn()
            await self._send_text_utterance("Demo session turn limit reached. Hang up and reconnect to start a fresh test.")
            await self._send_ws_safe({"type": "end", "handoffData": json.dumps({"reasonCode": "turn-limit"})})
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
        self.turn_seq += 1
        seq = self.turn_seq
        self.turn_task = asyncio.create_task(self._run_prompt_turn(text, seq))

    async def _cancel_active_turn(self) -> None:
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

        async def _execute_tool_side_effects(name: str, args: dict[str, Any]) -> dict[str, Any]:
            res = await self.tool_executor.execute(
                name,
                args,
                self.caller_phone,
                call_sid=self.call_sid,
                board_generation=self.board_generation,
            )
            raw_inc = res.get("incident_id")
            if res.get("ok") is True and isinstance(raw_inc, str) and VALID_INCIDENT_RE.fullmatch(raw_inc):
                self.active_incident_id = raw_inc
                await asyncio.to_thread(self.db.update_call_metrics, self.call_sid, incident_id=self.active_incident_id)
            if res.get("trigger_handoff"):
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
                        self.current_spoken_chunks.append(event.text)
                        spoken_so_far = "".join(self.current_spoken_chunks)
                        self._last_model_text = spoken_so_far
                        self.history[model_turn_idx]["parts"][0]["text"] = spoken_so_far
                        await self._send_ws(
                            {
                                "type": "text",
                                "token": event.text,
                                "last": False,
                                "interruptible": True,
                                "preemptible": False,
                            }
                        )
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
                            fallback = (
                                "This is a demonstration prototype and no real crew is dispatched; "
                                "dial 911 for real emergencies, or state your street address or sector."
                            )
                            self.history[model_turn_idx]["parts"][0]["text"] = fallback
                            self._last_model_text = fallback
                            await self._send_ws(
                                {
                                    "type": "text",
                                    "token": fallback,
                                    "last": False,
                                    "interruptible": True,
                                    "preemptible": False,
                                }
                            )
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
                            reason = self.pending_handoff_reason
                            self.pending_handoff_reason = None
                            await self._end_handoff(
                                reason_code="supervisor-escalation",
                                reason=reason,
                            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Dispatch turn error: %s", exc)
            err_reply = (
                "DispatchZero demonstration AI is temporarily unavailable. "
                "For any real life-safety emergency, hang up and dial 911 immediately."
            )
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
        self.turn_seq += 1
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
            norm_utt = " ".join(utterance.lower().split())
            norm_full = " ".join(self._last_model_text.lower().split())
            if was_active or (norm_utt and norm_full.startswith(norm_utt[: min(len(norm_utt), 40)])):
                self.history[target_idx]["parts"] = [
                    {"text": utterance if utterance else "[Caller barged in before speech started]"}
                ]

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
            handoff_allowed = bool(self.settings.supervisor_phone_number) and not self.is_simulator and validate_e164(self.settings.supervisor_phone_number)
            if handoff_allowed:
                ok_xfer, _ = await asyncio.to_thread(self.db.reserve_transfer_slot, self.caller_phone)
                handoff_allowed = ok_xfer
            if handoff_allowed:
                handoff_text = "Connecting you now to an on-duty demonstration shift supervisor. Please hold."
                await self._send_text_utterance(handoff_text)
                self.pending_handoff_reason = None
                await self._end_handoff(
                    reason_code="dtmf-supervisor-handoff",
                    reason="Caller pressed 0 for live supervisor",
                )
            else:
                ticket_note = (
                    f" Simulated ticket {self.active_incident_id} remains on the board."
                    if self.active_incident_id
                    else ""
                )
                await self._send_text_utterance(
                    f"No live supervisor line is available right now in this demonstration prototype; dial 911 for real emergencies.{ticket_note}"
                )
            return

        if digit == "1":
            await self._cancel_active_turn()
            target = None
            if self.active_incident_id:
                target = await asyncio.to_thread(
                    self.db.get_incident, self.active_incident_id, is_simulator=self.is_simulator
                )
            if target:
                status_msg = (
                    f"Simulated ticket {target['incident_id']} in {target['sector']} is {target['status']}, "
                    f"assigned unit {target['assigned_unit_id'] or 'pending assignment'}."
                )
            else:
                self.active_incident_id = None
                status_msg = "No simulated ticket is linked to this call yet. State your street address or sector."
            await self._send_text_utterance(status_msg)
            return

        if digit == "2":
            await self._cancel_active_turn()
            if not self.is_simulator and self.caller_attested and validate_outbound_phone(self.caller_phone):
                await asyncio.to_thread(
                    self.db.record_sms_opt_in,
                    self.caller_phone,
                    self.call_sid,
                    "dtmf_2_caller_opt_in",
                )
                await self._send_text_utterance(
                    "SMS receipt opt-in recorded for your phone number on this demonstration call."
                )
            else:
                await self._send_text_utterance(
                    "Live SMS opt-in requires a verified US or Canada voice caller ID or operator outbound confirmation. Simulator receipts remain simulated."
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
            greetings = {
                "en-US": "Language switched to English. How can DispatchZero help?",
                "es-US": "Idioma cambiado a espanol. Cual es su emergencia y direccion?",
                "tr-TR": "Dil Turkceye gecirildi. Lutfen adresinizi ve acil durumu soyleyin.",
            }
            await self._send_text_utterance(greetings[lang.code])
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
        if self.active_incident_id is not None:
            inc = await asyncio.to_thread(
                self.db.get_incident, self.active_incident_id, is_simulator=self.is_simulator
            )
            if inc is None:
                self.active_incident_id = None
        handoff_obj: dict[str, Any] = {
            "reasonCode": reason_code,
            "reason": reason,
            "callerPhone": mask_phone(self.caller_phone),
        }
        if self.active_incident_id is not None:
            handoff_obj["incidentId"] = self.active_incident_id
        handoff_payload = json.dumps(handoff_obj)
        await asyncio.to_thread(self.db.update_call_metrics, self.call_sid, status="HANDED_OFF", ended=True)
        await self._send_ws_safe({"type": "end", "handoffData": handoff_payload})
        await self._emit_hud("call_ended", {"reasonCode": str(reason_code)[:48]})

    async def close(self) -> None:
        await self._cancel_active_turn()
        for task in list(self._bg_tasks):
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=2.0)
            except Exception:
                pass
        if self.setup_done and self.call_sid != "SIM-UNINIT":
            status = await asyncio.to_thread(self.db.get_call_status, self.call_sid)
            if status != "HANDED_OFF":
                await asyncio.to_thread(self.db.update_call_metrics, self.call_sid, status="COMPLETED", ended=True)
            await self._emit_hud("call_disconnected", {})
