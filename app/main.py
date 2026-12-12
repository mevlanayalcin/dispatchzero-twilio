"""FastAPI entrypoint for DispatchZero — Twilio ConversationRelay + Live Dispatch HUD."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import subprocess
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl
from xml.sax.saxutils import escape, quoteattr

import httpx
from anyio import CancelScope
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, ValidationError

from app.config import Settings
from app.cr_protocol import DispatchCallSession, _sanitize_tool_hud_result
from app.db import VALID_INCIDENT_RE, DispatchDB
from app.llm import VertexStreamingClient
from app.security import (
    SlidingWindowRateLimiter,
    constant_time_equal,
    extract_client_ip,
    hash_token,
    mask_call_sid,
    mint_ws_setup_token,
    validate_call_sid,
    validate_e164,
    validate_outbound_phone,
    verify_sim_origin,
    verify_twilio_signature,
    verify_websocket_twilio_signature,
)
from app.tools import TOOL_DECLARATIONS, ToolExecutor

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

_VALID_TWILIO_CA_SID_RE = re.compile(r"^CA[0-9a-fA-F]{32}$", re.ASCII)
_ALLOWED_CALL_STATUSES = frozenset({"queued", "ringing", "in-progress", "completed", "busy", "failed", "no-answer", "canceled"})
_ALLOWED_REASON_CODES = frozenset({"supervisor-escalation", "dtmf-supervisor-handoff", "completed"})
_MAX_WEBHOOK_BODY_BYTES = 16_384
_PUBLIC_HUD_EVENT_TYPES = frozenset(
    {"call_setup", "tool_call", "dtmf", "config_updated", "barge_in", "call_ended", "call_disconnected", "board_updated"}
)


async def _read_bounded_bytes(request: Request, max_bytes: int = _MAX_WEBHOOK_BODY_BYTES) -> bytes:
    """Enforce strict byte cap incrementally over request.stream() before buffering or parsing."""
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > max_bytes:
                raise HTTPException(status_code=413, detail="Request payload too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from None
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(status_code=413, detail="Request payload too large")
        chunks.append(chunk)
    return b"".join(chunks)


async def _read_bounded_form(request: Request, max_bytes: int = _MAX_WEBHOOK_BODY_BYTES) -> dict[str, str]:
    """Read URL-encoded form body incrementally under cap and reject duplicate parameters."""
    raw = await _read_bounded_bytes(request, max_bytes=max_bytes)
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Invalid UTF-8 form body") from None
    params: dict[str, str] = {}
    for k, v in parse_qsl(decoded, keep_blank_values=True, strict_parsing=False):
        if k in params:
            raise HTTPException(status_code=400, detail="Duplicate form parameter rejected")
        params[k] = v
    return params


def _public_hud_event(payload: dict[str, Any]) -> str | None:
    """Build sanitized public HUD event string excluding transcripts, sessionIds, and diagnostics."""
    ev_type = payload.get("type")
    if ev_type not in _PUBLIC_HUD_EVENT_TYPES:
        return None
    clean: dict[str, Any] = {
        "type": ev_type,
    }
    for key in ("callSid", "callerPhone", "language", "ts"):
        if key in payload:
            clean[key] = payload[key]
    choices = {
        "digit": "0123456789*#",
        "callType": ("WEB_SIMULATOR", "PSTN", "SIP"),
        "direction": ("inbound", "outbound", "outbound-api", "outbound-dial"),
        "reasonCode": _ALLOWED_REASON_CODES | {"turn-limit"},
        "tool": {item["name"] for item in TOOL_DECLARATIONS} | {"admin_reset_board"},
    }
    for key, allowed in choices.items():
        value = payload.get(key)
        if isinstance(value, str) and value in allowed and (key != "digit" or len(value) == 1):
            clean[key] = value
    if ev_type == "tool_call" and isinstance(payload.get("result"), dict):
        clean["result"] = _sanitize_tool_hud_result(payload["result"])
    elif ev_type == "barge_in" and "durationUntilInterruptMs" in payload:
        clean["durationUntilInterruptMs"] = payload["durationUntilInterruptMs"]
    return json.dumps(clean)


def _resolve_app_revision() -> str:
    env_rev = os.getenv("APP_REVISION", "").strip()
    if env_rev:
        return env_rev[:12]
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=STATIC_DIR.parent,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except Exception:
        return "unknown"


APP_REVISION = _resolve_app_revision()


class OutboundCallRequest(BaseModel):
    """Request body for `/api/outbound-call`."""

    to: str = Field(..., description="Destination US/CA E.164 phone number")
    consent: bool = Field(default=False, description="Explicit recipient consent confirmation for dialing")
    sms_consent: bool = Field(default=False, description="Explicit recipient opt-in confirmation for SMS receipt")
    scenario_hint: str = Field(default="storm_demo", max_length=64)


class _HudClient:
    def __init__(self, ws: WebSocket, max_queue_size: int, client_ip: str = "unknown", *, operator_authorized: bool = False) -> None:
        self.ws = ws
        self.client_ip = client_ip
        self.operator_authorized = operator_authorized
        self.queue: asyncio.Queue[str | None] = asyncio.Queue(maxsize=max_queue_size)
        self.task: asyncio.Task[None] | None = None


async def _safe_close_ws(ws: WebSocket) -> None:
    try:
        await asyncio.wait_for(ws.close(code=1008), timeout=1.0)
    except Exception:
        pass


class HubManager:
    """Broadcasts real-time ConversationRelay call events and DB updates via bounded per-viewer queues."""

    def __init__(
        self,
        *,
        max_queue_size: int = 64,
        send_timeout_sec: float = 2.0,
        max_clients: int = 32,
        max_clients_per_ip: int = 4,
    ) -> None:
        self._clients: dict[WebSocket, _HudClient] = {}
        self._lock = asyncio.Lock()
        self._max_queue_size = max_queue_size
        self._send_timeout_sec = send_timeout_sec
        self._max_clients = max_clients
        self._max_clients_per_ip = max_clients_per_ip
        self._pending_clients = 0
        self._pending_by_ip: dict[str, int] = {}
        self._seq = 0
        self._last_state_seq = 0
        self._history: deque[tuple[int, str, str | None]] = deque(maxlen=max(1, max_queue_size - 1))
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    @property
    def connections(self) -> set[WebSocket]:
        return set(self._clients.keys())

    def _spawn_bg(self, coro: Awaitable[Any]) -> None:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)

        def _done(t: asyncio.Task[Any]) -> None:
            self._bg_tasks.discard(t)
            if not t.cancelled():
                _ = t.exception()

        task.add_done_callback(_done)

    def _count_ip_locked(self, client_ip: str) -> int:
        active = sum(1 for c in self._clients.values() if c.client_ip == client_ip)
        return active + self._pending_by_ip.get(client_ip, 0)

    async def _pump(self, client: _HudClient) -> None:
        try:
            while True:
                payload_text = await client.queue.get()
                if payload_text is None:
                    break
                if hasattr(client.ws, "send_text"):
                    await asyncio.wait_for(client.ws.send_text(payload_text), timeout=self._send_timeout_sec)
                else:
                    await asyncio.wait_for(client.ws.send_json(json.loads(payload_text)), timeout=self._send_timeout_sec)
        except asyncio.CancelledError:
            pass
        except Exception:
            if self._clients.get(client.ws) is client:
                self._clients.pop(client.ws, None)
            await _safe_close_ws(client.ws)

    def _evict_locked(self, client: _HudClient) -> None:
        self._clients.pop(client.ws, None)
        if client.task is not None and not client.task.done():
            client.task.cancel()
        try:
            self._spawn_bg(_safe_close_ws(client.ws))
        except RuntimeError:
            pass

    def _enqueue_all_locked(self, payload: dict[str, Any]) -> None:
        full_encoded = json.dumps(payload)
        pub_encoded = _public_hud_event(payload)
        self._seq += 1
        if payload.get("type") in {"call_setup", "config_updated", "call_ended", "call_disconnected",
                                    "tool_call", "board_updated", "agent_done", "barge_in"}:
            self._last_state_seq = self._seq
        self._history.append((self._seq, full_encoded, pub_encoded))
        for client in list(self._clients.values()):
            item = full_encoded if client.operator_authorized else pub_encoded
            if item is None:
                continue
            try:
                client.queue.put_nowait(item)
            except asyncio.QueueFull:
                self._evict_locked(client)

    async def connect(self, ws: WebSocket, client_ip: str = "unknown", *, operator_authorized: bool = False) -> bool:
        await ws.accept()
        rejected = False
        async with self._lock:
            if len(self._clients) + self._pending_clients >= self._max_clients or (
                client_ip != "unknown" and self._count_ip_locked(client_ip) >= self._max_clients_per_ip
            ):
                rejected = True
            else:
                client = _HudClient(ws, self._max_queue_size, client_ip=client_ip, operator_authorized=operator_authorized)
                self._clients[ws] = client
                client.task = asyncio.create_task(self._pump(client))
        if rejected:
            await _safe_close_ws(ws)
            return False
        return True

    async def connect_with_snapshot(
        self,
        ws: WebSocket,
        snapshot_builder: Callable[[], dict[str, Any]],
        client_ip: str = "unknown",
        *,
        operator_authorized: bool = False,
    ) -> bool:
        await ws.accept()
        reserved = False
        async with self._lock:
            if len(self._clients) + self._pending_clients >= self._max_clients or (
                client_ip != "unknown" and self._count_ip_locked(client_ip) >= self._max_clients_per_ip
            ):
                full = True
            else:
                full = False
                self._pending_clients += 1
                self._pending_by_ip[client_ip] = self._pending_by_ip.get(client_ip, 0) + 1
                reserved = True
        if full:
            await _safe_close_ws(ws)
            return False
        try:
            for _attempt in range(3):
                async with self._lock:
                    snap_start_seq = self._seq
                snap = await asyncio.to_thread(snapshot_builder)
                snap_text = json.dumps(snap)
                async with self._lock:
                    min_retained = self._history[0][0] if self._history else self._seq + 1
                    if self._last_state_seq > snap_start_seq or min_retained > snap_start_seq + 1:
                        # Replay only transient events across a stable board watermark.
                        continue
                    client = _HudClient(ws, self._max_queue_size, client_ip=client_ip, operator_authorized=operator_authorized)
                    overflowed = False
                    try:
                        client.queue.put_nowait(snap_text)
                        for ev_seq, full_encoded, pub_encoded in self._history:
                            if ev_seq <= snap_start_seq:
                                continue
                            item = full_encoded if operator_authorized else pub_encoded
                            if item is None:
                                continue
                            client.queue.put_nowait(item)
                    except asyncio.QueueFull:
                        overflowed = True
                    if overflowed:
                        break
                    self._clients[ws] = client
                    client.task = asyncio.create_task(self._pump(client))
                    self._pending_clients = max(0, self._pending_clients - 1)
                    rem = self._pending_by_ip.get(client_ip, 1) - 1
                    if rem > 0:
                        self._pending_by_ip[client_ip] = rem
                    else:
                        self._pending_by_ip.pop(client_ip, None)
                    reserved = False
                    return True
            else:
                try:
                    await asyncio.wait_for(ws.send_text(json.dumps({"type": "resync_required"})), timeout=1.0)
                except Exception:
                    pass
            await _safe_close_ws(ws)
            return False
        except Exception:
            await _safe_close_ws(ws)
            return False
        finally:
            if reserved:
                async with self._lock:
                    self._pending_clients = max(0, self._pending_clients - 1)
                    rem = self._pending_by_ip.get(client_ip, 1) - 1
                    if rem > 0:
                        self._pending_by_ip[client_ip] = rem
                    else:
                        self._pending_by_ip.pop(client_ip, None)

    def disconnect(self, ws: WebSocket) -> None:
        client = self._clients.pop(ws, None)
        if client is not None:
            try:
                client.queue.put_nowait(None)
            except asyncio.QueueFull:
                if client.task is not None and not client.task.done():
                    client.task.cancel()

    async def close_all(self) -> None:
        async with self._lock:
            clients = list(self._clients.values())
            self._clients.clear()
        for client in clients:
            if client.task is not None and not client.task.done():
                client.task.cancel()
        for client in clients:
            if client.task is not None:
                try:
                    await client.task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
        for task in list(self._bg_tasks):
            try:
                await task
            except Exception:
                pass

    async def broadcast(self, payload: dict[str, Any]) -> None:
        async with self._lock:
            self._enqueue_all_locked(payload)


def create_app(
    settings: Settings | None = None,
    llm_override: Any | None = None,
) -> FastAPI:
    """Application factory supporting live Vertex AI and offline test doubles."""
    cfg = settings.model_copy() if settings is not None else Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        cfg.public_base_url = cfg.resolve_public_base_url()
        if cfg.require_twilio_signature:
            if not validate_e164(cfg.twilio_phone_number) or cfg.twilio_phone_number.strip() != cfg.twilio_phone_number:
                raise ValueError("TWILIO_PHONE_NUMBER must be the project line in E.164 format for signed calls.")
            if not cfg.twilio_auth_token.strip():
                raise ValueError("TWILIO_AUTH_TOKEN is required for signed calls.")
            if not re.fullmatch(r"AC[0-9a-fA-F]{32}", cfg.twilio_account_sid):
                raise ValueError("TWILIO_ACCOUNT_SID is required for signed calls.")
        if cfg.require_twilio_signature and (cfg.enable_outbound_calls or bool(cfg.outbound_operator_token.strip())) and len(cfg.outbound_operator_token.strip()) < 24:
            raise ValueError("OUTBOUND_OPERATOR_TOKEN must be at least 24 characters when signature verification and outbound calling or operator auth are enabled.")

        db = DispatchDB(cfg.db_path)
        http_client = httpx.AsyncClient(timeout=10.0)
        llm = llm_override or VertexStreamingClient(
            adc_primary=cfg.vertex_adc_primary,
            adc_fallback=cfg.vertex_adc_fallback,
            project_primary=cfg.vertex_project_primary or cfg.google_cloud_project,
            project_fallback=cfg.vertex_project_fallback or cfg.google_cloud_project,
            primary_model=cfg.vertex_model,
            fallback_model=cfg.vertex_fallback_model,
        )
        if hasattr(llm, "warmup"):
            await llm.warmup()
        hub = HubManager()
        limiter = SlidingWindowRateLimiter(
            max_requests=cfg.outbound_rate_limit_max,
            window_seconds=cfg.outbound_rate_limit_window_sec,
        )
        sim_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=300)
        op_auth_limiter = SlidingWindowRateLimiter(max_requests=20, window_seconds=300)

        app.state.settings = cfg
        app.state.db = db
        app.state.http = http_client
        app.state.llm = llm
        app.state.hub = hub
        app.state.limiter = limiter
        app.state.sim_limiter = sim_limiter
        app.state.op_auth_limiter = op_auth_limiter
        app.state.sim_lock = asyncio.Lock()
        app.state.sim_active = {"total": 0, "by_ip": {}}
        app.state.call_lock = asyncio.Lock()
        app.state.call_active = {"total": 0}
        app.state.board_cache = {
            "epoch": 0,
            "public": {"ts": 0.0, "payload": None, "fill_lock": asyncio.Lock()},
            "operator": {"ts": 0.0, "payload": None, "fill_lock": asyncio.Lock()},
            "lock": asyncio.Lock(),
        }
        try:
            yield
        finally:
            await hub.close_all()
            await http_client.aclose()
            if llm_override is None and hasattr(llm, "close"):
                await llm.close()

    app = FastAPI(title="DispatchZero Voice AI", version="0.1.0", lifespan=lifespan)

    @app.get("/health")
    async def health(request: Request) -> dict[str, Any]:
        db: DispatchDB = request.app.state.db
        llm: Any = request.app.state.llm
        incidents_count, units_count = await asyncio.to_thread(db.get_board_counts)
        return {
            "status": "ok",
            "service": "dispatchzero",
            "revision": APP_REVISION,
            "public_base_url": cfg.public_base_url,
            "ws_url": cfg.ws_url,
            "vertex_configured": bool(getattr(llm, "configured", True)),
            "twilio_rest_configured": cfg.twilio_rest_configured,
            "live_sms_enabled": bool(cfg.twilio_rest_configured and cfg.max_daily_live_sms > 0),
            "simulator_available": not (cfg.require_twilio_signature or cfg.enable_outbound_calls),
            "outbound_available": bool(cfg.enable_outbound_calls and cfg.twilio_rest_configured and cfg.outbound_operator_token.strip()),
            "incidents_count": incidents_count,
            "units_count": units_count,
        }

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.post("/twiml")
    async def twiml_webhook(request: Request) -> Response:
        params = await _read_bounded_form(request)
        if not verify_twilio_signature(request, params, cfg):
            raise HTTPException(status_code=403, detail="Invalid Twilio signature")

        db: DispatchDB = request.app.state.db
        raw_sid = str(params.get("CallSid") or "").strip()
        from_phone = str(params.get("From") or "").strip()[:32]
        to_phone = str(params.get("To") or "")[:32]
        direction = str(params.get("Direction") or "inbound").strip()[:32] or "inbound"
        stir_verstat = str(params.get("StirVerstat") or "").strip()[:64]

        ws_param_xml = ""
        now_ts = int(time.time())
        if cfg.require_twilio_signature:
            if not validate_call_sid(raw_sid):
                return Response(
                    content='<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Reject reason="busy" />\n</Response>\n',
                    media_type="text/xml",
                )
            account_sid = params.get("AccountSid")
            if not account_sid or account_sid != cfg.twilio_account_sid:
                return Response('<Response><Reject reason="busy" /></Response>', media_type="text/xml")
            if not from_phone or from_phone != params.get("From") or raw_sid != params.get("CallSid"):
                return Response('<Response><Reject reason="busy" /></Response>', media_type="text/xml")
            direction = str(params.get("Direction") or "")
            if direction == "inbound":
                permitted = validate_e164(cfg.twilio_phone_number) and to_phone == cfg.twilio_phone_number
            elif direction == "outbound-api" and cfg.enable_outbound_calls:
                target = await asyncio.to_thread(db.resolve_outbound_target, raw_sid)
                permitted = bool(target and to_phone == target and from_phone == cfg.twilio_phone_number)
            else:
                permitted = False
            if not permitted:
                return Response('<Response><Reject reason="busy" /></Response>', media_type="text/xml")
            exp_ts = now_ts + 300
            ws_token = mint_ws_setup_token(cfg.twilio_auth_token, raw_sid, exp_ts) if cfg.twilio_auth_token else ""
            ok_inb, admit_status, issued_exp = await asyncio.to_thread(
                db.admit_and_issue_twiml_handshake,
                raw_sid,
                from_phone,
                to_phone,
                direction,
                stir_verstat,
                hash_token(ws_token) if ws_token else "",
                exp_ts,
                now_ts,
                service_phone=cfg.twilio_phone_number, account_sid=cfg.twilio_account_sid,
            )
            if not ok_inb:
                return Response(
                    content='<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Reject reason="busy" />\n</Response>\n',
                    media_type="text/xml",
                )
            if cfg.twilio_auth_token:
                if admit_status == "reused" and issued_exp != exp_ts:
                    ws_token = mint_ws_setup_token(cfg.twilio_auth_token, raw_sid, issued_exp)
                ws_param_xml = f'\n      <Parameter name="wsToken" value={quoteattr(ws_token)} />'
        elif cfg.twilio_auth_token and validate_call_sid(raw_sid):
            exp_ts = now_ts + 300
            ws_token = mint_ws_setup_token(cfg.twilio_auth_token, raw_sid, exp_ts)
            ok_inb, admit_status, issued_exp = await asyncio.to_thread(
                db.admit_and_issue_twiml_handshake,
                raw_sid,
                from_phone,
                to_phone,
                direction,
                stir_verstat,
                hash_token(ws_token),
                exp_ts,
                now_ts,
                service_phone=cfg.twilio_phone_number, account_sid=cfg.twilio_account_sid,
                cooldown_sec=0,
            )
            if not ok_inb:
                return Response(
                    content='<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Reject reason="busy" />\n</Response>\n',
                    media_type="text/xml",
                )
            if admit_status == "reused" and issued_exp != exp_ts:
                ws_token = mint_ws_setup_token(cfg.twilio_auth_token, raw_sid, issued_exp)
            ws_param_xml = f'\n      <Parameter name="wsToken" value={quoteattr(ws_token)} />'

        primary_lang = cfg.language_profiles[0]
        greeting = (
            "DispatchZero demonstration prototype. No real crews are dispatched; for life safety emergencies dial 911. "
            "Tell me your location and the hazard, or press nine at any time to switch languages."
        )
        xml = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<Response>\n"
            f"  <Connect action={quoteattr(cfg.connect_action_url)}>\n"
            "    <ConversationRelay\n"
            f"      url={quoteattr(cfg.ws_url)}\n"
            f"      welcomeGreeting={quoteattr(greeting)}\n"
            '      welcomeGreetingInterruptible="any"\n'
            f"      language={quoteattr(primary_lang.code)}\n"
            f"      ttsProvider={quoteattr(primary_lang.tts_provider)}\n"
            f"      voice={quoteattr(primary_lang.voice)}\n"
            f"      transcriptionProvider={quoteattr(primary_lang.transcription_provider)}\n"
            f"      speechModel={quoteattr(primary_lang.speech_model)}\n"
            f"      hints={quoteattr(primary_lang.hints)}\n"
            '      turnDetection="true"\n'
            '      includeInPrompt="turn-state"\n'
            '      partialPrompts="true"\n'
            '      dtmfDetection="true"\n'
            '      reportInputDuringAgentSpeech="any"\n'
            '      interruptible="any"\n'
            '      interruptSensitivity="high"\n'
            '      echoPromptFiltering="true"\n'
            '      ignoreBackchannel="true"\n'
            '      events="speaker-events tokens-played config-updated">\n'
            "      <Failover>\n"
            '        <Language code="en-US" ttsProvider="Google" voice="en-US-Journey-O" transcriptionProvider="Google" speechModel="telephony" />\n'
            "      </Failover>\n"
            '      <Parameter name="app" value="dispatchzero" />\n'
            f"{ws_param_xml.lstrip(chr(10)) + chr(10) if ws_param_xml else ''}"
            "    </ConversationRelay>\n"
            "  </Connect>\n"
            "</Response>\n"
        )
        return Response(content=xml, media_type="text/xml")

    @app.post("/connect-action")
    async def connect_action(request: Request) -> Response:
        params = await _read_bounded_form(request)
        if not verify_twilio_signature(request, params, cfg):
            raise HTTPException(status_code=403, detail="Invalid Twilio signature")

        raw_sid = str(params.get("CallSid") or "").strip()
        call_sid = raw_sid if _VALID_TWILIO_CA_SID_RE.fullmatch(raw_sid) else ""
        hangup_only = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            "<Response>\n"
            "  <Say>Thank you for trying the DispatchZero prototype. Goodbye.</Say>\n"
            "  <Hangup />\n"
            "</Response>\n"
        )
        if not call_sid:
            return Response(content=hangup_only, media_type="text/xml")

        db: DispatchDB = request.app.state.db
        call_row = await asyncio.to_thread(db.get_call, call_sid)
        if call_row is None:
            return Response(content=hangup_only, media_type="text/xml")

        handoff_raw = params.get("HandoffData", "")
        handoff: dict[str, Any] = {}
        if handoff_raw:
            try:
                parsed = json.loads(handoff_raw)
                if not isinstance(parsed, dict):
                    return Response(content=hangup_only, media_type="text/xml")
                handoff = parsed
            except (json.JSONDecodeError, ValueError, RecursionError):
                return Response(content=hangup_only, media_type="text/xml")

        if "reasonCode" in handoff and not isinstance(handoff["reasonCode"], str):
            return Response(content=hangup_only, media_type="text/xml")
        raw_reason_val = handoff.get("reasonCode")
        raw_reason = raw_reason_val.strip() if isinstance(raw_reason_val, str) else ""
        reason_code = raw_reason if raw_reason in _ALLOWED_REASON_CODES else ""

        incident_id = ""
        if "incidentId" in handoff:
            raw_inc_val = handoff["incidentId"]
            if not isinstance(raw_inc_val, str):
                return Response(content=hangup_only, media_type="text/xml")
            raw_inc = raw_inc_val.strip()
            if (
                not raw_inc
                or not VALID_INCIDENT_RE.fullmatch(raw_inc)
                or call_row.get("incident_id") != raw_inc
            ):
                return Response(content=hangup_only, media_type="text/xml")
            inc_row = await asyncio.to_thread(db.get_incident, raw_inc, is_simulator=False)
            if inc_row is None:
                return Response(content=hangup_only, media_type="text/xml")
            incident_id = raw_inc
        else:
            db_inc = call_row.get("incident_id")
            if isinstance(db_inc, str) and VALID_INCIDENT_RE.fullmatch(db_inc):
                inc_row = await asyncio.to_thread(db.get_incident, db_inc, is_simulator=False)
                if inc_row is not None:
                    incident_id = db_inc

        raw_status = str(params.get("CallStatus") or "").strip().lower()
        call_status = raw_status if raw_status in _ALLOWED_CALL_STATUSES else ""

        safe_handoff = {"reasonCode": reason_code, "incidentId": incident_id}
        hub: HubManager = request.app.state.hub
        await hub.broadcast(
            {
                "type": "connect_action",
                "callSid": mask_call_sid(call_sid),
                "callStatus": call_status,
                "handoff": safe_handoff,
            }
        )

        if (
            cfg.supervisor_phone_number
            and validate_e164(cfg.supervisor_phone_number)
            and reason_code in {"supervisor-escalation", "dtmf-supervisor-handoff"}
        ):
            xfer_auth = await asyncio.to_thread(
                db.consume_transfer_authorization, call_sid, reason_code,
                incident_id if "incidentId" in handoff else "", cfg.supervisor_phone_number,
            )
        else:
            xfer_auth = None

        if xfer_auth:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                "<Response>\n"
                "  <Say>Transferring you to the prototype demonstration supervisor line now.</Say>\n"
                f'  <Dial timeLimit="300">{escape(cfg.supervisor_phone_number)}</Dial>\n'
                "</Response>\n"
            )
        elif incident_id:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                "<Response>\n"
                "  <Say>Your simulated emergency dispatch ticket has been recorded. Remember this is a demonstration prototype. Goodbye.</Say>\n"
                "  <Hangup />\n"
                "</Response>\n"
            )
        else:
            xml = hangup_only
        return Response(content=xml, media_type="text/xml")

    async def _invalidate_board_cache(app_obj: FastAPI) -> None:
        cache = app_obj.state.board_cache
        async with cache["lock"]:
            cache["epoch"] += 1
            for tier_key in ("public", "operator"):
                cache[tier_key]["ts"] = 0.0
                cache[tier_key]["payload"] = None

    async def _run_relay_socket(websocket: WebSocket, *, is_simulator: bool) -> None:
        await websocket.accept()
        db: DispatchDB = websocket.app.state.db
        hub: HubManager = websocket.app.state.hub
        http_client: httpx.AsyncClient = websocket.app.state.http
        llm: Any = websocket.app.state.llm

        async def _push_hud(payload: dict[str, Any]) -> None:
            await hub.broadcast(payload)

        async def _on_board_change(info: dict[str, Any]) -> None:
            await _invalidate_board_cache(websocket.app)
            await hub.broadcast({"type": "board_updated", "tool": str(info.get("tool", ""))[:40]})

        executor = ToolExecutor(
            db=db,
            settings=cfg,
            http_client=http_client,
            on_state_change=_on_board_change,
            is_simulator=is_simulator,
        )
        session = DispatchCallSession(
            websocket=websocket,
            db=db,
            settings=cfg,
            llm=llm,
            tool_executor=executor,
            broadcast_hud=_push_hud,
            is_simulator=is_simulator,
        )
        frame_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=2)
        idle_timeout = 180.0 if is_simulator else 300.0
        session_deadline = time.monotonic() + (600.0 if is_simulator else 900.0)
        pre_setup_deadline = time.monotonic() + 10.0
        terminal = asyncio.create_task(session.terminal.wait())
        receive = None
        try:
            while True:
                if session.ended:
                    break
                remaining = session_deadline - time.monotonic()
                if remaining <= 0:
                    try:
                        await websocket.send_json({"type": "end", "handoffData": '{"reasonCode":"session-timeout"}'})
                        await websocket.close(code=1000)
                    except Exception:
                        pass
                    break
                if not session.setup_done:
                    setup_rem = pre_setup_deadline - time.monotonic()
                    if setup_rem <= 0:
                        try:
                            await websocket.send_json({"type": "end", "handoffData": '{"reasonCode":"setup-timeout"}'})
                            await websocket.close(code=1008)
                        except Exception:
                            pass
                        break
                    wait_cap = min(setup_rem, remaining)
                else:
                    wait_cap = min(idle_timeout, remaining)
                try:
                    receive = asyncio.create_task(websocket.receive())
                    done, _ = await asyncio.wait({receive, terminal}, timeout=wait_cap,
                                                 return_when=asyncio.FIRST_COMPLETED)
                    if terminal in done or session.ended:
                        break
                    if receive not in done:
                        raise asyncio.TimeoutError
                    ws_ev = receive.result()
                except asyncio.TimeoutError:
                    reason = "setup-timeout" if not session.setup_done else "idle-timeout"
                    code = 1008 if not session.setup_done else 1000
                    try:
                        await websocket.send_json({"type": "end", "handoffData": json.dumps({"reasonCode": reason})})
                        await websocket.close(code=code)
                    except Exception:
                        pass
                    break
                if ws_ev.get("type") == "websocket.disconnect":
                    break
                if not frame_limiter.allow("ws"):
                    await websocket.close(code=1008)
                    break
                if ws_ev.get("bytes") is not None:
                    await websocket.close(code=1003)
                    break
                raw_text = ws_ev.get("text")
                if raw_text is None:
                    continue
                if len(raw_text.encode("utf-8")) > 8192:
                    await websocket.close(code=1009)
                    break
                try:
                    raw_msg = json.loads(raw_text)
                except (json.JSONDecodeError, ValueError, RecursionError):
                    raw_msg = None
                if not session.setup_done and (not isinstance(raw_msg, dict) or raw_msg.get("type") != "setup"):
                    await websocket.close(code=1008)
                    break
                if isinstance(raw_msg, dict):
                    await session.handle_message(raw_msg)
                    if not session.setup_done:
                        await websocket.close(code=1008)
                        break
            if session.terminal.is_set():
                await websocket.close(code=1000)
        except (WebSocketDisconnect, RuntimeError):
            pass
        except Exception as exc:
            logger.warning("Relay WS terminated abnormally (%s): %s", type(exc).__name__, exc)
            await _safe_close_ws(websocket)
        finally:
            tasks = [terminal] if receive is None else [terminal, receive]
            for task in tasks:
                task.cancel()
            # ASGI disconnect cancellation must not abandon committed tool work.
            with CancelScope(shield=True):
                await asyncio.gather(*tasks, return_exceptions=True)
                await session.close()

    @app.websocket("/ws/call")
    async def ws_call(websocket: WebSocket) -> None:
        if not cfg.require_twilio_signature or not verify_websocket_twilio_signature(websocket, cfg):
            await websocket.close(code=1008)
            return
        call_lock: asyncio.Lock = websocket.app.state.call_lock
        call_active: dict[str, int] = websocket.app.state.call_active
        acquired = False
        async with call_lock:
            if call_active["total"] < 32:
                call_active["total"] += 1
                acquired = True
        if not acquired:
            await websocket.close(code=1008)
            return
        try:
            await _run_relay_socket(websocket, is_simulator=False)
        finally:
            with CancelScope(shield=True):
                async with call_lock:
                    call_active["total"] = max(0, call_active["total"] - 1)

    @app.websocket("/ws/sim")
    async def ws_sim(websocket: WebSocket) -> None:
        if cfg.require_twilio_signature or cfg.enable_outbound_calls or not verify_sim_origin(websocket, cfg):
            await websocket.close(code=1008)
            return
        client_obj = getattr(websocket, "client", None)
        hdrs_obj = getattr(websocket, "headers", {})
        peer_host = client_obj.host if client_obj else None
        client_ip = extract_client_ip(peer_host, hdrs_obj.get("x-forwarded-for"))
        if not websocket.app.state.sim_limiter.allow(client_ip):
            await websocket.close(code=1008)
            return
        sim_lock: asyncio.Lock = websocket.app.state.sim_lock
        sim_active: dict[str, Any] = websocket.app.state.sim_active
        acquired = False
        async with sim_lock:
            ip_count = sim_active["by_ip"].get(client_ip, 0)
            if sim_active["total"] >= 16 or (client_ip != "unknown" and ip_count >= 4):
                acquired = False
            else:
                sim_active["total"] += 1
                sim_active["by_ip"][client_ip] = ip_count + 1
                acquired = True
        if not acquired:
            await websocket.close(code=1008)
            return
        try:
            await _run_relay_socket(websocket, is_simulator=True)
        finally:
            async with sim_lock:
                sim_active["total"] = max(0, sim_active["total"] - 1)
                rem = sim_active["by_ip"].get(client_ip, 1) - 1
                if rem > 0:
                    sim_active["by_ip"][client_ip] = rem
                else:
                    sim_active["by_ip"].pop(client_ip, None)

    @app.websocket("/ws/hud")
    async def ws_hud(websocket: WebSocket) -> None:
        hub: HubManager = websocket.app.state.hub
        db: DispatchDB = websocket.app.state.db
        client_obj = getattr(websocket, "client", None)
        hdrs_obj = getattr(websocket, "headers", {})
        peer_host = client_obj.host if client_obj else None
        client_ip = extract_client_ip(peer_host, hdrs_obj.get("x-forwarded-for"))
        op_hdr = hdrs_obj.get("x-operator-token") or ""
        op_ok = constant_time_equal(op_hdr, cfg.outbound_operator_token)

        def _build_snapshot() -> dict[str, Any]:
            snap = db.get_board_snapshot(operator_authorized=op_ok, limit=30)
            return {
                "type": "snapshot",
                "generation": snap["generation"],
                "incidents": snap["incidents"],
                "units": snap["units"],
                "calls": snap["calls"],
                "receipts": snap["receipts"],
            }

        if not await hub.connect_with_snapshot(
            websocket, _build_snapshot, client_ip=client_ip, operator_authorized=op_ok
        ):
            return
        try:
            frames = 0
            while True:
                await websocket.receive_text()
                frames += 1
                if frames > 16:
                    await _safe_close_ws(websocket)
                    break
        except Exception:
            pass
        finally:
            hub.disconnect(websocket)

    @app.get("/api/incidents")
    async def api_incidents(request: Request) -> dict[str, Any]:
        db: DispatchDB = request.app.state.db
        cache = request.app.state.board_cache
        provided_op = request.headers.get("X-Operator-Token") or ""
        op_ok = constant_time_equal(provided_op, cfg.outbound_operator_token)
        tier_key = "operator" if op_ok else "public"
        tier = cache[tier_key]
        # A cancelled reader releases the lock without cancelling other readers.
        # Invalidation never waits on an in-progress database read.
        async with tier["fill_lock"]:
            while True:
                async with cache["lock"]:
                    if tier["payload"] is not None and time.monotonic() - tier["ts"] < 0.25:
                        return tier["payload"]
                    epoch = cache["epoch"]
                payload = await asyncio.to_thread(db.get_board_snapshot, operator_authorized=op_ok, limit=30)
                async with cache["lock"]:
                    if cache["epoch"] != epoch:
                        continue
                    tier["ts"] = time.monotonic()
                    tier["payload"] = payload
                    return payload

    @app.post("/api/outbound-call")
    async def api_outbound_call(request: Request) -> JSONResponse:
        if not cfg.enable_outbound_calls:
            raise HTTPException(status_code=403, detail="Outbound demonstration calling is disabled.")
        peer_host = request.client.host if request.client else None
        client_ip = extract_client_ip(peer_host, request.headers.get("x-forwarded-for"))
        op_auth_limiter: SlidingWindowRateLimiter = request.app.state.op_auth_limiter
        provided_op_token = request.headers.get("X-Operator-Token") or ""
        if not constant_time_equal(provided_op_token, cfg.outbound_operator_token):
            if not op_auth_limiter.allow(client_ip):
                raise HTTPException(status_code=429, detail="Too many failed operator authentication attempts.")
            raise HTTPException(status_code=403, detail="Valid X-Operator-Token header required for outbound dialing.")
        raw_body = await _read_bounded_bytes(request, max_bytes=_MAX_WEBHOOK_BODY_BYTES)
        try:
            raw_obj = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
            raise HTTPException(status_code=400, detail="Invalid JSON request body.") from None
        if not isinstance(raw_obj, dict):
            raise HTTPException(status_code=422, detail="JSON body must be an object.")
        try:
            body = OutboundCallRequest.model_validate(raw_obj)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors()) from None
        if not body.consent:
            raise HTTPException(
                status_code=400,
                detail="Explicit recipient consent confirmation is required before dialing.",
            )
        target = body.to.strip()
        if not validate_outbound_phone(target):
            raise HTTPException(
                status_code=422,
                detail="Outbound demo calls support non-premium US/CA (+1) geographic numbers only.",
            )

        limiter: SlidingWindowRateLimiter = request.app.state.limiter
        if not limiter.allow(client_ip):
            raise HTTPException(
                status_code=429,
                detail="Outbound call rate limit exceeded. Try again in a few minutes.",
            )

        if not cfg.twilio_rest_configured:
            return JSONResponse(
                status_code=503,
                content={
                    "ok": False,
                    "configured": False,
                    "detail": (
                        "Live PSTN calling awaits Twilio credentials in server environment; "
                        "use the built-in Browser ConversationRelay Simulator on / to test live over WebSocket."
                    ),
                },
            )

        db: DispatchDB = request.app.state.db
        ok_slot, slot_info = await asyncio.to_thread(
            db.reserve_outbound_slot,
            target,
            cfg.max_daily_outbound_calls,
            cfg.outbound_dest_cooldown_sec,
        )
        if not ok_slot:
            detail = (
                "Daily outbound demonstration budget reached. Use the Browser Simulator instead."
                if slot_info == "daily_cap"
                else "Destination cooldown active. Wait before re-dialing the same number."
            )
            raise HTTPException(status_code=429, detail=detail)

        url = (
            f"https://api.twilio.com/2010-04-01/Accounts/"
            f"{cfg.twilio_account_sid}/Calls.json"
        )
        http_client: httpx.AsyncClient = request.app.state.http
        try:
            resp = await http_client.post(
                url,
                data={
                    "To": target,
                    "From": cfg.twilio_phone_number,
                    "Url": f"{cfg.public_base_url.rstrip('/')}/twiml",
                    "Method": "POST",
                    "TimeLimit": "300",
                },
                auth=(cfg.twilio_account_sid, cfg.twilio_auth_token),
                timeout=10.0,
            )
        except httpx.TimeoutException:
            # Ambiguous outcome: keep reservation so timeouts cannot bypass cap/cooldown.
            raise HTTPException(
                status_code=504,
                detail="Upstream Twilio REST request timed out; slot retained for safety.",
            )
        except httpx.RequestError:
            raise HTTPException(
                status_code=502,
                detail="Upstream Twilio REST request failed; slot retained for safety.",
            )
        if resp.status_code not in (200, 201):
            if resp.status_code in (400, 401, 403, 404, 422):
                await asyncio.to_thread(db.release_outbound_slot, slot_info)
            err_code: int | str = "unknown"
            try:
                raw_code = resp.json().get("code")
                if isinstance(raw_code, int) and not isinstance(raw_code, bool):
                    err_code = raw_code
            except Exception:
                pass
            logger.warning("Twilio outbound API rejected status=%s code=%s", resp.status_code, err_code)
            raise HTTPException(
                status_code=502,
                detail=f"Twilio API rejected request (status {resp.status_code}). Check number verification in Trial mode.",
            )
        try:
            call_data = resp.json()
        except ValueError:
            raise HTTPException(status_code=502, detail="Twilio API returned malformed JSON response.")
        if not isinstance(call_data, dict):
            raise HTTPException(status_code=502, detail="Twilio API returned invalid response object.")
        call_sid = str(call_data.get("sid") or "").strip()
        if not _VALID_TWILIO_CA_SID_RE.fullmatch(call_sid):
            raise HTTPException(status_code=502, detail="Twilio API response missing valid Call SID.")
        await asyncio.to_thread(db.finalize_outbound_slot, slot_info, call_sid)
        if body.sms_consent and cfg.max_daily_live_sms > 0:
            await asyncio.to_thread(db.record_sms_opt_in, target, call_sid, "outbound_operator_sms_consent")
        raw_status = call_data.get("status")
        norm_status = raw_status.strip().lower() if isinstance(raw_status, str) else ""
        safe_status = norm_status if norm_status in _ALLOWED_CALL_STATUSES else "queued"
        return JSONResponse(
            status_code=201,
            content={"ok": True, "callSid": call_sid, "status": safe_status},
        )

    @app.post("/api/admin/reset-board")
    async def api_admin_reset_board(request: Request) -> JSONResponse:
        peer_host = request.client.host if request.client else None
        client_ip = extract_client_ip(peer_host, request.headers.get("x-forwarded-for"))
        op_auth_limiter: SlidingWindowRateLimiter = request.app.state.op_auth_limiter
        provided_op_token = request.headers.get("X-Operator-Token") or ""
        if not cfg.outbound_operator_token or not constant_time_equal(provided_op_token, cfg.outbound_operator_token):
            if not op_auth_limiter.allow(client_ip):
                raise HTTPException(status_code=429, detail="Too many failed operator authentication attempts.")
            raise HTTPException(status_code=403, detail="Valid X-Operator-Token header required to reset the demo board.")
        db: DispatchDB = request.app.state.db
        hub: HubManager = request.app.state.hub
        summary = await asyncio.to_thread(db.reset_demo_board)
        await _invalidate_board_cache(request.app)
        await hub.broadcast({"type": "board_updated", "tool": "admin_reset_board"})
        return JSONResponse(status_code=200, content=summary)

    return app


app = create_app()
