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
from xml.sax.saxutils import escape, quoteattr

import httpx
from fastapi import FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from app.config import Settings
from app.cr_protocol import DispatchCallSession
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
from app.tools import ToolExecutor

logger = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

_VALID_TWILIO_CA_SID_RE = re.compile(r"^CA[0-9a-fA-F]{32}$", re.ASCII)
_ALLOWED_CALL_STATUSES = frozenset({"queued", "ringing", "in-progress", "completed", "busy", "failed", "no-answer", "canceled"})
_ALLOWED_REASON_CODES = frozenset({"supervisor-escalation", "dtmf-supervisor-handoff", "completed"})
_MAX_WEBHOOK_BODY_BYTES = 16_384


async def _read_bounded_form(request: Request, max_bytes: int = _MAX_WEBHOOK_BODY_BYTES) -> dict[str, str]:
    """Enforce strict request body limit before Starlette parses form parameters."""
    raw_len = request.headers.get("content-length")
    if raw_len is not None:
        try:
            if int(raw_len) > max_bytes:
                raise HTTPException(status_code=413, detail="Webhook payload too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from None
    body = await request.body()
    if len(body) > max_bytes:
        raise HTTPException(status_code=413, detail="Webhook payload too large")
    form = await request.form()
    return {str(k): str(v) for k, v in form.items()}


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
    def __init__(self, ws: WebSocket, max_queue_size: int, client_ip: str = "unknown") -> None:
        self.ws = ws
        self.client_ip = client_ip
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
        self._history: deque[tuple[int, str]] = deque(maxlen=max(1, max_queue_size - 1))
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
        encoded = json.dumps(payload)
        self._seq += 1
        self._history.append((self._seq, encoded))
        for client in list(self._clients.values()):
            try:
                client.queue.put_nowait(encoded)
            except asyncio.QueueFull:
                self._evict_locked(client)

    async def connect(self, ws: WebSocket, client_ip: str = "unknown") -> bool:
        await ws.accept()
        rejected = False
        async with self._lock:
            if len(self._clients) + self._pending_clients >= self._max_clients or (
                client_ip != "unknown" and self._count_ip_locked(client_ip) >= self._max_clients_per_ip
            ):
                rejected = True
            else:
                client = _HudClient(ws, self._max_queue_size, client_ip=client_ip)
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
    ) -> bool:
        await ws.accept()
        reserved = False
        async with self._lock:
            if len(self._clients) + self._pending_clients >= self._max_clients or (
                client_ip != "unknown" and self._count_ip_locked(client_ip) >= self._max_clients_per_ip
            ):
                full = True
                snap_start_seq = self._seq
            else:
                full = False
                self._pending_clients += 1
                self._pending_by_ip[client_ip] = self._pending_by_ip.get(client_ip, 0) + 1
                reserved = True
                snap_start_seq = self._seq
        if full:
            await _safe_close_ws(ws)
            return False
        try:
            snap = await asyncio.to_thread(snapshot_builder)
            snap_text = json.dumps(snap)
            overflowed = False
            async with self._lock:
                client = _HudClient(ws, self._max_queue_size, client_ip=client_ip)
                try:
                    client.queue.put_nowait(snap_text)
                    for ev_seq, ev_text in self._history:
                        if ev_seq > snap_start_seq:
                            client.queue.put_nowait(ev_text)
                except asyncio.QueueFull:
                    overflowed = True
                if not overflowed:
                    self._clients[ws] = client
                    client.task = asyncio.create_task(self._pump(client))
                    self._pending_clients = max(0, self._pending_clients - 1)
                    rem = self._pending_by_ip.get(client_ip, 1) - 1
                    if rem > 0:
                        self._pending_by_ip[client_ip] = rem
                    else:
                        self._pending_by_ip.pop(client_ip, None)
                    reserved = False
            if overflowed:
                await _safe_close_ws(ws)
                return False
            return True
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
    cfg = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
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
        app.state.board_cache = {"ts": 0.0, "payload": None, "lock": asyncio.Lock()}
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
        to_phone = str(params.get("To") or "").strip()[:32]
        direction = str(params.get("Direction") or "inbound").strip()[:32] or "inbound"
        stir_verstat = str(params.get("StirVerstat") or "").strip()[:64]

        if cfg.require_twilio_signature:
            call_key = raw_sid or f"ANON-{int(time.time() * 1000)}"
            ok_inb, _ = await asyncio.to_thread(db.reserve_inbound_call, call_key, from_phone)
            if not ok_inb:
                return Response(
                    content='<?xml version="1.0" encoding="UTF-8"?>\n<Response>\n  <Reject reason="busy" />\n</Response>\n',
                    media_type="text/xml",
                )

        ws_param_xml = ""
        if cfg.twilio_auth_token and validate_call_sid(raw_sid):
            exp_ts = int(time.time()) + 300
            ws_token = mint_ws_setup_token(cfg.twilio_auth_token, raw_sid, exp_ts)
            await asyncio.to_thread(
                db.store_twiml_handshake,
                raw_sid,
                from_phone,
                to_phone,
                direction,
                stir_verstat,
                hash_token(ws_token),
                exp_ts,
            )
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
            cache["ts"] = 0.0
            cache["payload"] = None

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
        try:
            while True:
                remaining = session_deadline - time.monotonic()
                if remaining <= 0:
                    try:
                        await websocket.send_json({"type": "end", "handoffData": '{"reasonCode":"session-timeout"}'})
                        await websocket.close(code=1000)
                    except Exception:
                        pass
                    break
                try:
                    ws_ev = await asyncio.wait_for(websocket.receive(), timeout=min(idle_timeout, remaining))
                except asyncio.TimeoutError:
                    try:
                        await websocket.send_json({"type": "end", "handoffData": '{"reasonCode":"idle-timeout"}'})
                        await websocket.close(code=1000)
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
                    continue
                if isinstance(raw_msg, dict):
                    await session.handle_message(raw_msg)
        except (WebSocketDisconnect, RuntimeError):
            pass
        except Exception as exc:
            logger.warning("Relay WS terminated abnormally (%s): %s", type(exc).__name__, exc)
            await _safe_close_ws(websocket)
        finally:
            await session.close()

    @app.websocket("/ws/call")
    async def ws_call(websocket: WebSocket) -> None:
        if not verify_websocket_twilio_signature(websocket, cfg):
            await websocket.close(code=1008)
            return
        await _run_relay_socket(websocket, is_simulator=False)

    @app.websocket("/ws/sim")
    async def ws_sim(websocket: WebSocket) -> None:
        if not verify_sim_origin(websocket, cfg):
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

        def _build_snapshot() -> dict[str, Any]:
            return {
                "type": "snapshot",
                "incidents": db.list_incidents(redact_phones=True, limit=30),
                "units": db.list_units(),
                "calls": db.list_calls(limit=20, redact_phones=True),
                "receipts": db.list_sms_receipts(limit=20, redact_phones=True),
            }

        if not await hub.connect_with_snapshot(websocket, _build_snapshot, client_ip=client_ip):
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
        now = time.monotonic()
        async with cache["lock"]:
            if cache["payload"] is not None and (now - cache["ts"]) < 0.25:
                return cache["payload"]
        payload = await asyncio.to_thread(
            lambda: {
                "incidents": db.list_incidents(redact_phones=True, limit=30),
                "units": db.list_units(),
                "calls": db.list_calls(limit=20, redact_phones=True),
                "receipts": db.list_sms_receipts(limit=20, redact_phones=True),
            }
        )
        async with cache["lock"]:
            cache["ts"] = time.monotonic()
            cache["payload"] = payload
        return payload

    @app.post("/api/outbound-call")
    async def api_outbound_call(body: OutboundCallRequest, request: Request) -> JSONResponse:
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
        if body.sms_consent:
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
