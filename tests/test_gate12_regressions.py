"""Deterministic Gate-12 regressions using real sessions and temporary SQLite files."""

import asyncio
import json
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from signed_fixture import grant
from app.config import Settings
from app.cr_protocol import DispatchCallSession
from app.db import DispatchDB
from app.llm import StreamEvent
from app.main import create_app
from app.tools import ToolExecutor

SID = "CA" + "5" * 32
PHONE = "+14158901234"
TARGET = "+14158909999"


def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "test.db"), require_twilio_signature=False,
        twilio_account_sid="AC" + "0" * 32, twilio_auth_token="offline-" + "test-placeholder",
        twilio_phone_number="+14158900000", supervisor_phone_number=TARGET, max_daily_live_sms=20,
        vertex_adc_primary="", vertex_adc_fallback="", outbound_operator_token="offline-" + "operator",
    )


class Relay:
    def __init__(self):
        self.frames = []

    async def send_json(self, payload):
        self.frames.append(payload)


async def setup(cfg, db, llm, http, ws):
    cfg.require_twilio_signature = True
    session = DispatchCallSession(
        websocket=ws, db=db, settings=cfg, llm=llm,
        tool_executor=ToolExecutor(db, cfg, http), broadcast_hud=AsyncMock(),
    )
    await session.handle_message({"type": "setup", "callSid": SID, "from": PHONE, "to":cfg.twilio_phone_number, "direction":"inbound", "accountSid":cfg.twilio_account_sid, "customParameters": grant(cfg, db, SID, PHONE)})
    assert session.setup_done
    return session


@pytest.mark.parametrize("phase", ["reservation", "post", "receipt", "link"])
async def test_barge_in_during_real_tool_and_close(tmp_path, monkeypatch, phase):
    cfg = settings(tmp_path)
    db = DispatchDB(cfg.db_path)
    old = db.create_or_merge_incident(PHONE, "Riverside", "gas_leak", "HIGH", "first")["incident_id"]
    entered, release = asyncio.Event(), threading.Event()
    loop = asyncio.get_running_loop()

    def pause():
        loop.call_soon_threadsafe(entered.set)
        assert release.wait(5)

    if phase != "post":
        method = {"reservation": "reserve_live_sms_slot", "receipt": "record_sms_receipt",
                  "link": "update_call_metrics"}[phase]
        original = getattr(db, method)

        def barrier(*args, **kwargs):
            if phase != "link" or kwargs.get("incident_id") == old:
                pause()
            return original(*args, **kwargs)

        monkeypatch.setattr(db, method, barrier)

    async def post(*args, **kwargs):
        if phase == "post":
            await asyncio.to_thread(pause)
        return httpx.Response(201, json={"sid": "SM" + "5" * 32})

    class Model:
        async def stream_turn(self, *, contents, tool_runner, **kwargs):
            if contents[-1]["parts"][0]["text"] == "first":
                await tool_runner("send_caller_sms_receipt", {"incident_id": old})
            else:
                await tool_runner("create_or_merge_incident", {"location": "Midtown", "hazard_type": "fire"})
            yield StreamEvent(kind="done")

    http = AsyncMock()
    http.post.side_effect = post
    session = await setup(cfg, db, Model(), http, Relay())
    await session.handle_message({"type": "dtmf", "digit": "2"})
    await session.handle_message({"type": "prompt", "voicePrompt": "first"})
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        await session.handle_message({"type": "interrupt"})
        await session.handle_message({"type": "prompt", "voicePrompt": "second"})
        await session.turn_task
        current = session.active_incident_id
        assert current and current != old
        closing = asyncio.create_task(session.close())
        await asyncio.sleep(0)
        assert not closing.done()
    finally:
        release.set()
    await asyncio.wait_for(closing, timeout=3)
    assert session.active_incident_id == db.get_call(SID)["incident_id"] == current
    assert not session._bg_tasks
    receipt, = db.list_sms_receipts()
    assert receipt["delivery_mode"] == "QUEUED_TWILIO" and receipt["incident_id"] == old
    assert http.post.await_count == 1
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM live_sms_slots").fetchone()[0] == 1


@pytest.mark.parametrize("phase", ["commit", "end"])
async def test_model_handoff_survives_interrupt_and_disconnect(tmp_path, monkeypatch, phase):
    cfg = settings(tmp_path)
    db = DispatchDB(cfg.db_path)
    entered, release = asyncio.Event(), threading.Event()
    loop = asyncio.get_running_loop()
    original = db.grant_transfer_authorization

    def grant(*args, **kwargs):
        if phase == "commit":
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(5)
        return original(*args, **kwargs)

    monkeypatch.setattr(db, "grant_transfer_authorization", grant)

    class Model:
        async def stream_turn(self, *, tool_runner, **kwargs):
            await tool_runner("escalate_to_supervisor", {"incident_id": "GENERAL", "reason": "please transfer"})
            yield StreamEvent(kind="text", text="Connecting.")
            yield StreamEvent(kind="done")

    class PausedRelay(Relay):
        async def send_json(self, payload):
            if payload["type"] == "end" and phase == "end":
                entered.set()
                assert await asyncio.to_thread(release.wait, 5)
            await super().send_json(payload)

    ws = PausedRelay()
    session = await setup(cfg, db, Model(), AsyncMock(), ws)
    await session.handle_message({"type": "prompt", "voicePrompt": "supervisor"})
    try:
        await asyncio.wait_for(entered.wait(), timeout=3)
        assert session.pending_handoff_reason == "please transfer"
        await session.handle_message({"type": "interrupt"})
        await session.handle_message({"type": "dtmf", "digit": "0"})
        closing = asyncio.create_task(session.close())
        await asyncio.sleep(0)
        assert not closing.done()
    finally:
        release.set()
    await asyncio.wait_for(closing, timeout=3)
    assert session.ended and session.pending_handoff_reason is None
    assert not session._bg_tasks and db.get_call_status(SID) == "HANDED_OFF"
    end, = [f for f in ws.frames if f["type"] == "end"]
    assert json.loads(end["handoffData"])["reasonCode"] == "supervisor-escalation"
    await session.handle_message({"type": "prompt", "voicePrompt": "again"})
    assert session.completed_turns == 1
    with sqlite3.connect(cfg.db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM transfer_slots").fetchone()[0] == 1
    assert db.consume_transfer_authorization(SID, "supervisor-escalation", "", TARGET)
    assert not db.consume_transfer_authorization(SID, "supervisor-escalation", "", TARGET)


def test_transfer_race_and_quota(tmp_path):
    cfg = settings(tmp_path)
    first, second = DispatchDB(cfg.db_path), DispatchDB(cfg.db_path)
    first.upsert_call(SID, "session", PHONE)
    args = (SID, "GENERAL", "dtmf-supervisor-handoff", TARGET)
    with ThreadPoolExecutor(2) as pool:
        assert sum(pool.map(lambda db: db.grant_transfer_authorization(*args), (first, second))) == 1
        callback = (SID, args[2], "", TARGET)
        assert not first.consume_transfer_authorization(*callback[:-1], PHONE)
        assert sum(pool.map(lambda db: db.consume_transfer_authorization(*callback), (first, second))) == 1
    other = "CA" + "6" * 32
    second.upsert_call(other, "other", PHONE)
    assert not second.grant_transfer_authorization(other, *args[1:])
    assert not second.consume_transfer_authorization(other, *callback[1:])
    assert second.get_call_status(other) == "ACTIVE"


def test_reset_during_concurrent_board_fill(tmp_path, monkeypatch):
    cfg = settings(tmp_path)
    app = create_app(cfg)
    started, release = threading.Event(), threading.Event()
    with TestClient(app) as client, ThreadPoolExecutor(6) as pool:
        db = app.state.db
        db.create_or_merge_incident(PHONE, "Midtown", "fire", "HIGH", "old")
        original = db.get_board_snapshot
        builds = []

        def snapshot(**kwargs):
            result = original(**kwargs)
            builds.append(result["generation"])
            if len(builds) == 1:
                started.set()
                assert release.wait(5)
            return result

        monkeypatch.setattr(db, "get_board_snapshot", snapshot)
        readers = [pool.submit(client.get, "/api/incidents") for _ in range(6)]
        try:
            assert started.wait(3)
            reset = client.post("/api/admin/reset-board", headers={"X-Operator-Token": cfg.outbound_operator_token})
            assert reset.status_code == 200
        finally:
            release.set()
        for reader in readers:
            data = reader.result(timeout=5).json()
            assert data["generation"] == 2
            assert {row["board_generation"] for row in data["incidents"]} == {2}
        assert builds == [1, 2]


def test_public_board_and_hud_privacy(tmp_path):
    cfg = settings(tmp_path)
    app = create_app(cfg)
    operator = {"X-Operator-Token": cfg.outbound_operator_token}
    canary = "PRIVATE-CANARY"
    with TestClient(app) as client:
        db = app.state.db
        db.upsert_call(SID, canary, PHONE)
        inc = db.create_or_merge_incident(PHONE, "Midtown " + canary, "fire", "HIGH", canary)
        db.record_sms_receipt(inc["incident_id"], PHONE, canary, "SIMULATED", call_sid=SID)
        assert canary not in client.get("/api/incidents").text
        assert canary in client.get("/api/incidents", headers=operator).text
        with client.websocket_connect("/ws/hud") as public, client.websocket_connect("/ws/hud", headers=operator) as private:
            assert canary not in public.receive_text()
            assert canary in private.receive_text()
            for kind in ("agent_done", "caller_final", "cr_error", "agent_token"):
                event = {"type": kind, "text": canary, "fullText": canary, "description": canary, "token": canary}
                client.portal.call(app.state.hub.broadcast, event)
                assert canary in private.receive_text()
            for kind in ("call_setup", "tool_call", "barge_in"):
                event = {"type": kind, "sessionId": canary, "utteranceUntilInterrupt": canary,
                         "result": {"details": canary, "location": canary}, "callType": canary}
                client.portal.call(app.state.hub.broadcast, event)
                msg = public.receive_json()
                assert msg["type"] == kind and canary not in json.dumps(msg)
                assert canary in private.receive_text()


def test_cluster_permissions_ttl_and_stale_receipts(tmp_path):
    db = DispatchDB(settings(tmp_path).db_path)
    first = db.create_or_merge_incident(PHONE, "Midtown A", "gas_leak", "HIGH", "private-A")
    other = db.create_or_merge_incident(TARGET, "Midtown B", "gas_leak", "HIGH", "private-B")
    key = first["incident_id"]
    assert key == other["incident_id"] and other["report_count"] == 2
    for phone, own, foreign in ((PHONE, "A", "B"), (TARGET, "B", "A")):
        result = db.lookup_sector_outages("Midtown", caller_phone=phone)
        assert "private-" + own in json.dumps(result)
        assert "private-" + foreign not in json.dumps(result)
    assert not db.escalate_incident(key, "denied", caller_phone=TARGET)["ok"]
    assert not db.dispatch_nearest_unit(key, "gas", caller_phone=TARGET)["ok"]
    unit = db.dispatch_nearest_unit(key, "gas", caller_phone=PHONE)["unit_id"]
    with sqlite3.connect(db.db_path) as conn:
        conn.execute("UPDATE units SET updated_at='2000-01-01' WHERE unit_id=?", (unit,))
    next_key = db.create_or_merge_incident(TARGET, "Riverside", "gas_leak", "HIGH", "another")["incident_id"]
    assert db.dispatch_nearest_unit(next_key, "gas")["unit_id"] == unit
    assert db.get_incident(key)["assigned_unit_id"] is None
    assert db.dispatch_nearest_unit(key, "gas")["queued"]
    db.upsert_call(SID, "test", PHONE)
    gen = db.get_board_generation()

    def record(_):
        return db.record_sms_receipt(key, PHONE, "demo", "SIMULATED", call_sid=SID, expected_board_generation=gen)

    with ThreadPoolExecutor(4) as pool:
        assert sum(r["ok"] for r in pool.map(record, range(8))) == 1
    db.reset_demo_board()
    assert not record(None)["ok"]
    assert not db.update_call_metrics(SID, incident_id="INC-1041", expected_board_generation=gen)
    assert not db.create_or_merge_incident(PHONE, "Midtown", "fire", "HIGH", "late", expected_board_generation=gen)["ok"]
    db.record_sms_receipt(key, PHONE, "late", "QUEUED_TWILIO", call_sid=SID,
                          expected_board_generation=gen, keep_audit_on_stale=True)
    assert len(db.list_sms_receipts()) == 1 and not db.get_board_snapshot()["receipts"]


async def test_unattested_sms_cannot_use_consent(tmp_path):
    cfg = settings(tmp_path)
    db = DispatchDB(cfg.db_path)
    http = AsyncMock()
    executor = ToolExecutor(db, cfg, http)
    key = db.create_or_merge_incident(PHONE, "Midtown", "fire", "HIGH", "test")["incident_id"]
    db.record_sms_opt_in(PHONE, SID, "dtmf_2_caller_opt_in")
    for call, attested in [(SID, False), ("CA" + "7" * 32, True)]:
        result = await executor.execute("send_caller_sms_receipt", {"incident_id": key}, PHONE,
                                        call_sid=call, caller_attested=attested)
        assert not result["ok"]
        assert not db.reserve_live_sms_slot(call, key, PHONE, 10, 0, caller_phone=PHONE, caller_attested=attested)[0]
    http.post.assert_not_awaited()
    with sqlite3.connect(db.db_path) as conn:
        assert not conn.execute("SELECT * FROM live_sms_slots").fetchall()


def test_upgrade_after_reset_preserves_board_and_duplicate_audit(tmp_path):
    path = settings(tmp_path).db_path
    db = DispatchDB(path)
    db.reset_demo_board()
    with sqlite3.connect(path) as conn:
        conn.execute("ALTER TABLE incidents DROP COLUMN board_generation")
        conn.execute("DROP INDEX idx_sms_receipts_call_inc_gen")
        conn.execute("ALTER TABLE sms_receipts DROP COLUMN board_generation")
        conn.execute("ALTER TABLE sms_receipts DROP COLUMN legacy_duplicate")
        for key in ("first", "second"):
            conn.execute(
                """INSERT INTO sms_receipts(receipt_id, incident_id, call_sid, phone_number,
                   message, delivery_mode, created_at) VALUES (?, 'INC-1041', ?, ?, 'test', 'SIMULATED', '2026')""",
                (key, SID, PHONE),
            )
    migrated = DispatchDB(path)
    snapshot = migrated.get_board_snapshot()
    assert snapshot["generation"] == 2 and len(snapshot["incidents"]) == 2
    assert len(snapshot["receipts"]) == 2
    assert not migrated.record_sms_receipt("INC-1041", PHONE, "test", "SIMULATED", call_sid=SID)["ok"]
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sms_receipts WHERE call_sid=?", (SID,)).fetchone()[0] == 2


async def test_chunk_limit_before_parse_and_duplicate_form_keys(tmp_path):
    from fastapi import HTTPException, Request
    from app.main import _read_bounded_form

    chunks = iter([b"a" * 16384, b"b"])

    async def receive():
        return {"type": "http.request", "body": next(chunks), "more_body": True}

    with pytest.raises(HTTPException) as error:
        await _read_bounded_form(Request({"type": "http", "headers": []}, receive))
    assert error.value.status_code == 413
    with TestClient(create_app(settings(tmp_path))) as client:
        assert client.post("/twiml", content=b"CallSid=x&Call%53id=y").status_code == 400


def test_handshake_retry_race_expiry_and_identity(tmp_path):
    from app.cr_protocol import _normalize_caller_phone, _verified_spoken_prefix
    path = settings(tmp_path).db_path
    db1, db2 = DispatchDB(path), DispatchDB(path)
    args = (SID, PHONE, TARGET, "inbound", "", "hash", 400, 100)
    with ThreadPoolExecutor(2) as pool:
        result = list(pool.map(lambda db: db.admit_and_issue_twiml_handshake(*args), (db1, db2)))
    assert sorted(r[1] for r in result) == ["created", "reused"]
    assert db1.consume_twiml_handshake(SID, "hash", 300)
    assert not db2.admit_and_issue_twiml_handshake(*args)[0]
    assert db1.consume_twiml_handshake(SID, "hash", 300) is None
    other = "CA" + "4" * 24 + SID[-8:]
    outbound = (other, PHONE, TARGET, "outbound-api", "", "hash", 400)
    assert db1.admit_and_issue_twiml_handshake(*outbound, 100)[0]
    assert not db2.admit_and_issue_twiml_handshake(*outbound, 401)[0]
    assert not db2.admit_and_issue_twiml_handshake("bad", *args[1:])[0]
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM twiml_handshakes").fetchone()[0] == 2
    assert _normalize_caller_phone("", SID) != _normalize_caller_phone("", other)
    assert _normalize_caller_phone(PHONE, SID, allow_unverified_e164=False) != PHONE
    assert _verified_spoken_prefix("Going there", "going th") == "Going th"
    assert _verified_spoken_prefix("x" * 60, "x" * 45 + "forged") is None


@pytest.mark.parametrize("stop_early", [True, False])
async def test_nested_stream_close_and_completion_deadline(stop_early):
    from contextlib import asynccontextmanager
    from app.llm import ADCState, VertexStreamingClient

    client = VertexStreamingClient(adc_primary="", round_completion_timeout_sec=0.05)
    client.adcs = [ADCState("test", "offline", "project", "", "", "")]
    client._get_token = AsyncMock(return_value="test")
    lifecycle = []

    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        async def aiter_lines(self):
            while True:
                yield 'data: {"candidates":[{"content":{"parts":[{"text":"part"}]}}]}'
                await asyncio.sleep(0.01)

    @asynccontextmanager
    async def stream(*args, **kwargs):
        lifecycle.append("opened")
        try:
            yield Response()
        finally:
            lifecycle.append("closed")

    client.http_client.stream = stream
    turn = client.stream_turn(system_prompt="test", contents=[], tool_declarations=[], tool_runner=AsyncMock())
    try:
        assert (await anext(turn)).text == "part"
        if stop_early:
            await turn.aclose()
        else:
            async with asyncio.timeout(1):
                with pytest.raises(TimeoutError):
                    async for _ in turn:
                        pass
        assert lifecycle == ["opened", "closed"]
    finally:
        await client.close()


async def test_unsigned_cannot_open_live_relay_even_with_forged_caller(tmp_path):
    from fastapi import WebSocketDisconnect

    cfg = settings(tmp_path)
    with TestClient(create_app(cfg, llm_override=object())) as client:
        with pytest.raises(WebSocketDisconnect) as refused:
            with client.websocket_connect("/ws/call"):
                pytest.fail("Unsigned live websocket accepted")
        assert refused.value.code == 1008
    db = DispatchDB(cfg.db_path)
    session = DispatchCallSession(
        websocket=Relay(), db=db, settings=cfg, llm=object(), broadcast_hud=AsyncMock(),
        tool_executor=ToolExecutor(db, cfg, AsyncMock()), is_simulator=False,
    )
    await session.handle_message({"type": "setup", "callSid": SID, "from": PHONE})
    assert not session.setup_done and not session.caller_attested
    assert db.get_call(SID) is None


def test_simulated_crew_type_allowlist_before_assignment_and_telemetry(tmp_path):
    from app.cr_protocol import _sanitize_tool_hud_result

    db = DispatchDB(settings(tmp_path).db_path)
    incident = db.create_or_merge_incident("SIM-01", "Riverside", "gas_leak", "HIGH", "test", is_simulator=True)
    for value in ("unknown-caller-data", "", None, ["electrical"]):
        result = db.dispatch_nearest_unit(incident["incident_id"], value, is_simulator=True)
        assert not result["ok"] and "unit_type" not in result
        assert not db.get_incident(incident["incident_id"], is_simulator=True)["assigned_unit_id"]
        assert _sanitize_tool_hud_result({"unit_type": value}) == {}
    assert _sanitize_tool_hud_result({"unit_type": "water"}) == {"unit_type": "water"}


@pytest.mark.parametrize("mode", ["SIMULATED", "FAILED_HTTP_400", "UNKNOWN_TRANSPORT", "QUEUED_TWILIO"])
async def test_retry_preserves_original_sms_outcome_without_sending(tmp_path, mode):
    cfg = settings(tmp_path)
    db = DispatchDB(cfg.db_path)
    sim = mode == "SIMULATED"
    phone = "SIM-01" if sim else PHONE
    key = db.create_or_merge_incident(phone, "Riverside", "gas_leak", "HIGH", "test", is_simulator=sim)["incident_id"]
    original = db.record_sms_receipt(key, phone, "private", mode, call_sid=SID)
    http = AsyncMock()
    executor = ToolExecutor(db, cfg, http, is_simulator=sim)
    repeat = await executor.execute("send_caller_sms_receipt", {"incident_id": key}, phone, SID, caller_attested=True)
    assert repeat["duplicate"] and repeat["delivery_mode"] == mode
    assert repeat["receipt_id"] == original["receipt_id"]
    assert "already sent" not in str(repeat) and "private" not in str(repeat)
    assert db.record_sms_receipt(key, phone, "discard", "SIMULATED", call_sid=SID) == repeat
    assert len(db.list_sms_receipts()) == 1
    http.post.assert_not_awaited()


def test_repeat_dispatch_uses_the_assigned_simulated_crew(tmp_path):
    from app.cr_protocol import _sanitize_tool_hud_result
    db = DispatchDB(settings(tmp_path).db_path)
    key = db.create_or_merge_incident("SIM-01", "Riverside", "gas_leak", "HIGH", "test", is_simulator=True)["incident_id"]
    first = db.dispatch_nearest_unit(key, "gas", is_simulator=True)
    second = db.dispatch_nearest_unit(key, "medical", is_simulator=True)
    assert second["already_dispatched"] and first["unit_id"] == "SIM-GAS-01"
    for result in (second, _sanitize_tool_hud_result(second)):
        assert result["unit_id"] == first["unit_id"]
        assert result["unit_type"] == "gas"
        assert result["callsign"] == first["callsign"] == "Sim HazMat Crew-01"
    assert db.get_incident(key, is_simulator=True)["assigned_unit_id"] == first["unit_id"]


def test_webhook_replay_stays_blocked_after_expiry_migration_and_pruning(tmp_path):
    path = settings(tmp_path).db_path
    db = DispatchDB(path)
    other = "CA" + "1"*32
    def admit(sid, time, caller=PHONE):
        return db.admit_and_issue_twiml_handshake(sid, caller, TARGET, "inbound", "", "hash", time+300, time)[0]
    assert admit(SID, 100)
    assert not admit(SID, 110, TARGET)
    assert db.consume_twiml_handshake(SID, "hash", 120)
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE admitted_call_digests")
    db = DispatchDB(path)
    assert admit(other, 180000)
    assert not admit(SID, 180010)
    db = DispatchDB(path)
    assert not admit(other, 370000)
    with sqlite3.connect(path) as conn:
        assert conn.execute("SELECT count(*) FROM admitted_call_digests WHERE length(digest)=32").fetchone()[0] == 2


def test_pruned_legacy_live_call_is_still_spent(tmp_path):
    path = settings(tmp_path).db_path
    db = DispatchDB(path)
    assert db.upsert_call(SID, "VX", PHONE, is_simulator=False)
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE admitted_call_digests")
    db = DispatchDB(path)
    assert not db.admit_and_issue_twiml_handshake(SID, PHONE, TARGET, "inbound", "", "hash", 370300, 370000)[0]


@pytest.mark.parametrize("direction", ["outbound-api", "inbound", "other"])
def test_signed_wrong_line_denied_before_admission_and_setup(tmp_path, direction):
    from twilio.request_validator import RequestValidator
    from signed_fixture import socket_headers
    origin = "https://voice.example.test"
    cfg = Settings(db_path=str(tmp_path / "signed.db"), public_base_url=origin, twilio_auth_token="test-auth-token",
                   twilio_phone_number=TARGET, twilio_account_sid="AC"+"0"*32, enable_outbound_calls=False, require_twilio_signature=True)
    app = create_app(cfg, llm_override=object())
    with TestClient(app) as client:
        params = {"AccountSid":cfg.twilio_account_sid, "CallSid": SID, "From": TARGET, "To": PHONE, "Direction": direction}
        sig = RequestValidator(cfg.twilio_auth_token).compute_signature(origin+"/twiml", params)
        assert "<Reject" in client.post("/twiml", data=params, headers={"X-Twilio-Signature": sig}).text
        db = app.state.db
        with sqlite3.connect(cfg.db_path) as conn:
            assert not conn.execute("SELECT * FROM admitted_call_digests").fetchall()
        params = grant(cfg, db, SID, TARGET, PHONE, direction)
        with client.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws:
            ws.send_json({"type":"setup", "callSid":SID, "direction":"inbound", "customParameters":params})
            assert ws.receive_json()["token"] == "Call route not authorized."
        assert db.get_call(SID) is None


async def test_unbound_outbound_is_not_an_attested_caller(tmp_path):
    cfg = settings(tmp_path)
    cfg.enable_outbound_calls = cfg.require_twilio_signature = True
    db, ws = DispatchDB(cfg.db_path), Relay()
    params = grant(cfg, db, SID, cfg.twilio_phone_number, PHONE, "outbound-api")
    session = DispatchCallSession(websocket=ws, db=db, settings=cfg, llm=object(), broadcast_hud=AsyncMock(),
                                  tool_executor=ToolExecutor(db, cfg, AsyncMock()))
    await session.handle_message({"type":"setup", "callSid": SID, "accountSid":cfg.twilio_account_sid, "from":cfg.twilio_phone_number, "to":PHONE, "direction":"outbound-api", "customParameters":params})
    assert not session.setup_done and not session.caller_attested and db.get_call(SID) is None


def test_signed_missing_destination_cannot_start_or_redeem_grant(tmp_path):
    import time
    from twilio.request_validator import RequestValidator
    from signed_fixture import socket_headers
    from app.security import hash_token, mint_ws_setup_token
    origin = "https://voice.example.test"
    cfg = Settings(db_path=str(tmp_path / "signed.db"), public_base_url=origin, twilio_auth_token="test-auth-token",
                   twilio_phone_number=TARGET, twilio_account_sid="AC"+"0"*32, enable_outbound_calls=False, require_twilio_signature=True)
    app = create_app(cfg, llm_override=object())
    with TestClient(app) as client:
        data = {"AccountSid":cfg.twilio_account_sid, "CallSid":SID, "From":PHONE, "Direction":"inbound", "StirVerstat":"TN-Validation-Passed-A"}
        sig = RequestValidator(cfg.twilio_auth_token).compute_signature(origin+"/twiml", data)
        assert "<Reject" in client.post("/twiml", data=data, headers={"X-Twilio-Signature":sig}).text
        db = app.state.db
        now = int(time.time())
        token = mint_ws_setup_token(cfg.twilio_auth_token, SID, now+300)
        db.store_twiml_handshake(SID, PHONE, "", "inbound", "TN-Validation-Passed-A", hash_token(token), now+300, account_sid=cfg.twilio_account_sid)
        with client.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws:
            ws.send_json({"type":"setup", "callSid":SID, "to":TARGET, "customParameters":{"wsToken":token}})
            assert ws.receive_json()["token"] == "Call route not authorized."
        assert db.get_call(SID) is None

def test_migrate_transfer_slot_after_all_other_history_pruned(tmp_path):
    path = settings(tmp_path).db_path
    DispatchDB(path)
    with sqlite3.connect(path) as conn:
        conn.execute("DROP TABLE admitted_call_digests")
        conn.execute("INSERT INTO transfer_slots VALUES (?, ?, ?, ?)", (SID, PHONE, "1970-01-01", 100))
    db = DispatchDB(path)
    ok, reason, _ = db.admit_and_issue_twiml_handshake(SID, PHONE, TARGET, "inbound", "", "hash", 370300, 370000)
    assert not ok and reason == "already_admitted"



def test_valid_grant_requires_matching_setup_frame(tmp_path):
    import time
    from twilio.request_validator import RequestValidator
    from app.security import mint_ws_setup_token, hash_token

    origin, secret = "https://phone.example.test", "test-auth-token"
    caller, line = "+14155550101", "+14155550102"
    cfg = Settings(public_base_url=origin, db_path=str(tmp_path / "setup.db"), require_twilio_signature=True,
                   twilio_auth_token=secret, twilio_phone_number=line, twilio_account_sid="AC"+"1"*32)
    app = create_app(cfg, llm_override=object())
    signer = RequestValidator(secret)
    headers = {"X-Twilio-Signature":signer.compute_signature(origin+"/ws/call", {})}
    mismatches = [("to", None), ("to", "+14155550103"), ("direction", "outbound-api"),
                  ("direction", None), ("from", None), ("accountSid", None), ("from", "+14155550109"), ("accountSid", "AC"+"2"*32)]
    with TestClient(app) as client:
        db = app.state.db
        for i, (field, bad) in enumerate(mismatches):
            sid = "CA" + str(i)*32
            now = int(time.time())
            grant = mint_ws_setup_token(secret, sid, now+300)
            db.store_twiml_handshake(sid, caller, line, "inbound", "TN-Validation-Passed-A", hash_token(grant), now+300, account_sid=cfg.twilio_account_sid)
            frame = {"type":"setup", "callSid":sid, "from":caller, "to":line, "direction":"inbound",
                     "accountSid":cfg.twilio_account_sid, "customParameters":{"wsToken":grant}}
            if bad is None:
                del frame[field]
            else:
                frame[field] = bad
            with client.websocket_connect("/ws/call", headers=headers) as ws:
                ws.send_json(frame)
                assert ws.receive_json()["token"] == "Call route not authorized."
            assert db.get_call(sid) is None


async def test_signed_inbound_default_blocks_sms_even_with_prior_opt_in(tmp_path):
    cfg = Settings(_env_file=None, db_path=str(tmp_path / "no-sms.db"), require_twilio_signature=True,
                   twilio_account_sid="AC"+"0"*32, twilio_auth_token="offline-"+"test-placeholder",
                   public_base_url="https://voice.example.test", twilio_phone_number=TARGET)
    assert cfg.twilio_rest_configured and cfg.max_daily_live_sms == 0 and not cfg.enable_outbound_calls
    db = DispatchDB(cfg.db_path)
    key = db.create_or_merge_incident(PHONE, "Riverside", "gas_leak", "HIGH", "test")["incident_id"]
    ws, http = Relay(), AsyncMock()
    session = await setup(cfg, db, object(), http, ws)
    assert session.caller_attested and session.caller_phone == PHONE
    await session.handle_message({"type": "dtmf", "digit": "2"})
    assert not db.has_sms_opt_in(PHONE, SID)
    assert "SMS is disabled" in "".join(m.get("token","") for m in ws.frames)
    db.record_sms_opt_in(PHONE, SID, "dtmf_2_caller_opt_in")
    result = await session.tool_executor.execute("send_caller_sms_receipt", {"incident_id":key},
                                                 PHONE, SID, caller_attested=True)
    assert result["ok"] is False and result["delivery_mode"] == "DISABLED"
    http.post.assert_not_awaited()
    assert not db.list_sms_receipts()
    await session.close()
