"""End-to-end WebSocket tests for ConversationRelay protocol, barge-in, DTMF, and tools."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient

from signed_fixture import grant, socket_headers
from app.security import mask_call_sid
from app.config import Settings
from app.llm import StreamEvent, sanitize_stream_chunk
from app.main import create_app


class FakeDispatchLLM:
    """Deterministic streaming double that invokes real SQLite dispatch tools."""

    configured = True

    def __init__(self, slow_mode: bool = False) -> None:
        self.slow_mode = slow_mode
        self.seen_histories: list[list[dict[str, Any]]] = []

    async def stream_turn(
        self,
        *,
        system_prompt: str,
        contents: list[dict[str, Any]],
        tool_declarations: list[dict[str, Any]],
        tool_runner,
        max_tool_rounds: int = 3,
    ):
        self.seen_histories.append(json.loads(json.dumps(contents)))
        last_user = contents[-1]["parts"][0]["text"].lower()

        if "elm" in last_user or "oakridge" in last_user:
            await tool_runner("lookup_sector_outages", {"location": "1425 Elm Street, Oakridge"})
            inc = await tool_runner(
                "create_or_merge_incident",
                {
                    "caller_phone": "+15550194420",
                    "location": "1425 Elm Street, Oakridge",
                    "hazard_type": "downed_power_line",
                    "severity": "CRITICAL",
                    "details": "Tree limb sparking on primary line",
                    "injuries_reported": False,
                },
            )
            # A secondary reporter can read the cluster assignment but cannot dispatch.
            unit = {"unit_id": inc["assigned_unit_id"]} if inc.get("assigned_unit_id") else await tool_runner(
                "dispatch_nearest_unit",
                {"incident_id": inc["incident_id"], "unit_type": "electrical"},
            )
            await tool_runner(
                "send_caller_sms_receipt",
                {
                    "incident_id": inc["incident_id"],
                    "phone_number": "+15550194420",
                    "message": f"Ticket {inc['incident_id']} merged; unit {unit['unit_id']} en route.",
                },
            )
            chunks = [
                f"**Merged** into ticket {inc['incident_id']}. ",
                f"Unit `{unit['unit_id']}` is responding now.",
            ]
        elif self.slow_mode and "stay" in last_user:
            chunks = ["Crews are preparing isolation switches ", "and will restore power in six minutes."]
        else:
            chunks = ["Stay at least thirty feet clear of any wires. ", "Help is confirmed."]

        for idx, ch in enumerate(chunks):
            if self.slow_mode and idx > 0:
                await asyncio.sleep(0.25)
            yield StreamEvent(kind="text", text=sanitize_stream_chunk(ch), ttft_ms=12.0)
        yield StreamEvent(kind="done", ttft_ms=12.0, total_ms=25.0)


def _recv_until_last(ws) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    while True:
        msg = ws.receive_json()
        frames.append(msg)
        if msg.get("type") == "text" and msg.get("last") is True:
            return frames
        if msg.get("type") == "end":
            return frames


def test_cluster_merge_dispatch_and_dtmf_language_switch(tmp_path: Path) -> None:
    cfg = Settings(
        max_daily_live_sms=5, db_path=str(tmp_path / "dispatch.db"), public_base_url="https://voice.example.test",
        require_twilio_signature=True,
        twilio_account_sid="AC"+"0"*32,
        twilio_auth_token="test-auth-token",
        twilio_phone_number="+14155550102",
        supervisor_phone_number="+15550109999",
    )
    fake = FakeDispatchLLM(slow_mode=False)
    app = create_app(cfg, llm_override=fake)

    with TestClient(app) as client:
        with client.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws:
            ws.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX-TEST-1",
                    "callSid": "CA" + "1" * 32,
                    "customParameters": grant(cfg, app.state.db, "CA" + "1" * 32, "+15550194420"),
                    "from": "+15550194420",
                    "accountSid":cfg.twilio_account_sid, "to": cfg.twilio_phone_number,
                    "callType": "PSTN",
                    "direction": "inbound",
                }
            )
            # Duplicate setup is ignored
            ws.send_json({"type": "setup", "sessionId": "VX-SPOOF", "callSid": "CA-SPOOF", "from": "+15550190000"})
            # Partial interim prompt must NOT emit LLM text frames
            ws.send_json(
                {
                    "type": "prompt",
                    "voicePrompt": "I am on Elm",
                    "lang": "en-US",
                    "last": False,
                    "turnState": "interim",
                }
            )
            # Final prompt invokes tools & strips markdown
            ws.send_json(
                {
                    "type": "prompt",
                    "voicePrompt": "I am at 1425 Elm Street in Oakridge with a sparking line",
                    "lang": "en-US",
                    "last": True,
                    "turnState": "end",
                }
            )
            frames = _recv_until_last(ws)
            spoken = "".join(f["token"] for f in frames if f["type"] == "text")
            assert "INC-1041" in spoken
            assert "ELEC-11" in spoken
            assert "*" not in spoken and "`" not in spoken

            # DTMF 9 cycles language via valid Twilio config message
            ws.send_json({"type": "dtmf", "digit": "9"})
            cfg_msg = ws.receive_json()
            assert cfg_msg["type"] == "config"
            assert cfg_msg["language"]["code"] == "es-US"
            assert cfg_msg["language"]["ttsProvider"] == "ElevenLabs"
            assert cfg_msg["session"]["ttsLanguage"] == "es-US"
            es_frames = _recv_until_last(ws)
            assert "español" in "".join(f["token"] for f in es_frames)
            for code, phrase in (("es-US", "Unidad asignada"), ("tr-TR", "Atanan ekip"), ("en-US", "Assigned unit")):
                if code != "es-US":
                    ws.send_json({"type": "dtmf", "digit": "9"})
                    assert ws.receive_json()["language"]["code"] == code
                    greeting = "".join(f["token"] for f in _recv_until_last(ws))
                    if code == "tr-TR":
                        assert "Türkçeye" in greeting
                ws.send_json({"type": "dtmf", "digit": "1"})
                recap = "".join(f["token"] for f in _recv_until_last(ws))
                assert phrase in recap and "INC-1041" in recap and "ELEC-11" in recap

            # DTMF 0 triggers supervisor end handoff when supervisor line is configured
            ws.send_json({"type": "dtmf", "digit": "0"})
            handoff_frames = _recv_until_last(ws)
            assert "supervisor" in "".join(f["token"] for f in handoff_frames if f["type"] == "text").lower()
            end_msg = ws.receive_json()
            assert end_msg["type"] == "end"
            handoff_data = json.loads(end_msg["handoffData"])
            assert handoff_data["incidentId"] == "INC-1041"
            assert handoff_data["callerPhone"] == "***-4420"

        board = client.get("/api/incidents").json()
        inc_1041 = next(i for i in board["incidents"] if i["incident_id"] == "INC-1041")
        assert inc_1041["report_count"] == 4
        assert "***-4420" in inc_1041["caller_phones"]
        assert "+15550194420" not in inc_1041["caller_phones"]
        assert len(board["receipts"]) == 1
        assert board["receipts"][0]["phone_number"] == "***-4420"
        # HANDED_OFF status must survive websocket close()
        assert app.state.db.get_call_status("CA" + "1" * 32) == "HANDED_OFF"


def test_barge_in_cancels_stream_and_truncates_history(tmp_path: Path) -> None:
    cfg = Settings(db_path=str(tmp_path / "barge.db"), public_base_url="https://voice.example.test", twilio_account_sid="AC"+"0"*32, twilio_auth_token="test-auth-token", twilio_phone_number="+14155550102", require_twilio_signature=True)
    fake = FakeDispatchLLM(slow_mode=True)
    app = create_app(cfg, llm_override=fake)

    with TestClient(app) as client:
        with client.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws:
            ws.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX-BARGE-1",
                    "callSid": "CA" + "4" * 32,
                    "customParameters": grant(cfg, app.state.db, "CA" + "4" * 32, "+15550199999"),
                    "from": "+15550199999",
                    "direction": "inbound",
                    "accountSid":cfg.twilio_account_sid, "to": cfg.twilio_phone_number,
                }
            )
            ws.send_json(
                {
                    "type": "prompt",
                    "voicePrompt": "Should I stay outside?",
                    "lang": "en-US",
                    "last": True,
                }
            )
            first_token = ws.receive_json()
            assert first_token["type"] == "text"
            assert first_token["last"] is False

            # Caller interrupts before chunk 2 finishes
            ws.send_json(
                {
                    "type": "interrupt",
                    "utteranceUntilInterrupt": "Crews are preparing",
                    "durationUntilInterruptMs": 390,
                }
            )
            # Send follow-up prompt; verify history reflects truncated utterance
            ws.send_json(
                {
                    "type": "prompt",
                    "voicePrompt": "Wait, there is smoke too.",
                    "lang": "en-US",
                    "last": True,
                }
            )
            frames = _recv_until_last(ws)
            assert "".join(f["token"] for f in frames) != ""

        assert len(fake.seen_histories) == 2
        prior_model_turn = fake.seen_histories[1][1]["parts"][0]["text"]
        assert prior_model_turn == "Crews are preparing"

        calls = client.get("/api/incidents").json()["calls"]
        call_row = next(c for c in calls if c["call_sid"] == mask_call_sid("CA" + "4" * 32))
        assert call_row["barge_in_count"] == 1


def test_security_safety_truthfulness_and_simulator_isolation(tmp_path: Path) -> None:
    cfg = Settings(
        db_path=str(tmp_path / "guards.db"),
        public_base_url="https://voice.example.test",
        require_twilio_signature=True,
        twilio_account_sid="AC" + "5" * 32,
        twilio_auth_token="secret_" + "a" * 24,
        twilio_phone_number="+15550001111", enable_outbound_calls=True,
        outbound_operator_token="test-" + "offline-operator-placeholder",
        supervisor_phone_number="",
    )
    app = create_app(cfg, llm_override=FakeDispatchLLM())
    db = None

    with TestClient(app) as client:
        db = app.state.db
        # Unknown location maps to Unknown sector (never silently Midtown)
        inc = db.create_or_merge_incident(
            caller_phone="+15550104444",
            location="Unlisted dirt road",
            hazard_type="fallen_pole",
            severity="HIGH",
            details="Blocking lane",
        )
        assert inc["sector"] == "Unknown"
        # Same caller calling twice deduplicates report count; unknown crew type queues AWAITING_UNIT
        inc_dup = db.create_or_merge_incident(
            caller_phone="+15550104444",
            location="100 Main St Midtown",
            hazard_type="hazmat_leak",
            severity="CRITICAL",
            details="Chemical barrel",
        )
        assert inc_dup["report_count"] == 1
        assert db.escalate_incident("INC-NONEXISTENT", "test")["ok"] is False

        # Exhaust the available electrical unit (ELEC-11) so the next dispatch queues without wrong-discipline substitution
        assert db.dispatch_nearest_unit(inc_dup["incident_id"], "electrical")["ok"] is True
        queued = db.dispatch_nearest_unit(inc["incident_id"], "electrical")
        assert queued["ok"] is False
        assert queued["queued"] is True
        inc_row = next(i for i in db.list_incidents() if i["incident_id"] == inc["incident_id"])
        assert inc_row["status"] == "AWAITING_UNIT"
        assert inc_row["assigned_unit_id"] is None

        # Outbound call participant binds `to` / recorded target, NOT Twilio `from`
        db.record_outbound_call("CA" + "5" * 32, "+15550198888")
        with client.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws_out:
            ws_out.send_json({"type": "prompt", "voicePrompt": "Premature frame", "last": True})
            with pytest.raises(WebSocketDisconnect) as invalid:
                ws_out.receive_json()
            assert invalid.value.code == 1008

        with client.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws_out:
            ws_out.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX-OUT-1",
                    "callSid": "CA" + "5" * 32,
                    "from": "+15550001111",
                    "to": "+15550198888",
                    "direction": "outbound-api", "accountSid":cfg.twilio_account_sid,
                    "customParameters": grant(cfg, db, "CA" + "5" * 32, "+15550001111", "+15550198888", "outbound-api"),
                }
            )
            # DTMF 1 with no linked ticket reports no ticket instead of first global incident
            ws_out.send_json({"type": "dtmf", "digit": "1"})
            dtmf1 = _recv_until_last(ws_out)
            assert "no simulated ticket" in "".join(f["token"] for f in dtmf1).lower()

            # DTMF 0 with no supervisor does NOT falsely transfer
            ws_out.send_json({"type": "dtmf", "digit": "0"})
            dtmf0 = _recv_until_last(ws_out)
            txt0 = "".join(f["token"] for f in dtmf0).lower()
            assert "no live supervisor" in txt0
            assert "911" in txt0

        calls = db.list_calls()
        out_row = next(c for c in calls if c["call_sid"] == "CA" + "5" * 32)
        assert out_row["caller_phone"] == "+15550198888"

        # Seed a live PSTN call with CA-12345678 and verify /ws/sim ignores client callSid & never touches live row
        assert db.upsert_call("CA-12345678", "VX-LIVE", "+15550197777", is_simulator=False) is True
        local_cfg = Settings(db_path=cfg.db_path, public_base_url=cfg.public_base_url, require_twilio_signature=False)
        with TestClient(create_app(local_cfg, llm_override=FakeDispatchLLM())) as local, local.websocket_connect(
            "/ws/sim", headers={"Origin": "https://voice.example.test"}
        ) as ws_sim:
            ws_sim.send_json({"type": "setup", "callSid": "CA-12345678", "from": "+14158909999"})
            ws_sim.send_json({"type": "prompt", "voicePrompt": "1425 Elm Street Oakridge power line", "last": True})
            _recv_until_last(ws_sim)
        live_row = db.get_call("CA-12345678")
        assert live_row is not None and live_row["caller_phone"] == "+15550197777"
        sim_calls = [c for c in db.list_calls() if c["call_sid"].startswith("SIM-")]
        assert len(sim_calls) == 1
        assert sim_calls[0]["caller_phone"].startswith("SIM-")
        assert db.get_call(sim_calls[0]["call_sid"]) is None
        receipts = db.list_sms_receipts()
        assert receipts[0]["delivery_mode"] == "SIMULATED"


@pytest.mark.asyncio
async def test_dispatchzero_hud_payload_allowlist(tmp_path: Path) -> None:
    from unittest.mock import AsyncMock
    from app.cr_protocol import DispatchCallSession
    from app.db import DispatchDB
    from app.tools import ToolExecutor

    hud_events: list[dict] = []

    class _FakeWS:
        send_json = AsyncMock()

    async def _cap_hud(ev: dict) -> None:
        hud_events.append(ev)

    class _ErrorLLM:
        async def warmup(self) -> bool:
            return True

        async def stream_turn(self, **kwargs):
            raise RuntimeError("INTERNAL_SECRET_DIAGNOSTIC")
            yield  # pragma: no cover

    db = DispatchDB(str(tmp_path / "hud_dz.db"))
    cfg = Settings(
        max_daily_live_sms=5, db_path=str(tmp_path / "hud_dz.db"), public_base_url="https://voice.example.test",
        require_twilio_signature=True,
        supervisor_phone_number="+14158909999",
        twilio_account_sid="AC"+"0"*32,
        twilio_auth_token="test-auth-token",
        twilio_phone_number="+14155550102",
    )
    async with httpx.AsyncClient() as http:
        ex_err = ToolExecutor(db=db, settings=cfg, http_client=http)
        sess = DispatchCallSession(
            websocket=_FakeWS(),  # type: ignore[arg-type]
            db=db,
            settings=cfg,
            llm=_ErrorLLM(),
            tool_executor=ex_err,
            broadcast_hud=_cap_hud,
            is_simulator=False,
        )
        await sess.handle_message({
            "type": "setup",
            "callSid": "CA" + "6" * 32,
            "from": "+15550194420",
            "direction":"inbound", "accountSid":cfg.twilio_account_sid, "to":cfg.twilio_phone_number,
            "customParameters": {**grant(cfg, db, "CA" + "6" * 32, "+15550194420"), "internalAuth": "SECRET_PARAM_DO_NOT_BROADCAST"},
        })
        await sess.handle_message({"type": "info", "code": "100", "description": {"nested": "LEAK_ME"}, "secretToken": "LEAK_ME"})
        await sess.handle_message({"type": "interrupt", "utteranceUntilInterrupt": "cut", "durationUntilInterruptMs": "bad"})
        await sess.handle_message({"type": "interrupt", "utteranceUntilInterrupt": "inf", "durationUntilInterruptMs": float("inf")})
        await sess.handle_message({"type": "prompt", "voicePrompt": "check error", "last": True})
        if sess.turn_task is not None:
            await sess.turn_task
        await sess.close()

        # Verify aborted setup when upsert_call refuses live-call overwrite (setup_done stays False, close() leaves live row untouched & emits zero HUD)
        from app.cr_protocol import _sanitize_tool_hud_result
        assert _sanitize_tool_hud_result({"ok": True, "incident_id": {"nested": "bad"}, "sector": "Oakridge"}) == {"ok": True, "sector": "Oakridge"}
        db.upsert_call("CA" + "7" * 32, "VX-LIVE", "+15550191111", is_simulator=False)
        conflict_hud: list[dict] = []

        async def _cap_conflict_hud(ev: dict) -> None:
            conflict_hud.append(ev)

        sess_conflict = DispatchCallSession(
            websocket=_FakeWS(),  # type: ignore[arg-type]
            db=db,
            settings=cfg,
            llm=FakeDispatchLLM(),
            tool_executor=ex_err,
            broadcast_hud=_cap_conflict_hud,
            is_simulator=False,
        )
        orig_upsert = db.upsert_call
        db.upsert_call = lambda *a, **kw: False  # type: ignore[method-assign]
        try:
            await sess_conflict.handle_message({
                "type": "setup",
                "callSid": "CA" + "7" * 32,
                "accountSid":cfg.twilio_account_sid, "to":cfg.twilio_phone_number, "direction":"inbound",
                "customParameters": grant(cfg, db, "CA" + "7" * 32, "+15550191111"),
                "from": "+15550191111",
                "callType": {"nested": "LEAK_ME"},
            })
            await sess_conflict.close()
            assert sess_conflict.setup_done is False
            assert sess_conflict.call_sid == "SIM-UNINIT"
            assert conflict_hud == []
        finally:
            db.upsert_call = orig_upsert  # type: ignore[method-assign]
        live_intact = db.get_call("CA" + "7" * 32)
        assert live_intact is not None and live_intact["status"] == "ACTIVE" and live_intact["ended_at"] is None

        # Test raw JSON 1e309, 5000-digit integer, and deep nesting through live /ws/call handler without crashing
        with TestClient(create_app(cfg, llm_override=FakeDispatchLLM())) as c_inf:
            with c_inf.websocket_connect("/ws/call", headers=socket_headers(cfg)) as ws_inf:
                ws_inf.send_json({"type": "setup", "callSid": "CA" + "8" * 32, "from": "+15550191122", "direction":"inbound", "accountSid":cfg.twilio_account_sid, "to":cfg.twilio_phone_number, "customParameters": grant(cfg, db, "CA" + "8" * 32, "+15550191122")})
                ws_inf.send_text('{"type": "interrupt", "utteranceUntilInterrupt": "cut", "durationUntilInterruptMs": 1e309}')
                ws_inf.send_text('{"type": "info", "code": ' + ("9" * 5000) + "}")
                ws_inf.send_text("[" * 400 + "]" * 400)
                ws_inf.send_json({"type": "dtmf", "digit": "9"})
                assert ws_inf.receive_json()["type"] == "config"
                _recv_until_last(ws_inf)

        async def _emit_board(info: dict) -> None:
            hud_events.append({"type": "board_updated", "tool": str(info.get("tool", ""))[:40]})

        ex_live = ToolExecutor(db=db, settings=cfg, http_client=http, on_state_change=_emit_board)
        sess2 = DispatchCallSession(
            websocket=_FakeWS(),  # type: ignore[arg-type]
            db=db,
            settings=cfg,
            llm=FakeDispatchLLM(),
            tool_executor=ex_live,
            broadcast_hud=_cap_hud,
            is_simulator=False,
        )
        await sess2.handle_message({"type": "setup", "callSid": "CA" + "4" * 32, "from": "+15550194420", "direction":"inbound", "accountSid":cfg.twilio_account_sid, "to":cfg.twilio_phone_number, "customParameters": grant(cfg, db, "CA" + "4" * 32, "+15550194420"), "callType": {"nested": "LEAK_ME"}})
        await sess2.handle_message({"type": "prompt", "voicePrompt": {"nested": "LEAK_ME"}, "turnState": ["LEAK_ME"], "last": False})
        await sess2.handle_message({"type": "dtmf", "digit": {"nested": "LEAK_ME"}})
        await sess2.handle_message({"type": "prompt", "voicePrompt": "1425 Elm Street Oakridge power outage", "last": True})
        if sess2.turn_task is not None:
            await sess2.turn_task
        # Container rejection & strict ok is True checks
        bad_inc = await ex_live.execute("create_or_merge_incident", {"location": {"nested": "LEAK"}, "details": "d"}, "+15550194420")
        assert bad_inc["ok"] is False
        assert not any("LEAK" in str(i.get("location", "")) for i in db.list_incidents())
        bad_sms = await ex_live.execute("send_caller_sms_receipt", {"incident_id": "INC-999999"}, "+15550194420")
        assert bad_sms["ok"] is False

        # General escalation, missing/falsy/non-bool ok, or failed tool result must NOT corrupt active_incident_id
        prev_inc = sess2.active_incident_id
        res_gen = await ex_live.execute("escalate_to_supervisor", {"incident_id": "GENERAL", "reason": "caller request"}, "+15550194420")
        assert res_gen["ok"] is True and res_gen["incident_id"] == "GENERAL"

        class _EscGeneralLLM:
            async def stream_turn(self, **kwargs):
                yield StreamEvent(kind="tool_call", tool_name="escalate_to_supervisor", tool_args={"incident_id": "GENERAL", "reason": "op"})
                await kwargs["tool_runner"]("escalate_to_supervisor", {"incident_id": "GENERAL", "reason": "op"})
                await kwargs["tool_runner"]("dispatch_nearest_unit", {"incident_id": "INC-NONEXIST", "unit_type": "gas"})
                yield StreamEvent(kind="text", text="Transferring.", ttft_ms=1.0)
                yield StreamEvent(kind="done", ttft_ms=1.0, total_ms=2.0)

        sess2.llm = _EscGeneralLLM()
        await sess2.handle_message({"type": "prompt", "voicePrompt": "operator please", "last": True})
        if sess2.turn_task is not None:
            await sess2.turn_task
        assert sess2.active_incident_id == prev_inc
        # Non-True ok values (missing, None, 0, "yes") must NOT link active_incident_id
        for weird_ok in ({}, {"ok": None}, {"ok": 0}, {"ok": "yes"}):
            ex_live.execute = AsyncMock(return_value={"incident_id": "INC-1042", **weird_ok})  # type: ignore[method-assign]
            await sess2.handle_message({"type": "prompt", "voicePrompt": "check weird ok", "last": True})
            if sess2.turn_task is not None:
                await sess2.turn_task
            assert sess2.active_incident_id == prev_inc
        await sess2._end_handoff("supervisor-escalation", "PRIVATE_HANDOFF_REASON_DO_NOT_BROADCAST")
        await sess2.close()

    serialized = json.dumps(hud_events)
    assert "SECRET_PARAM_DO_NOT_BROADCAST" not in serialized
    assert "LEAK_ME" not in serialized
    assert "INTERNAL_SECRET_DIAGNOSTIC" not in serialized
    assert "PRIVATE_HANDOFF_REASON_DO_NOT_BROADCAST" not in serialized
    assert "customParameters" not in serialized
    board_events = [e for e in hud_events if e.get("type") == "board_updated"]
    assert board_events and all(set(e.keys()) == {"type", "tool"} for e in board_events)
    ended_events = [e for e in hud_events if e.get("type") == "call_ended"]
    assert ended_events and all("reason" not in e and e.get("reasonCode") == "supervisor-escalation" for e in ended_events)
    tool_events = [e for e in hud_events if e.get("type") == "tool_call"]
    assert tool_events and all("args" not in e for e in tool_events)
    err_events = [e for e in hud_events if e.get("type") == "agent_error"]
    assert err_events and err_events[0]["error"] == "upstream_unavailable"
    # Verify exact redacted API/snapshot receipt schema omits twilio_sid and masks phones
    redacted_receipts = db.list_sms_receipts(redact_phones=True)
    assert redacted_receipts and all("twilio_sid" not in r for r in redacted_receipts)

    # Strict bool injuries_reported + strict _send_sms ownership (empty caller_phones & SIM- non-owner rejected)
    async with httpx.AsyncClient() as http:
        ex_strict = ToolExecutor(db=db, settings=cfg, http_client=http, is_simulator=True)
        for bad_inj in ({"x": 1}, "yes", 1):
            r_inj = await ex_strict.execute(
                "create_or_merge_incident",
                {"location": "Midtown Market", "hazard_type": "fire", "severity": "HIGH", "details": "d", "injuries_reported": bad_inj},
                "SIM-OWNER01",
            )
            assert r_inj["ok"] is False

        owned_inc = await ex_strict.execute(
            "create_or_merge_incident",
            {"location": "Midtown Market", "hazard_type": "downed_line", "severity": "HIGH", "details": "d", "injuries_reported": False},
            "SIM-OWNER01",
        )
        assert owned_inc["ok"] is True
        empty_inc = db.create_or_merge_incident("", "Riverside Bridge", "flood_demo", "MEDIUM", "Water")
        assert empty_inc["ok"] is True

        assert (await ex_strict.execute("send_caller_sms_receipt", {"incident_id": empty_inc["incident_id"]}, "SIM-OTHER99"))["ok"] is False
        assert (await ex_strict.execute("send_caller_sms_receipt", {"incident_id": owned_inc["incident_id"]}, "SIM-OTHER99"))["ok"] is False
        assert (await ex_strict.execute("send_caller_sms_receipt", {"incident_id": "INC-1041"}, "SIM-OTHER99"))["ok"] is False
        assert (await ex_strict.execute("send_caller_sms_receipt", {"incident_id": owned_inc["incident_id"]}, "SIM-OWNER01"))["ok"] is True

    # Non-finite ttftMs/totalMs and lone surrogates are scrubbed at _emit_hud so json.dumps(allow_nan=False) always holds
    sanitized_hud: list[dict] = []

    async def _cap_strict_hud(ev: dict) -> None:
        json.dumps(ev, allow_nan=False).encode("utf-8")
        sanitized_hud.append(ev)

    async with httpx.AsyncClient() as http:
        s_nan = DispatchCallSession(
            websocket=_FakeWS(),  # type: ignore[arg-type]
            db=db,
            settings=cfg,
            llm=FakeDispatchLLM(),
            tool_executor=ToolExecutor(db=db, settings=cfg, http_client=http),
            broadcast_hud=_cap_strict_hud,
            is_simulator=True,
        )
        await s_nan.handle_message({"type": "setup", "sessionId": "VX-NAN"})
        await s_nan._emit_hud("agent_done", {"fullText": "hello\ud800world", "ttftMs": float("nan"), "totalMs": float("inf")})
        assert sanitized_hud[-1]["fullText"] == ""
        assert sanitized_hud[-1]["ttftMs"] is None
        assert sanitized_hud[-1]["totalMs"] is None
        await s_nan._emit_hud("tool_call", {"tool": "create_or_merge_incident", "result": {"ok": True, "sector": "Midtown", "arbitrary_nested": {"secret": "LEAK_HUD_NESTED"}}})
        assert sanitized_hud[-1]["result"] == {"ok": True, "sector": "Midtown"}
        assert "arbitrary_nested" not in sanitized_hud[-1]["result"]
        await s_nan._emit_hud("cr_info", {"payload": {"type": "info", "code": 100, "secretKey": "LEAK_HUD_CR"}})
        assert set(sanitized_hud[-1]["payload"].keys()) == {"type", "code", "description"}
        assert "secretKey" not in sanitized_hud[-1]["payload"]
        await s_nan._emit_hud("call_setup", {"sessionId": {"bad": 1}, "callType": "WEB_SIMULATOR", "direction": "inbound"})
        assert sanitized_hud[-1]["sessionId"] == ""

        # Unregistered HUD events must be dropped & wrong nested scalar types in tool results must be discarded
        before_unreg = len(sanitized_hud)
        await s_nan._emit_hud("unregistered_event", {"secret": "LEAK", "text": "LEAK"})
        assert len(sanitized_hud) == before_unreg
        await s_nan._emit_hud(
            "tool_call",
            {
                "tool": "create_or_merge_incident",
                "result": {
                    "ok": "yes",
                    "report_count": True,
                    "eta_minutes": False,
                    "sector": 123,
                    "already_dispatched": "true",
                    "incident_id": "INC-1041",
                },
            },
        )
        assert sanitized_hud[-1]["result"] == {"incident_id": "INC-1041"}

    # Superseding prompt cancelling turn BEFORE first token (without interrupt) must NOT leave empty model text in history
    class _SlowPreTokenLLM:
        configured = True

        def __init__(self) -> None:
            self.seen_histories: list[list[dict[str, Any]]] = []
            self.turn1_started = asyncio.Event()

        async def stream_turn(self, *, system_prompt: str, contents: list[dict[str, Any]], tool_declarations: list[dict[str, Any]], tool_runner, max_tool_rounds: int = 3):
            self.seen_histories.append(json.loads(json.dumps(contents)))
            if len(self.seen_histories) == 1:
                self.turn1_started.set()
                await asyncio.sleep(1.0)
            yield StreamEvent(kind="text", text="Second answer.", ttft_ms=5.0)
            yield StreamEvent(kind="done", ttft_ms=5.0, total_ms=10.0)

    slow_pre_llm = _SlowPreTokenLLM()
    async with httpx.AsyncClient() as http:
        s_sup = DispatchCallSession(
            websocket=_FakeWS(),  # type: ignore[arg-type]
            db=db,
            settings=cfg,
            llm=slow_pre_llm,
            tool_executor=ToolExecutor(db=db, settings=cfg, http_client=http),
            broadcast_hud=_cap_strict_hud,
            is_simulator=True,
        )
        await s_sup.handle_message({"type": "setup", "sessionId": "VX-SUP"})
        await s_sup.handle_message({"type": "prompt", "voicePrompt": "First question", "last": True})
        await asyncio.wait_for(slow_pre_llm.turn1_started.wait(), timeout=1.0)
        await s_sup.handle_message({"type": "prompt", "voicePrompt": "Second question", "last": True})
        if s_sup.turn_task is not None:
            await s_sup.turn_task
        assert len(slow_pre_llm.seen_histories) == 2
        h2 = slow_pre_llm.seen_histories[1]
        assert [m["role"] for m in h2] == ["user", "model", "user"]
        assert all(str(p.get("text") or "").strip() != "" for m in h2 for p in m["parts"])

    # /ws/sim with lone surrogate sessionId (\ud800) fails over cleanly without UnicodeEncodeError
    sim_cfg = Settings(
        db_path=str(tmp_path / "sim_surr.db"),
        require_twilio_signature=False,
        public_base_url="https://voice.example.test",
    )
    with TestClient(create_app(sim_cfg, llm_override=FakeDispatchLLM())) as c_surr:
        with c_surr.websocket_connect(
            "/ws/sim", headers={"Origin": "https://voice.example.test"}
        ) as ws_surr:
            ws_surr.send_text('{"type": "setup", "sessionId": "\\ud800"}')
            ws_surr.send_json({"type": "dtmf", "digit": "9"})
            assert ws_surr.receive_json()["type"] == "config"
            _recv_until_last(ws_surr)
        sim_rows = [c for c in c_surr.app.state.db.list_calls() if c["call_sid"].startswith("SIM-")]
        assert len(sim_rows) == 1 and sim_rows[0]["session_id"].startswith("VX-")

    # Model-triggered escalate_to_supervisor MUST follow DTMF 0 handoff eligibility:
    # simulator calls & calls without supervisor_phone_number stay open (no <end>, no HANDED_OFF)
    class _EscProbeLLM:
        configured = True

        async def stream_turn(self, *, system_prompt: str, contents: list[dict[str, Any]], tool_declarations: list[dict[str, Any]], tool_runner, max_tool_rounds: int = 3):
            await tool_runner("escalate_to_supervisor", {"incident_id": "GENERAL", "reason": "caller asked"})
            yield StreamEvent(kind="text", text="Operator notified.", ttft_ms=5.0)
            yield StreamEvent(kind="done", ttft_ms=5.0, total_ms=10.0)

    class _CaptWS:
        def __init__(self) -> None:
            self.frames: list[dict[str, Any]] = []

        async def send_json(self, payload: dict[str, Any]) -> None:
            self.frames.append(payload)

    esc_db = DispatchDB(str(tmp_path / "esc_elig.db"))
    async with httpx.AsyncClient() as http_esc:
        # Case A: Simulator call with supervisor configured -> stays ACTIVE, no end frame
        cfg_sup = Settings(db_path=esc_db.db_path, twilio_account_sid="AC"+"0"*32, twilio_auth_token="test-auth-token", twilio_phone_number="+14155550102", require_twilio_signature=True, supervisor_phone_number="+14158909999")
        ws_sim_esc = _CaptWS()
        s_sim_esc = DispatchCallSession(
            websocket=ws_sim_esc,  # type: ignore[arg-type]
            db=esc_db,
            settings=cfg_sup,
            llm=_EscProbeLLM(),
            tool_executor=ToolExecutor(db=esc_db, settings=cfg_sup, http_client=http_esc, is_simulator=True),
            broadcast_hud=_cap_strict_hud,
            is_simulator=True,
        )
        await s_sim_esc.handle_message({"type": "setup", "sessionId": "VX-ESC-SIM"})
        await s_sim_esc.handle_message({"type": "prompt", "voicePrompt": "Transfer me", "last": True})
        if s_sim_esc.turn_task is not None:
            await s_sim_esc.turn_task
        assert not any(f.get("type") == "end" for f in ws_sim_esc.frames)
        assert esc_db.get_call(s_sim_esc.call_sid, include_simulator=True)["status"] == "ACTIVE"  # type: ignore[index]

        # Case B: Non-simulator call with empty supervisor_phone_number -> stays ACTIVE, no end frame
        cfg_nosup = Settings(db_path=esc_db.db_path, twilio_account_sid="AC"+"0"*32, twilio_auth_token="test-auth-token", twilio_phone_number="+14155550102", require_twilio_signature=True, supervisor_phone_number="")
        ws_nosup = _CaptWS()
        s_nosup = DispatchCallSession(
            websocket=ws_nosup,  # type: ignore[arg-type]
            db=esc_db,
            settings=cfg_nosup,
            llm=_EscProbeLLM(),
            tool_executor=ToolExecutor(db=esc_db, settings=cfg_nosup, http_client=http_esc, is_simulator=False),
            broadcast_hud=_cap_strict_hud,
            is_simulator=False,
        )
        await s_nosup.handle_message({"type": "setup", "callSid": "CA" + "9" * 32, "from": "+14158900111", "direction":"inbound", "accountSid":cfg_nosup.twilio_account_sid, "to":cfg_nosup.twilio_phone_number, "customParameters": grant(cfg_nosup, esc_db, "CA" + "9" * 32, "+14158900111")})
        await s_nosup.handle_message({"type": "prompt", "voicePrompt": "Transfer me", "last": True})
        if s_nosup.turn_task is not None:
            await s_nosup.turn_task
        assert not any(f.get("type") == "end" for f in ws_nosup.frames)
        assert esc_db.get_call("CA" + "9" * 32)["status"] == "ACTIVE"  # type: ignore[index]

        # Case C: Non-simulator call WITH supervisor_phone_number -> triggers handoff end & HANDED_OFF
        ws_real_esc = _CaptWS()
        s_real_esc = DispatchCallSession(
            websocket=ws_real_esc,  # type: ignore[arg-type]
            db=esc_db,
            settings=cfg_sup,
            llm=_EscProbeLLM(),
            tool_executor=ToolExecutor(db=esc_db, settings=cfg_sup, http_client=http_esc, is_simulator=False),
            broadcast_hud=_cap_strict_hud,
            is_simulator=False,
        )
        await s_real_esc.handle_message({"type": "setup", "callSid": "CA" + "2" * 32, "from": "+14158900111", "direction":"inbound", "accountSid":cfg_sup.twilio_account_sid, "to":cfg_sup.twilio_phone_number, "customParameters": grant(cfg_sup, esc_db, "CA" + "2" * 32, "+14158900111")})
        await s_real_esc.handle_message({"type": "prompt", "voicePrompt": "Transfer me", "last": True})
        if s_real_esc.turn_task is not None:
            await s_real_esc.turn_task
        assert any(f.get("type") == "end" for f in ws_real_esc.frames)
        assert esc_db.get_call("CA" + "2" * 32)["status"] == "HANDED_OFF"  # type: ignore[index]


@pytest.mark.asyncio
async def test_simulator_isolation_caller_ownership_dtmf2_optin_and_admin_reset(tmp_path: Path) -> None:
    from app.cr_protocol import DispatchCallSession
    from app.db import DispatchDB
    from app.tools import ToolExecutor

    op_token = "admin_reset_secret_token_32chars"
    cfg = Settings(
        db_path=str(tmp_path / "iso_reset.db"), max_daily_live_sms=10, twilio_account_sid="AC"+"0"*32, twilio_auth_token="test-auth-token", twilio_phone_number="+14155550102",
        require_twilio_signature=True,
        public_base_url="https://voice.example.test",
        outbound_operator_token=op_token,
        supervisor_phone_number="+14158909999",
    )
    app = create_app(cfg, llm_override=FakeDispatchLLM())
    with TestClient(app) as client:
        db: DispatchDB = app.state.db
        before_avail = {u["unit_id"] for u in db.list_units() if u["status"] == "AVAILABLE"}
        assert before_avail == {"ELEC-14", "GAS-04", "MED-02", "TREE-09"}

        # Live caller A creates live incident
        live_inc = db.create_or_merge_incident("+14158900202", "Riverside Bridge", "gas_leak", "HIGH", "Gas", is_simulator=False)
        assert live_inc["ok"] is True

        # Anonymous /ws/sim traffic creates virtual SIM incidents/units & CANNOT touch live units or live incidents
        local_cfg = Settings(db_path=cfg.db_path, public_base_url=cfg.public_base_url, require_twilio_signature=False)
        with TestClient(create_app(local_cfg, llm_override=FakeDispatchLLM())) as local, local.websocket_connect(
            "/ws/sim", headers={"Origin": "https://voice.example.test"}
        ) as ws_sim:
            ws_sim.send_json({"type": "setup", "callSid": "SIM-USER-1"})
            ws_sim.send_json({"type": "prompt", "voicePrompt": "1425 Elm Street Oakridge power line", "last": True})
            _recv_until_last(ws_sim)
            # Simulator DTMF 2 never creates a live SMS opt-in
            ws_sim.send_json({"type": "dtmf", "digit": "2"})
            _recv_until_last(ws_sim)

        after_avail = {u["unit_id"] for u in db.list_units() if u["status"] == "AVAILABLE"}
        assert after_avail == before_avail
        inc_1041 = next(i for i in db.list_incidents() if i["incident_id"] == "INC-1041")
        assert inc_1041["report_count"] == 3 and inc_1041["is_simulator"] is False

        # Live lookup_sector_outages and live system prompt must exclude simulator incidents
        sim_incs = [i for i in db.list_incidents() if i["is_simulator"]]
        assert len(sim_incs) >= 1
        live_oak = db.lookup_sector_outages("Oakridge", is_simulator=False)
        assert all(not i["is_simulator"] for i in live_oak["active_incidents"])

        # Cross-caller and simulator ownership enforcement on dispatch_nearest_unit & escalate_to_supervisor
        async with httpx.AsyncClient() as http:
            ex_sim = ToolExecutor(db=db, settings=cfg, http_client=http, is_simulator=True)
            ex_live_b = ToolExecutor(db=db, settings=cfg, http_client=http, is_simulator=False)
            assert (await ex_sim.execute("dispatch_nearest_unit", {"incident_id": live_inc["incident_id"], "unit_type": "gas"}, "SIM-ATTACK"))["ok"] is False
            r_sim_esc = await ex_sim.execute("escalate_to_supervisor", {"incident_id": live_inc["incident_id"], "reason": "hijack"}, "SIM-ATTACK")
            assert r_sim_esc["ok"] is False and r_sim_esc["trigger_handoff"] is False
            assert (await ex_live_b.execute("dispatch_nearest_unit", {"incident_id": live_inc["incident_id"], "unit_type": "gas"}, "+14158900203"))["ok"] is False
            assert (await ex_live_b.execute("escalate_to_supervisor", {"incident_id": live_inc["incident_id"], "reason": "hijack"}, "+14158900203"))["ok"] is False

            # Live caller DTMF 2 records destination-bound SMS opt-in; _end_handoff omits unset incidentId
            class _CaptLiveWS:
                def __init__(self) -> None:
                    self.frames: list[dict[str, Any]] = []

                async def send_json(self, payload: dict[str, Any]) -> None:
                    self.frames.append(payload)

            ws_live_cap = _CaptLiveWS()
            s_live = DispatchCallSession(
                websocket=ws_live_cap,  # type: ignore[arg-type]
                db=db,
                settings=cfg,
                llm=FakeDispatchLLM(),
                tool_executor=ex_live_b,
                broadcast_hud=lambda ev: asyncio.sleep(0),  # type: ignore[arg-type,return-value]
                is_simulator=False,
            )
            await s_live.handle_message({"type": "setup", "callSid": "CA" + "3" * 32, "from": "+14158900202", "direction":"inbound", "accountSid":cfg.twilio_account_sid, "to":cfg.twilio_phone_number, "customParameters": grant(cfg, db, "CA" + "3" * 32, "+14158900202")})
            prompt_live = await s_live._build_system_prompt()
            for si in sim_incs:
                assert si["incident_id"] not in prompt_live
            assert db.has_sms_opt_in("+14158900202") is False
            await s_live.handle_message({"type": "dtmf", "digit": "2"})
            assert db.has_sms_opt_in("+14158900202") is True
            # Handoff before any incident omits incidentId instead of serializing null
            await s_live._end_handoff(reason_code="dtmf-supervisor-handoff", reason="test no incident")
            end_frame = next(f for f in ws_live_cap.frames if f.get("type") == "end")
            assert "incidentId" not in json.loads(end_frame["handoffData"])
            await s_live.close()

        # Real unit exhausted via live path, then reset invalidates stale calls.incident_id & avoids reusing IDs
        assert db.dispatch_nearest_unit(live_inc["incident_id"], "gas", is_simulator=False)["ok"] is True
        assert db.dispatch_nearest_unit(live_inc["incident_id"], "gas", is_simulator=False)["unit_id"] == "GAS-04"
        db.update_call_metrics("CA" + "3" * 32, incident_id=live_inc["incident_id"])
        assert client.post("/api/admin/reset-board").status_code == 403
        assert client.post("/api/admin/reset-board", headers={"X-Operator-Token": "wrong"}).status_code == 403
        r_rst = client.post("/api/admin/reset-board", headers={"X-Operator-Token": op_token})
        assert r_rst.status_code == 200 and r_rst.json()["ok"] is True
        assert db.get_call("CA" + "3" * 32)["incident_id"] is None  # type: ignore[index]
        new_inc = db.create_or_merge_incident("+14158900202", "Riverside Bridge", "gas_leak", "HIGH", "Gas 2", is_simulator=False)
        assert new_inc["incident_id"] != live_inc["incident_id"]
        assert {u["unit_id"] for u in db.list_units() if u["status"] == "AVAILABLE"} == before_avail
        assert len(db.list_incidents()) == 3
