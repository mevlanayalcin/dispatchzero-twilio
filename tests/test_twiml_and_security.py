"""Tests for TwiML webhook output, Twilio signature security, and outbound call guards."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient
from twilio.request_validator import RequestValidator

from app.config import Settings
from app.main import create_app
from app.security import mask_call_sid


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    defaults: dict = {
        "public_base_url": "https://voice.example.test",
        "db_path": str(tmp_path / "dispatch.db"),
        "vertex_adc_primary": str(tmp_path / "missing_adc.json"),
        "vertex_adc_fallback": "",
        "twilio_account_sid": "",
        "twilio_auth_token": "",
        "twilio_phone_number": "",
        "supervisor_phone_number": "",
        "require_twilio_signature": False,
        "enable_outbound_calls": False,
        "outbound_operator_token": "",
        "allow_local_sim_origins": False,
    }
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.mark.parametrize(("signed", "outbound"), [(True, False), (False, True), (True, True)])
@pytest.mark.parametrize("base", ["", "   ", "http://voice.example.test"])
def test_twilio_requires_explicit_https_origin(tmp_path: Path, signed: bool, outbound: bool, base: str) -> None:
    cfg = _make_settings(
        tmp_path,
        public_base_url=base,
        require_twilio_signature=signed,
        enable_outbound_calls=outbound,
        outbound_operator_token="offline-" + "test-operator-token",
    )
    with pytest.raises(ValueError, match="PUBLIC_BASE_URL"):
        with TestClient(create_app(cfg)):
            pass
    assert not Path(cfg.db_path).exists()


@pytest.mark.parametrize("base", [
    "https://", "https://voice.example.test:99999", "https://user@example.test",
    "https://voice.example.test/path", "https://voice.example.test?query", "https://voice.example.test#fragment",
])
def test_reject_non_origin_callback_urls(tmp_path: Path, base: str) -> None:
    with pytest.raises(ValueError, match="PUBLIC_BASE_URL"):
        _make_settings(tmp_path, public_base_url=base).resolve_public_base_url()


def test_unset_origin_is_loopback_only_in_local_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PUBLIC_BASE_URL", raising=False)
    cfg = Settings(
        _env_file=None, db_path=str(tmp_path / "local.db"), port=4312,
        require_twilio_signature=False, enable_outbound_calls=False, allow_local_sim_origins=False,
        twilio_account_sid="", twilio_auth_token="", twilio_phone_number="",
        vertex_adc_primary="", vertex_adc_fallback="",
    )
    assert cfg.public_base_url == ""
    origin = "http://127.0.0.1:4312"
    with TestClient(create_app(cfg)) as client:
        health = client.get("/health", headers={"Host": "untrusted.example.test"}).json()
        assert health["public_base_url"] == origin
        assert health["ws_url"] == "ws://127.0.0.1:4312/ws/call"
        assert cfg.connect_action_url == f"{origin}/connect-action"
        with client.websocket_connect("/ws/sim", headers={"Origin": origin}):
            pass
        for wrong in ("http://127.0.0.1:4313", "https://untrusted.example.test"):
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect("/ws/sim", headers={"Origin": wrong}):
                    pass


def test_health_and_twiml_contract(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    with TestClient(app) as client:
        h = client.get("/health")
        assert h.status_code == 200
        hjson = h.json()
        assert hjson["status"] == "ok"
        assert hjson["ws_url"] == "wss://voice.example.test/ws/call"
        assert hjson["incidents_count"] >= 2
        assert hjson["units_count"] >= 6

        resp = client.post("/twiml", data={"CallSid": "CA123", "From": "+15551230001"})
        assert resp.status_code == 200
        assert "xml" in resp.headers["content-type"]

        root = ET.fromstring(resp.text)
        assert root.tag == "Response"
        connect = root.find("Connect")
        assert connect is not None
        assert connect.attrib["action"] == "https://voice.example.test/connect-action"

        cr = connect.find("ConversationRelay")
        assert cr is not None
        assert "demonstration prototype" in cr.attrib["welcomeGreeting"].lower()
        assert "911" in cr.attrib["welcomeGreeting"]
        assert cr.attrib["url"] == "wss://voice.example.test/ws/call"
        assert cr.attrib["ttsProvider"] == "ElevenLabs"
        assert cr.attrib["transcriptionProvider"] == "Deepgram"
        assert cr.attrib["dtmfDetection"] == "true"
        assert cr.attrib["reportInputDuringAgentSpeech"] == "any"
        assert cr.attrib["turnDetection"] == "true"
        assert cr.attrib["includeInPrompt"] == "turn-state"

        failover_lang = cr.find("./Failover/Language")
        assert failover_lang is not None
        assert failover_lang.attrib["ttsProvider"] == "Google"


def test_twilio_signature_validation_http_and_ws(tmp_path: Path) -> None:
    token = "test_twilio_auth_token_123456"
    settings = _make_settings(
        tmp_path,
        twilio_account_sid="AC" + "0" * 32,
        twilio_auth_token=token,
        twilio_phone_number="+15550001111",
        require_twilio_signature=True,
        allow_local_sim_origins=False,
    )
    app = create_app(settings)
    params = {"AccountSid": settings.twilio_account_sid, "CallSid": "CA" + "9" * 32, "From": "+15558887777", "To": "+15550001111", "Direction": "inbound"}
    validator = RequestValidator(token)
    valid_sig = validator.compute_signature(
        "https://voice.example.test/twiml",
        params,
    )
    spoof_sig = validator.compute_signature("https://evil.example/twiml", params)
    local_sig = validator.compute_signature("http://testserver/twiml", params)
    ws_sig = validator.compute_signature(
        "wss://voice.example.test/ws/call",
        {},
    )

    with TestClient(app) as client:
        assert client.post("/twiml", data=params).status_code == 403
        assert client.post("/twiml", data=params, headers={"X-Twilio-Signature": "invalid"}).status_code == 403
        assert (
            client.post(
                "/twiml",
                data=params,
                headers={"X-Twilio-Signature": spoof_sig, "X-Forwarded-Proto": "https", "X-Forwarded-Host": "evil.example"},
            ).status_code
            == 403
        )
        # Host-derived testserver URL must NOT validate when pinned to public_base_url
        assert client.post("/twiml", data=params, headers={"X-Twilio-Signature": local_sig}).status_code == 403

        ok = client.post("/twiml", data=params, headers={"X-Twilio-Signature": valid_sig})
        assert ok.status_code == 200
        assert "<ConversationRelay" in ok.text

        # Unsigned /ws/call must be rejected before accept
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/call"):
                pass

        # Signed /ws/call succeeds cleanly
        with client.websocket_connect("/ws/call", headers={"X-Twilio-Signature": ws_sig}) as ws:
            ws.send_json({"type": "setup", "callSid": "CA-WS-OK", "from": "+15550191111"})

        # /ws/sim rejects missing Origin, http downgrade, attacker, and localhost when disabled
        for bad_headers in (
            {},
            {"Origin": "https://attacker.example"},
            {"Origin": "http://voice.example.test"},
            {"Origin": "http://localhost:3120"},
        ):
            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect("/ws/sim", headers=bad_headers):
                    pass

        assert client.get("/health").json()["simulator_available"] is False
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/sim", headers={"Origin": "https://voice.example.test"}):
                pytest.fail("Signed deployment allowed a public simulator connection")

    # Local development simulator rejects oversize and binary frames.
    with TestClient(create_app(_make_settings(tmp_path / "sim"), llm_override=object())) as client:
        with client.websocket_connect(
            "/ws/sim", headers={"Origin": "https://voice.example.test"}
        ) as ws_sim:
            ws_sim.send_json({"type": "setup", "callSid": "CA-SIM-OK", "from": "SIM-USER-1"})
            ws_sim.send_text("é" * 5000)  # 5000 chars == 10000 UTF-8 bytes > 8192
            with pytest.raises(WebSocketDisconnect):
                ws_sim.receive_text()

        with client.websocket_connect(
            "/ws/sim", headers={"Origin": "https://voice.example.test"}
        ) as ws_bin:
            ws_bin.send_bytes(b"\x00\x01\x02")
            with pytest.raises(WebSocketDisconnect):
                ws_bin.receive_text()


def test_connect_action_allowlist_and_transfer_guards(tmp_path: Path) -> None:
    ca_clean = "CA" + "1" * 32
    ca_linked = "CA" + "2" * 32
    ca_esc = "CA" + "3" * 32
    ca_old = "CA" + "4" * 32
    app = create_app(_make_settings(tmp_path, supervisor_phone_number="+14158909999", outbound_operator_token="test-" + "hud-operator"))
    with TestClient(app) as client:
        with client.websocket_connect("/ws/hud", headers={"X-Operator-Token": "test-" + "hud-operator"}) as hud:
            hud.receive_json()  # initial snapshot

            # Non-dict JSON handoff, invalid/short CallSid, or unknown call with incidentId emit ZERO broadcasts or <Dial>
            r_list = client.post(
                "/connect-action",
                data={
                    "CallSid": ca_clean,
                    "CallStatus": "completed",
                    "From": "+14158901111",
                    "ForwardedFrom": "+14158902222",
                    "HandoffData": '["unexpected"]',
                },
            )
            assert r_list.status_code == 200 and ET.fromstring(r_list.text).find(".//Dial") is None and "<Hangup" in r_list.text

            for bad_sid in ("bad sid!", "CA12345678"):
                r_nosid = client.post(
                    "/connect-action",
                    data={"CallSid": bad_sid, "HandoffData": '{"reasonCode":"dtmf-supervisor-handoff"}'},
                )
                assert r_nosid.status_code == 200 and ET.fromstring(r_nosid.text).find(".//Dial") is None

            r_unbound_inc = client.post(
                "/connect-action",
                data={
                    "CallSid": "CA" + "9" * 32,
                    "CallStatus": "completed",
                    "HandoffData": '{"reasonCode":"dtmf-supervisor-handoff","incidentId":"INC-1041"}',
                },
            )
            assert r_unbound_inc.status_code == 200 and ET.fromstring(r_unbound_inc.text).find(".//Dial") is None

            # Unknown valid-format CallSid (even with NO incidentId) emits ZERO broadcasts or <Dial>
            r_unknown_no_inc = client.post(
                "/connect-action",
                data={"CallSid": "CA" + "8" * 32, "CallStatus": "completed", "HandoffData": '{"reasonCode":"dtmf-supervisor-handoff"}'},
            )
            assert r_unknown_no_inc.status_code == 200 and ET.fromstring(r_unknown_no_inc.text).find(".//Dial") is None

            # Normal completed call without incidentId scrubs arbitrary reasonCode/status; proves prior failed requests emitted nothing
            app.state.db.upsert_call(ca_clean, "VX-C", "+14158901111")
            r_normal = client.post(
                "/connect-action",
                data={
                    "CallSid": ca_clean,
                    "CallStatus": "hacked_status",
                    "HandoffData": '{"reasonCode":"arbitrary-reason","callerPhone":"+14158903333"}',
                },
            )
            assert r_normal.status_code == 200 and ET.fromstring(r_normal.text).find(".//Dial") is None
            ev2 = hud.receive_json()
            assert ev2 == {
                "type": "connect_action",
                "callSid": mask_call_sid(ca_clean),
                "callStatus": "",
                "handoff": {"reasonCode": "", "incidentId": ""},
            }
            assert ca_clean not in json.dumps(ev2)

            # Mismatched incidentId on linked call fails closed (zero broadcast / zero <Dial>)
            app.state.db.upsert_call(ca_linked, "VX-L", "+14158901111")
            app.state.db.update_call_metrics(ca_linked, incident_id="INC-1041")
            r_mismatch = client.post(
                "/connect-action",
                data={
                    "CallSid": ca_linked,
                    "CallStatus": "completed",
                    "HandoffData": '{"reasonCode":"dtmf-supervisor-handoff","incidentId":"INC-1042"}',
                },
            )
            assert r_mismatch.status_code == 200 and ET.fromstring(r_mismatch.text).find(".//Dial") is None

            # Valid linked call without supervisor escalation reason emits recorded <Hangup /> cleanly
            r_real = client.post(
                "/connect-action",
                data={"CallSid": ca_linked, "CallStatus": "completed", "HandoffData": '{"incidentId":"INC-1041"}'},
            )
            assert r_real.status_code == 200 and ET.fromstring(r_real.text).find(".//Dial") is None
            ev3 = hud.receive_json()
            assert ev3["callSid"] == mask_call_sid(ca_linked) and ca_linked not in ev3["callSid"] and ev3["handoff"] == {"reasonCode": "", "incidentId": "INC-1041"}

            # Direct DB lookup resolves calls even when >205 newer calls exist in DB
            app.state.db.upsert_call(ca_old, "VX-OLD", "+14158901111")
            app.state.db.update_call_metrics(ca_old, incident_id="INC-1041")
            for idx in range(205):
                app.state.db.upsert_call(f"CA{idx:032x}", f"VX-{idx}", "+14158900001")
            r_old_mismatch = client.post(
                "/connect-action",
                data={
                    "CallSid": ca_old,
                    "CallStatus": "completed",
                    "HandoffData": '{"reasonCode":"dtmf-supervisor-handoff","incidentId":"INC-1042"}',
                },
            )
            assert r_old_mismatch.status_code == 200 and ET.fromstring(r_old_mismatch.text).find(".//Dial") is None

            # A known ACTIVE call and valid link alone cannot authorize a transfer.
            db = app.state.db
            db.upsert_call(ca_esc, "VX-E", "+14158901111")
            db.update_call_metrics(ca_esc, incident_id="INC-1041")
            reason = "dtmf-supervisor-handoff"
            payload = {"CallSid": ca_esc, "HandoffData": json.dumps({"reasonCode": reason, "incidentId": "INC-1041"})}
            def callback(data):
                response = client.post("/connect-action", data=data)
                assert response.status_code == 200
                return ET.fromstring(response.text).findall(".//Dial")

            assert not callback(payload)
            assert hud.receive_json()["callSid"] == mask_call_sid(ca_esc)
            assert db.grant_transfer_authorization(ca_esc, "INC-1041", reason, "+14158909999")
            assert not callback({**payload, "CallSid": ca_linked})
            assert not callback({**payload, "HandoffData": json.dumps({"reasonCode": reason})})
            assert not callback({**payload, "HandoffData": json.dumps({"reasonCode": "supervisor-escalation", "incidentId": "INC-1041"})})
            dial, = callback(payload)
            assert dial.text == "+14158909999" and dial.attrib["timeLimit"] == "300"
            assert not callback(payload)
            assert not db.grant_transfer_authorization(ca_esc, "INC-1041", reason, "+14158909999", cooldown_sec=0)

            # Linked live call completing WITHOUT HandoffData.incidentId uses verified DB linkage cleanly
            r_linked_empty = client.post(
                "/connect-action",
                data={"CallSid": ca_esc, "CallStatus": "completed"},
            )
            assert r_linked_empty.status_code == 200 and "ticket has been recorded" in r_linked_empty.text and ET.fromstring(r_linked_empty.text).find(".//Dial") is None

            # Malformed/falsy/null incidentId or non-string/null reasonCode MUST fail closed (NOT fall back to ticket recorded)
            for bad_hd in (
                '{"incidentId":null}',
                '{"incidentId":false}',
                '{"incidentId":[]}',
                '{"incidentId":0}',
                '{"incidentId":""}',
                '{"reasonCode":null,"incidentId":"INC-1041"}',
                '{"reasonCode":[],"incidentId":"INC-1041"}',
            ):
                r_bad = client.post(
                    "/connect-action",
                    data={"CallSid": ca_linked, "CallStatus": "completed", "HandoffData": bad_hd},
                )
                assert r_bad.status_code == 200
                assert "Thank you for trying the DispatchZero prototype" in r_bad.text
                assert "ticket has been recorded" not in r_bad.text and ET.fromstring(r_bad.text).find(".//Dial") is None


def test_outbound_call_auth_toll_fraud_cap_and_cooldown(tmp_path: Path) -> None:
    op_token = "operator_secret_demo_token_32chars"
    # Disabled by default -> 403
    disabled_app = create_app(_make_settings(tmp_path / "dis"))
    with TestClient(disabled_app) as c_dis:
        assert c_dis.post("/api/outbound-call", json={"to": "+14158900101", "consent": True}).status_code == 403

    settings = _make_settings(
        tmp_path,
        enable_outbound_calls=True,
        outbound_operator_token=op_token,
        outbound_rate_limit_max=2,
        outbound_rate_limit_window_sec=60,
    )
    app = create_app(settings)
    headers = {"X-Operator-Token": op_token}
    with TestClient(app) as client:
        # Missing, wrong, or non-ASCII operator tokens return 403 (never 500)
        from app.security import constant_time_equal

        assert constant_time_equal("tökén-é", op_token) is False
        assert client.post("/api/outbound-call", json={"to": "+14158900101", "consent": True}).status_code == 403
        assert (
            client.post("/api/outbound-call", json={"to": "+14158900101", "consent": True}, headers=[(b"x-operator-token", b"t\xe9st")]).status_code
            == 403
        )
        assert (
            client.post("/api/outbound-call", json={"to": "+14158900101", "consent": True}, headers={"X-Operator-Token": "wrong"}).status_code
            == 403
        )
        assert client.post("/api/outbound-call", json={"to": "+14158900101", "consent": False}, headers=headers).status_code == 400

        # Non-US/CA Caribbean NANP, premium 900/976 exchange, N11, fictional 555, UK -> all 422
        for bad_num in (
            "555-1234",
            "+447700900123",
            "+18765550101",
            "+18095550101",
            "+19008900101",
            "+14159760101",
            "+14159110101",
            "+19118900101",
            "+14155550101",
            "+14150120101",
            "+15232345678",
            "+18\u0667\u06662345678",
            "+1415\u0668900101",
        ):
            assert client.post("/api/outbound-call", json={"to": bad_num, "consent": True}, headers=headers).status_code == 422

        r1 = client.post("/api/outbound-call", json={"to": "+14158900101", "consent": True}, headers=headers)
        assert r1.status_code == 503
        assert r1.json()["configured"] is False

        r2 = client.post("/api/outbound-call", json={"to": "+14158900102", "consent": True}, headers=headers)
        assert r2.status_code == 503

        r3 = client.post("/api/outbound-call", json={"to": "+14158900103", "consent": True}, headers=headers)
        assert r3.status_code == 429


def test_outbound_call_atomic_daily_cap_and_dest_cooldown(tmp_path: Path, caplog) -> None:
    op_token = "operator_secret_demo_token_32chars"
    settings = _make_settings(
        tmp_path,
        enable_outbound_calls=True,
        outbound_operator_token=op_token,
        twilio_account_sid="AC" + "2" * 32,
        twilio_auth_token="token_" + "x" * 24,
        twilio_phone_number="+14158900000",
        outbound_rate_limit_max=10,
        max_daily_outbound_calls=2,
        outbound_dest_cooldown_sec=120,
    )
    app = create_app(settings)
    headers = {"X-Operator-Token": op_token}
    with TestClient(app) as client:
        # Definitive 400 error with non-integer code logs code=unknown without leaking string/phone text
        with caplog.at_level("WARNING"):
            app.state.http.post = AsyncMock(
                return_value=httpx.Response(400, json={"code": "dial +14158901234 failed", "message": "trial unverified"})
            )
            assert client.post("/api/outbound-call", json={"to": "+14158900110", "consent": True}, headers=headers).status_code == 502
        assert app.state.db.count_outbound_today() == 0
        assert "+14158901234" not in caplog.text
        assert "code=unknown" in caplog.text

        # Ambiguous timeout / 201 missing SID / malformed JSON retain the reserved slot against retries
        app.state.http.post = AsyncMock(side_effect=httpx.TimeoutException("timeout"))
        assert client.post("/api/outbound-call", json={"to": "+14158900110", "consent": True}, headers=headers).status_code == 504
        assert app.state.db.count_outbound_today() == 1

        app.state.http.post = AsyncMock(return_value=httpx.Response(201, json={"sid": "CA12345678"}))
        assert client.post("/api/outbound-call", json={"to": "+14158900114", "consent": True}, headers=headers).status_code == 502
        assert app.state.db.count_outbound_today() == 2
        # Daily cap (2) now blocks additional calls even though prior ambiguous requests failed
        assert client.post("/api/outbound-call", json={"to": "+14158900115", "consent": True}, headers=headers).status_code == 429

    # Fresh DB for clean 201 + cooldown + malformed JSON tests
    app2 = create_app(_make_settings(
        tmp_path / "fresh",
        enable_outbound_calls=True,
        outbound_operator_token=op_token,
        twilio_account_sid="AC" + "2" * 32,
        twilio_auth_token="token_" + "x" * 24,
        twilio_phone_number="+14158900000",
        outbound_rate_limit_max=10,
        max_daily_outbound_calls=2,
        outbound_dest_cooldown_sec=120,
    ))
    with TestClient(app2) as c2:
        app2.state.http.post = AsyncMock(return_value=httpx.Response(201, json={"sid": "CA" + "a" * 32, "status": {"nested": "LEAK_STATUS"}}))
        ok_resp = c2.post("/api/outbound-call", json={"to": "+14158900111", "consent": True}, headers=headers)
        assert ok_resp.status_code == 201 and ok_resp.json()["status"] == "queued"
        assert app2.state.http.post.await_args.kwargs["data"]["Url"] == "https://voice.example.test/twiml"
        assert c2.post("/api/outbound-call", json={"to": "+14158900111", "consent": True}, headers=headers).status_code == 429

        app2.state.http.post = AsyncMock(return_value=httpx.Response(201, content=b"not-json"))
        assert c2.post("/api/outbound-call", json={"to": "+14158900112", "consent": True}, headers=headers).status_code == 502
        assert c2.post("/api/outbound-call", json={"to": "+14158900113", "consent": True}, headers=headers).status_code == 429


@pytest.mark.asyncio
async def test_llm_does_not_failover_after_partial_output(tmp_path: Path) -> None:
    import json as _json
    from app.llm import ADCState, VertexStreamingClient

    adc1_path = tmp_path / "adc1.json"
    adc2_path = tmp_path / "adc2.json"
    adc_data = {"client_id": "cid", "client_secret": "sec", "refresh_token": "tok", "project_id": "proj1"}
    adc1_path.write_text(_json.dumps(adc_data), encoding="utf-8")
    adc2_path.write_text(_json.dumps(adc_data), encoding="utf-8")

    client = VertexStreamingClient(adc_primary=str(adc1_path), adc_fallback=str(adc2_path))
    attempts: list[str] = []

    class _FakeStreamCtx:
        def __init__(self, idx: int) -> None:
            self.idx = idx
            self.status_code = 200

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        def raise_for_status(self) -> None:
            return None

        async def aiter_lines(self):
            yield 'data: {"candidates":[{"content":{"parts":[{"text":"Partial hello "}]}}]}'
            raise httpx.ReadError("mid-stream drop")

    async def _fake_get_token(adc: ADCState) -> str:
        return "fake-token"

    def _fake_stream(method: str, url: str, **kwargs):
        attempts.append(url)
        return _FakeStreamCtx(len(attempts))

    client._get_token = _fake_get_token  # type: ignore[method-assign]
    client.http_client.stream = _fake_stream  # type: ignore[method-assign]

    collected: list[str] = []
    with pytest.raises(httpx.ReadError):
        async for ev in client.stream_turn(
            system_prompt="sys",
            contents=[{"role": "user", "parts": [{"text": "hi"}]}],
            tool_declarations=[],
            tool_runner=AsyncMock(return_value={}),
        ):
            if ev.kind == "text":
                collected.append(ev.text)

    await client.close()
    assert collected == ["Partial hello "]
    assert len(attempts) == 1


def test_constant_time_equal_surrogates_and_concurrent_outbound_limits(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor
    from app.db import DispatchDB
    from app.security import constant_time_equal, mask_phone

    assert constant_time_equal("\ud800", "secret") is False
    assert constant_time_equal("secret", "\ud800") is False
    assert constant_time_equal("t\xe9st", "t\xe9st") is True
    assert mask_phone({"k": 1}) == "***" and mask_phone(123456) == "***"

    # Two independent DB instances racing daily_cap=1 across distinct targets
    db_file_cap = str(tmp_path / "race_cap.db")
    db_cap_a, db_cap_b = DispatchDB(db_file_cap), DispatchDB(db_file_cap)

    def _attempt_cap(args: tuple[DispatchDB, str]):
        db_conn, phone = args
        return db_conn.reserve_outbound_slot(phone, max_daily=1, cooldown_sec=0)

    with ThreadPoolExecutor(max_workers=4) as pool:
        cap_results = list(
            pool.map(
                _attempt_cap,
                [(db_cap_a, "+14158900201"), (db_cap_b, "+14158900202"), (db_cap_a, "+14158900203"), (db_cap_b, "+14158900204")],
            )
        )
    assert sum(1 for ok, _ in cap_results if ok) == 1
    assert sorted(reason for ok, reason in cap_results if not ok) == ["daily_cap", "daily_cap", "daily_cap"]

    # Two independent DB instances racing cooldown_sec=300 on the same target
    db_file_cd = str(tmp_path / "race_cd.db")
    db_cd_a, db_cd_b = DispatchDB(db_file_cd), DispatchDB(db_file_cd)

    def _attempt_cd(db_conn: DispatchDB):
        return db_conn.reserve_outbound_slot("+14158900299", max_daily=10, cooldown_sec=300)

    with ThreadPoolExecutor(max_workers=4) as pool:
        cd_results = list(pool.map(_attempt_cd, [db_cd_a, db_cd_b, db_cd_a, db_cd_b]))
    assert sum(1 for ok, _ in cd_results if ok) == 1
    assert sorted(reason for ok, reason in cd_results if not ok) == ["cooldown", "cooldown", "cooldown"]


def test_multiconnection_incident_dispatch_races_and_legacy_quarantine(tmp_path: Path) -> None:
    import sqlite3
    from concurrent.futures import ThreadPoolExecutor
    from app.db import DispatchDB

    # 1. Two-connection race on create_or_merge_incident (same-sector merge + distinct-sector ID uniqueness)
    race_db_path = str(tmp_path / "inc_race.db")
    db1, db2 = DispatchDB(race_db_path), DispatchDB(race_db_path)

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_m1 = pool.submit(db1.create_or_merge_incident, "+15550191001", "210 Pine Ave, Northgate", "gas_leak", "HIGH", "Smell A")
        f_m2 = pool.submit(db2.create_or_merge_incident, "+15550191002", "214 Pine Ave, Northgate", "gas_leak", "CRITICAL", "Smell B")
        m1, m2 = f_m1.result(), f_m2.result()
    assert m1["ok"] is True and m2["ok"] is True
    assert m1["incident_id"] == m2["incident_id"]
    merged = next(i for i in db1.list_incidents() if i["incident_id"] == m1["incident_id"])
    assert merged["report_count"] == 2
    assert set(merged["caller_phones"]) == {"+15550191001", "+15550191002"}

    def _create_distinct(idx: int):
        conn = db1 if idx % 2 == 0 else db2
        return conn.create_or_merge_incident(f"+15550192{idx:03d}", f"Milepost {idx} Rural", f"haz_{idx}", "MEDIUM", f"D{idx}")

    with ThreadPoolExecutor(max_workers=4) as pool:
        dist_res = list(pool.map(_create_distinct, range(8)))
    assert all(r["ok"] is True for r in dist_res)
    dist_ids = [r["incident_id"] for r in dist_res]
    assert len(set(dist_ids)) == 8

    # 2. Two-connection race on dispatch_nearest_unit for single available gas unit (GAS-04)
    gas_a = db1.create_or_merge_incident("+15550193001", "Harborview Pier 1", "gas_leak", "CRITICAL", "Gas 1")
    gas_b = db2.create_or_merge_incident("+15550193002", "Midtown 5th St", "gas_leak", "CRITICAL", "Gas 2")
    with ThreadPoolExecutor(max_workers=2) as pool:
        fd1 = pool.submit(db1.dispatch_nearest_unit, gas_a["incident_id"], "gas")
        fd2 = pool.submit(db2.dispatch_nearest_unit, gas_b["incident_id"], "gas")
        dr1, dr2 = fd1.result(), fd2.result()
    assert int(dr1["ok"] is True) + int(dr2["ok"] is True) == 1
    assert int(bool(dr1.get("queued"))) + int(bool(dr2.get("queued"))) == 1
    gas_assigned = [i for i in db1.list_incidents() if i.get("assigned_unit_id") == "GAS-04"]
    assert len(gas_assigned) == 1

    # 3. Legacy pre-migration DB quarantine + malformed HandoffData on live non-simulator CA row
    legacy_db_path = str(tmp_path / "legacy.db")
    legacy_ca = "CA" + "a" * 32
    with sqlite3.connect(legacy_db_path) as con:
        con.execute(
            """
            CREATE TABLE calls (
                call_sid TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                caller_phone TEXT NOT NULL,
                direction TEXT NOT NULL,
                language TEXT NOT NULL DEFAULT 'en-US',
                status TEXT NOT NULL,
                barge_in_count INTEGER NOT NULL DEFAULT 0,
                last_ttft_ms REAL,
                incident_id TEXT,
                started_at TEXT NOT NULL,
                ended_at TEXT
            )
            """
        )
        con.execute(
            "INSERT INTO calls (call_sid, session_id, caller_phone, direction, status, incident_id, started_at) VALUES (?, 'VX-LEG', '+15550194000', 'inbound', 'ACTIVE', 'INC-1041', '2026-01-01T00:00:00Z')",
            (legacy_ca,),
        )
        con.commit()

    migrated_db = DispatchDB(legacy_db_path)
    assert migrated_db.get_call(legacy_ca) is None

    app = create_app(_make_settings(tmp_path, db_path=legacy_db_path, supervisor_phone_number="+14158909999", outbound_operator_token="test-" + "hud-operator"))
    live_ca = "CA" + "b" * 32
    with TestClient(app) as client:
        with client.websocket_connect("/ws/hud", headers={"X-Operator-Token": "test-" + "hud-operator"}) as hud:
            hud.receive_json()  # initial snapshot
            r_leg = client.post(
                "/connect-action",
                data={"CallSid": legacy_ca, "CallStatus": "completed", "HandoffData": '{"reasonCode":"dtmf-supervisor-handoff","incidentId":"INC-1041"}'},
            )
            assert r_leg.status_code == 200 and "Thank you for trying the DispatchZero prototype" in r_leg.text and ET.fromstring(r_leg.text).find(".//Dial") is None

            app.state.db.upsert_call(live_ca, "VX-L1", "+15550194001", is_simulator=False)
            app.state.db.update_call_metrics(live_ca, incident_id="INC-1041")
            for bad_hd in ("{bad-json", "[1,2]"):
                r_bad = client.post("/connect-action", data={"CallSid": live_ca, "CallStatus": "completed", "HandoffData": bad_hd})
                assert r_bad.status_code == 200 and "Thank you for trying the DispatchZero prototype" in r_bad.text and ET.fromstring(r_bad.text).find(".//Dial") is None

            # Verify zero HUD broadcasts from quarantined legacy row or malformed HandoffData
            probe_ca = "CA" + "c" * 32
            app.state.db.upsert_call(probe_ca, "VX-P", "+15550194002", is_simulator=False)
            assert client.post("/connect-action", data={"CallSid": probe_ca, "CallStatus": "completed"}).status_code == 200
            assert hud.receive_json()["callSid"] == mask_call_sid(probe_ca)


@pytest.mark.asyncio
async def test_outbound_status_enum_and_sms_sid_validation(tmp_path: Path) -> None:
    from app.db import DispatchDB
    from app.tools import ToolExecutor

    op_token = "operator_secret_demo_token_32chars"
    settings = _make_settings(
        tmp_path,
        enable_outbound_calls=True,
        outbound_operator_token=op_token,
        twilio_account_sid="AC" + "3" * 32,
        twilio_auth_token="token_" + "y" * 24,
        twilio_phone_number="+14158900000",
        outbound_rate_limit_max=20,
        max_daily_outbound_calls=10,
        outbound_dest_cooldown_sec=0,
        max_daily_live_sms=10,
        sms_dest_cooldown_sec=0,
    )
    app = create_app(settings)
    headers = {"X-Operator-Token": op_token}
    with TestClient(app) as client:
        # Dial-only consent=True without sms_consent MUST NOT record live SMS opt-in
        app.state.http.post = AsyncMock(
            return_value=httpx.Response(201, json={"sid": "CA" + "d" * 32, "status": "arbitrary_evil_status"})
        )
        r_evil = client.post("/api/outbound-call", json={"to": "+14158900111", "consent": True}, headers=headers)
        assert r_evil.status_code == 201 and r_evil.json()["status"] == "queued"
        assert app.state.db.has_sms_opt_in("+14158900111") is False

        # Explicit sms_consent=True DOES record destination-bound live SMS opt-in
        app.state.http.post = AsyncMock(
            return_value=httpx.Response(201, json={"sid": "CA" + "e" * 32, "status": "RINGING"})
        )
        r_ok = client.post(
            "/api/outbound-call",
            json={"to": "+14158900112", "consent": True, "sms_consent": True},
            headers=headers,
        )
        assert r_ok.status_code == 201 and r_ok.json()["status"] == "ringing"
        assert app.state.db.has_sms_opt_in("+14158900112") is True

    # Live _send_sms requires recorded destination opt-in BEFORE reserving/calling Twilio;
    # once opted in, malformed/surrogate/bad SID records QUEUED_TWILIO (twilio_sid=None); valid SM SID persists privately
    db = DispatchDB(str(tmp_path / "sms_sid.db"))
    caller = "+14158900113"
    inc = db.create_or_merge_incident(caller, "Oakridge Elm St", "downed_power_line", "HIGH", "Wire")
    async with httpx.AsyncClient() as http:
        ex = ToolExecutor(db=db, settings=settings, http_client=http, is_simulator=False)
        no_opt_post = AsyncMock(return_value=httpx.Response(201, json={"sid": "SM" + "a" * 32}))
        http.post = no_opt_post  # type: ignore[method-assign]
        res_no_opt = await ex.execute("send_caller_sms_receipt", {"incident_id": inc["incident_id"]}, caller, call_sid="CA-NOOPT", caller_attested=True)
        assert res_no_opt["ok"] is False and "opt-in" in res_no_opt["error"].lower()
        assert no_opt_post.await_count == 0
        db.record_sms_opt_in(caller, "CA-OPTIN", "dtmf_2_caller_opt_in")

        res_old = await ex.execute("send_caller_sms_receipt", {"incident_id": inc["incident_id"]}, caller, call_sid="CA-NEW", caller_attested=True)
        assert not res_old["ok"] and not no_opt_post.await_count
        for idx, bad_resp in enumerate((
            httpx.Response(201, content=b"not-json"),
            httpx.Response(201, json={"sid": {"nested": "bad"}}),
            httpx.Response(201, content=b'{"sid": "\\ud800"}'),
            httpx.Response(201, json={"sid": "BAD-SID"}),
        )):
            db.record_sms_opt_in(caller, f"CA-SMS-{idx}", "dtmf_2_caller_opt_in")
            mock_post = AsyncMock(return_value=bad_resp)
            http.post = mock_post  # type: ignore[method-assign]
            res = await ex.execute("send_caller_sms_receipt", {"incident_id": inc["incident_id"]}, caller, call_sid=f"CA-SMS-{idx}", caller_attested=True)
            assert res["ok"] is True
            assert res["delivery_mode"] == "QUEUED_TWILIO"
            assert "twilio_sid" not in res
            assert mock_post.await_count == 1
            persisted = next(r for r in db.list_sms_receipts(limit=20, redact_phones=False) if r["receipt_id"] == res["receipt_id"])
            assert persisted["twilio_sid"] is None, f"idx={idx}"

        valid_sm = "SM" + "f" * 32
        ok_post = AsyncMock(return_value=httpx.Response(201, json={"sid": valid_sm}))
        http.post = ok_post  # type: ignore[method-assign]
        db.record_sms_opt_in(caller, "CA-SMS-OK", "dtmf_2_caller_opt_in")
        res_ok = await ex.execute("send_caller_sms_receipt", {"incident_id": inc["incident_id"]}, caller, call_sid="CA-SMS-OK", caller_attested=True)
        assert res_ok["ok"] is True and res_ok["delivery_mode"] == "QUEUED_TWILIO" and "twilio_sid" not in res_ok
        persisted_ok = next(r for r in db.list_sms_receipts(limit=20, redact_phones=False) if r["receipt_id"] == res_ok["receipt_id"])
        assert persisted_ok["twilio_sid"] == valid_sm

        # Repeat (call_sid, incident_id) idempotency rejects without calling Twilio
        repeat_post = AsyncMock(return_value=httpx.Response(201, json={"sid": valid_sm}))
        http.post = repeat_post  # type: ignore[method-assign]
        res_dup = await ex.execute("send_caller_sms_receipt", {"incident_id": inc["incident_id"]}, caller, call_sid="CA-SMS-OK", caller_attested=True)
        assert res_dup["ok"] is False and repeat_post.await_count == 0

        # Non-US/CA, Caribbean, premium 900, and fictional 555 phones blocked from live SMS without calling Twilio
        for idx, blocked_phone in enumerate(("+447700900123", "+18765550101", "+19008900101", "+15550199999")):
            inc_b = db.create_or_merge_incident(blocked_phone, f"Sector {idx}", "water_main_break", "MEDIUM", "Pipe")
            blk_post = AsyncMock(return_value=httpx.Response(201, json={"sid": valid_sm}))
            http.post = blk_post  # type: ignore[method-assign]
            res_blk = await ex.execute("send_caller_sms_receipt", {"incident_id": inc_b["incident_id"]}, blocked_phone, call_sid=f"CA-BLK-{idx}", caller_attested=True)
            assert res_blk["ok"] is False and blk_post.await_count == 0

    # Atomic live SMS destination cooldown, daily cap & 400-release check
    cap_settings = _make_settings(
        tmp_path / "sms_cap",
        twilio_account_sid="AC" + "3" * 32,
        twilio_auth_token="token_" + "y" * 24,
        twilio_phone_number="+14158900000",
        max_daily_live_sms=2,
        sms_dest_cooldown_sec=120,
    )
    cap_db = DispatchDB(cap_settings.db_path)
    for idx, opt_num in enumerate(["+14158900114"] * 3 + ["+14158900115", "+14158900101"]):
        cap_db.record_sms_opt_in(opt_num, f"CA-CAP-{idx}", "dtmf_2_caller_opt_in")
    async with httpx.AsyncClient() as http_cap:
        ex_cap = ToolExecutor(db=cap_db, settings=cap_settings, http_client=http_cap, is_simulator=False)
        # Caller B without opt-in is still rejected even while Caller A is opted in
        inc_b_noopt = cap_db.create_or_merge_incident("+14158900201", "Oakridge Elm St", "gas_leak", "HIGH", "Smell")
        noopt_b_post = AsyncMock(return_value=httpx.Response(201, json={"sid": "SM" + "9" * 32}))
        http_cap.post = noopt_b_post  # type: ignore[method-assign]
        res_b_noopt = await ex_cap.execute("send_caller_sms_receipt", {"incident_id": inc_b_noopt["incident_id"]}, "+14158900201", call_sid="CA-NOOPT-B", caller_attested=True)
        assert res_b_noopt["ok"] is False and noopt_b_post.await_count == 0
        inc_c1 = cap_db.create_or_merge_incident("+14158900114", "Midtown 5th St", "gas_leak", "HIGH", "Smell")
        http_cap.post = AsyncMock(return_value=httpx.Response(400, json={"code": 21211}))  # type: ignore[method-assign]
        r_400 = await ex_cap.execute("send_caller_sms_receipt", {"incident_id": inc_c1["incident_id"]}, "+14158900114", call_sid="CA-CAP-0", caller_attested=True)
        assert r_400["ok"] is False and r_400["delivery_mode"] == "FAILED_HTTP_400"

        http_cap.post = AsyncMock(return_value=httpx.Response(201, json={"sid": "SM" + "1" * 32}))  # type: ignore[method-assign]
        r_c1 = await ex_cap.execute("send_caller_sms_receipt", {"incident_id": inc_c1["incident_id"]}, "+14158900114", call_sid="CA-CAP-1", caller_attested=True)
        assert r_c1["ok"] is True

        # Same destination within cooldown from a DIFFERENT call blocked without HTTP POST
        cd_post = AsyncMock(return_value=httpx.Response(201, json={"sid": "SM" + "2" * 32}))
        http_cap.post = cd_post  # type: ignore[method-assign]
        r_cd = await ex_cap.execute("send_caller_sms_receipt", {"incident_id": inc_c1["incident_id"]}, "+14158900114", call_sid="CA-CAP-2", caller_attested=True)
        assert r_cd["ok"] is False and cd_post.await_count == 0

        inc_c2 = cap_db.create_or_merge_incident("+14158900115", "Riverside Bridge", "downed_power_line", "HIGH", "Line")
        http_cap.post = AsyncMock(return_value=httpx.Response(201, json={"sid": "SM" + "3" * 32}))  # type: ignore[method-assign]
        assert (await ex_cap.execute("send_caller_sms_receipt", {"incident_id": inc_c2["incident_id"]}, "+14158900115", call_sid="CA-CAP-3", caller_attested=True))["ok"] is True

        # Daily cap (2) now blocks a fresh destination without calling Twilio
        inc_c3 = cap_db.create_or_merge_incident("+14158900101", "Northgate Pine Ave", "transformer_fire", "CRITICAL", "Fire")
        cap_post = AsyncMock(return_value=httpx.Response(201, json={"sid": "SM" + "4" * 32}))
        http_cap.post = cap_post  # type: ignore[method-assign]
        r_cap = await ex_cap.execute("send_caller_sms_receipt", {"incident_id": inc_c3["incident_id"]}, "+14158900101", call_sid="CA-CAP-4", caller_attested=True)
        assert r_cap["ok"] is False and cap_post.await_count == 0


@pytest.mark.asyncio
async def test_dispatchzero_hub_timeout_overflow_and_client_cap() -> None:
    import asyncio
    import time
    from app.main import HubManager

    class _StalledWS:
        def __init__(self) -> None:
            self.closed = False
            self.close_code: int | None = None
            self._release = asyncio.Event()

        async def accept(self) -> None:
            return None

        async def send_json(self, payload: dict) -> None:
            await self._release.wait()

        async def close(self, code: int = 1000) -> None:
            self.closed = True
            self.close_code = code
            self._release.set()

    class _FastWS:
        def __init__(self) -> None:
            self.frames: list[dict] = []

        async def accept(self) -> None:
            return None

        async def send_json(self, payload: dict) -> None:
            self.frames.append(payload)

        async def close(self, code: int = 1000) -> None:
            return None

    # 1. Independent send-timeout eviction (queue size 64 prevents overflow)
    hub_to = HubManager(max_queue_size=64, send_timeout_sec=0.06, max_clients=8)
    ws_st, ws_fast = _StalledWS(), _FastWS()
    assert await hub_to.connect_with_snapshot(ws_st, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    assert await hub_to.connect_with_snapshot(ws_fast, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    t0 = time.perf_counter()
    await hub_to.broadcast({"type": "dtmf", "digit": "1"})
    assert (time.perf_counter() - t0) < 0.15
    await asyncio.sleep(0.12)
    await hub_to.broadcast({"type": "dtmf", "digit": "2"})
    await asyncio.sleep(0.02)
    assert ws_st not in hub_to.connections and ws_st.closed is True
    assert ws_fast in hub_to.connections
    assert [f.get("digit") for f in ws_fast.frames] == [None, "1", "2"]
    await hub_to.close_all()

    # 2. Independent queue-overflow eviction (10.0s timeout guarantees timeout cannot trigger)
    hub_ov = HubManager(max_queue_size=2, send_timeout_sec=10.0, max_clients=8)
    ws_ov_st, ws_ov_fast = _StalledWS(), _FastWS()
    assert await hub_ov.connect_with_snapshot(ws_ov_st, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    assert await hub_ov.connect_with_snapshot(ws_ov_fast, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    await asyncio.sleep(0)
    t1 = time.perf_counter()
    for d in ("0", "1", "2", "3"):
        await hub_ov.broadcast({"type": "dtmf", "digit": d})
        await asyncio.sleep(0)
    assert (time.perf_counter() - t1) < 0.15
    assert ws_ov_st not in hub_ov.connections and ws_ov_st.closed is True
    assert ws_ov_fast in hub_ov.connections
    assert [f.get("digit") for f in ws_ov_fast.frames] == [None, "0", "1", "2", "3"]
    await hub_ov.close_all()

    # 3. /ws/hud max_clients cap rejects excess connections cleanly
    hub_cap = HubManager(max_clients=2)
    c1, c2, c3 = _FastWS(), _FastWS(), _StalledWS()
    assert await hub_cap.connect_with_snapshot(c1, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    assert await hub_cap.connect_with_snapshot(c2, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    assert await hub_cap.connect_with_snapshot(c3, lambda: {"type": "snapshot"}) is False  # type: ignore[arg-type]
    assert c3.closed is True and c3.close_code == 1008 and len(hub_cap.connections) == 2
    await hub_cap.close_all()

    # 4. Slow synchronous snapshot_builder runs off event loop/lock and never stalls broadcast()
    hub_nb = HubManager(max_queue_size=16, send_timeout_sec=1.0, max_clients=8)
    fast_nb = _FastWS()
    await hub_nb.connect(fast_nb)  # type: ignore[arg-type]

    def _slow_snap() -> dict:
        time.sleep(0.25)
        return {"type": "snapshot"}

    snap_task = asyncio.create_task(hub_nb.connect_with_snapshot(_FastWS(), _slow_snap))  # type: ignore[arg-type]
    await asyncio.sleep(0.02)
    t_b0 = time.perf_counter()
    await hub_nb.broadcast({"type": "dtmf", "digit": "9"})
    assert (time.perf_counter() - t_b0) < 0.08
    assert await snap_task is True
    await hub_nb.close_all()

    # 5. Pre-reserved capacity counts pending snapshot builds, releases on error, and replays missed broadcasts
    hub_res = HubManager(max_queue_size=16, send_timeout_sec=1.0, max_clients=1)
    rel_snap = asyncio.Event()
    ws_r1, ws_r2 = _FastWS(), _StalledWS()

    def _blocking_snap() -> dict:
        import threading
        time.sleep(0.18)
        return {"type": "snapshot"}

    t_r1 = asyncio.create_task(hub_res.connect_with_snapshot(ws_r1, _blocking_snap))  # type: ignore[arg-type]
    await asyncio.sleep(0.02)
    # Pending build holds the 1 viewer slot -> second viewer rejected during build
    assert await hub_res.connect_with_snapshot(ws_r2, lambda: {"type": "snapshot"}) is False  # type: ignore[arg-type]
    assert ws_r2.closed is True
    # Broadcast emitted while r1 snapshot was building is replayed right after snapshot
    await hub_res.broadcast({"type": "dtmf", "digit": "7"})
    assert await t_r1 is True
    await asyncio.sleep(0.02)
    assert [(f["type"], f.get("digit")) for f in ws_r1.frames] == [("snapshot", None), ("dtmf", "7")]
    await hub_res.close_all()

    # Failing snapshot builder releases reserved capacity cleanly
    hub_err_res = HubManager(max_clients=1)
    ws_fail, ws_recover = _StalledWS(), _FastWS()

    def _raising_snap() -> dict:
        raise RuntimeError("db_boom")

    assert await hub_err_res.connect_with_snapshot(ws_fail, _raising_snap) is False  # type: ignore[arg-type]
    assert ws_fail.closed is True
    assert await hub_err_res.connect_with_snapshot(ws_recover, lambda: {"type": "snapshot"}) is True  # type: ignore[arg-type]
    await hub_err_res.close_all()
    _ = rel_snap


@pytest.mark.asyncio
async def test_dispatchzero_hud_finally_slot_recovery_and_vertex_failover_budget(tmp_path: Path) -> None:
    import asyncio
    import json
    import time
    from app.llm import VertexStreamingClient

    # 1. /ws/hud receive error releases viewer slot via finally block
    app = create_app(_make_settings(tmp_path))
    async with app.router.lifespan_context(app):
        ws_hud_route = next(r for r in app.routes if getattr(r, "path", "") == "/ws/hud")

        class _ErrHudWS:
            def __init__(self, target_app) -> None:
                self.app = target_app

            async def accept(self) -> None:
                return None

            async def send_json(self, payload: dict) -> None:
                return None

            async def receive_text(self) -> str:
                raise RuntimeError("boom_ws_recv")

            async def close(self, code: int = 1000) -> None:
                return None

        await ws_hud_route.endpoint(_ErrHudWS(app))  # type: ignore[arg-type]
        assert len(app.state.hub.connections) == 0

    # 2. Two-ADC / two-model exact attempt order + non-starved fallback + clean-EOF empty stream failover
    adc1 = tmp_path / "adc1.json"
    adc2 = tmp_path / "adc2.json"
    adc1.write_text(
        json.dumps({"quota_project_id": "proj-1", "client_id": "cid1", "client_secret": "csec1", "refresh_token": "rtok1"}),
        encoding="utf-8",
    )
    adc2.write_text(
        json.dumps({"quota_project_id": "proj-2", "client_id": "cid2", "client_secret": "csec2", "refresh_token": "rtok2"}),
        encoding="utf-8",
    )

    class _SSEStream(httpx.AsyncByteStream):
        def __init__(self, chunks: list[bytes], delay: float = 0.0) -> None:
            self._chunks = chunks
            self._delay = delay

        async def __aiter__(self):
            for idx, ch in enumerate(self._chunks):
                if self._delay and (idx > 0 or not ch):
                    await asyncio.sleep(self._delay)
                if ch:
                    yield ch

    attempts_order: list[str] = []

    async def _two_adc_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "oauth2.googleapis.com" in url:
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        proj = "primary" if "proj-1" in url else "fallback"
        mod = "gemini-3.5-flash" if "gemini-3.5-flash" in url else "gemini-3.1-flash-lite"
        attempts_order.append(f"{proj}/{mod}")
        if (proj, mod) == ("primary", "gemini-3.5-flash"):
            # Thought trickle then stall -> triggers first_part_timeout_sec
            return httpx.Response(
                200,
                stream=_SSEStream(
                    [b'data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"hmm"}]}}]}\n\n', b""],
                    delay=0.6,
                ),
            )
        if (proj, mod) == ("fallback", "gemini-3.5-flash"):
            # Clean HTTP 200 EOF with thought-only / zero usable parts -> must failover (not return empty)
            return httpx.Response(
                200,
                stream=_SSEStream([b'data: {"candidates":[{"content":{"parts":[{"thought":true,"text":"only thought"}]}}]}\n\n']),
            )
        if (proj, mod) == ("primary", "gemini-3.1-flash-lite"):
            # Transient 429 on 3rd attempt
            return httpx.Response(429, json={"error": "rate_limited"})
        return httpx.Response(
            200,
            stream=_SSEStream([b'data: {"candidates":[{"content":{"parts":[{"text":"Fallback model active."}]}}]}\n\n']),
        )

    client = VertexStreamingClient(
        adc_primary=str(adc1),
        adc_fallback=str(adc2),
        primary_model="gemini-3.5-flash",
        fallback_model="gemini-3.1-flash-lite",
        first_part_timeout_sec=0.12,
        total_attempt_budget_sec=0.80,
    )
    client.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_two_adc_handler))
    t0 = time.perf_counter()
    events = [
        ev
        async for ev in client.stream_turn(
            system_prompt="s",
            contents=[{"role": "user", "parts": [{"text": "hi"}]}],
            tool_declarations=[],
            tool_runner=lambda n, a: None,  # type: ignore[arg-type,return-value]
        )
    ]
    elapsed_failover = time.perf_counter() - t0
    await client.close()
    assert attempts_order == [
        "primary/gemini-3.5-flash",
        "fallback/gemini-3.5-flash",
        "primary/gemini-3.1-flash-lite",
        "fallback/gemini-3.1-flash-lite",
    ]
    assert elapsed_failover < 0.50
    assert "".join(e.text for e in events if e.kind == "text") == "Fallback model active."

    # 3. Clean-EOF zero-part stream across all candidates raises error cleanly
    async def _empty_eof_handler(request: httpx.Request) -> httpx.Response:
        if "oauth2.googleapis.com" in str(request.url):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        return httpx.Response(200, stream=_SSEStream([b"data: [DONE]\n\n"]))

    client_empty = VertexStreamingClient(
        adc_primary=str(adc1),
        primary_model="gemini-3.5-flash",
        fallback_model="gemini-3.1-flash-lite",
        first_part_timeout_sec=0.2,
        total_attempt_budget_sec=0.5,
    )
    client_empty.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_empty_eof_handler))
    with pytest.raises(RuntimeError, match="empty stream"):
        async for _ in client_empty.stream_turn(
            system_prompt="s",
            contents=[{"role": "user", "parts": [{"text": "hi"}]}],
            tool_declarations=[],
            tool_runner=lambda n, a: None,  # type: ignore[arg-type,return-value]
        ):
            pass
    await client_empty.close()

    # 4. Total retry budget bounds all-stalled providers without hanging
    async def _all_stalled_handler(request: httpx.Request) -> httpx.Response:
        if "oauth2.googleapis.com" in str(request.url):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        await asyncio.sleep(1.0)
        return httpx.Response(200, json={})

    client_stall = VertexStreamingClient(
        adc_primary=str(adc1),
        adc_fallback=str(adc2),
        primary_model="gemini-3.5-flash",
        fallback_model="gemini-3.1-flash-lite",
        first_part_timeout_sec=0.18,
        total_attempt_budget_sec=0.30,
    )
    client_stall.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_all_stalled_handler))
    t1 = time.perf_counter()
    with pytest.raises(TimeoutError):
        async for _ in client_stall.stream_turn(
            system_prompt="s",
            contents=[{"role": "user", "parts": [{"text": "hi"}]}],
            tool_declarations=[],
            tool_runner=lambda n, a: None,  # type: ignore[arg-type,return-value]
        ):
            pass
    elapsed_stall = time.perf_counter() - t1
    await client_stall.close()
    assert elapsed_stall < 0.50


@pytest.mark.asyncio
async def test_gate12_anonymous_isolation_toctou_hazard_and_rate_limiter(tmp_path: Path) -> None:
    import asyncio
    from app.db import DispatchDB
    from app.main import HubManager
    from app.security import SlidingWindowRateLimiter
    from app.tools import ToolExecutor

    db = DispatchDB(str(tmp_path / "gate12_dz.db"))
    exec_live = ToolExecutor(
        db=db,
        settings=_make_settings(tmp_path, supervisor_phone_number="+14158909999"),
        http_client=httpx.AsyncClient(),
        is_simulator=False,
    )
    try:
        # 1. Anonymous callers are isolated per ANON-<call_sid> namespace and cannot touch each other's tickets
        r1 = await exec_live.execute(
            "create_or_merge_incident",
            {
                "location": "300 Harbor Blvd, Bayview",
                "hazard_type": "sparking transformer",
                "severity": "HIGH",
                "details": "Private alley transformer smoke",
                "injuries_reported": False,
            },
            default_caller_phone="ANON-CA" + "a" * 32,
            call_sid="CA" + "a" * 32,
        )
        assert r1["ok"] is True
        inc_id = r1["incident_id"]
        inc_row = db.get_incident(inc_id, is_simulator=False)
        assert inc_row is not None and inc_row["hazard_type"] == "utility_hazard"

        r_bad_disp = await exec_live.execute(
            "dispatch_nearest_unit",
            {"incident_id": inc_id, "unit_type": "electrical"},
            default_caller_phone="ANON-CA" + "b" * 32,
            call_sid="CA" + "b" * 32,
        )
        assert r_bad_disp["ok"] is False

        r_bad_esc = await exec_live.execute(
            "escalate_to_supervisor",
            {"incident_id": inc_id, "reason": "cross-caller probe"},
            default_caller_phone="ANON-CA" + "b" * 32,
            call_sid="CA" + "b" * 32,
        )
        assert r_bad_esc["ok"] is False and r_bad_esc["trigger_handoff"] is False

        r_bad_sms = await exec_live.execute(
            "send_caller_sms_receipt",
            {"incident_id": inc_id},
            default_caller_phone="ANON-CA" + "b" * 32,
            call_sid="CA" + "b" * 32,
        )
        assert r_bad_sms["ok"] is False

        # Cross-caller lookup_sector_outages omits other callers' location/details while preserving owner's
        outage_other = await exec_live.execute(
            "lookup_sector_outages",
            {"location": "Bayview"},
            default_caller_phone="ANON-CA" + "b" * 32,
        )
        match_other = next(i for i in outage_other["active_incidents"] if i["incident_id"] == inc_id)
        assert match_other["owned_by_caller"] is False and "details" not in match_other and "location" not in match_other

        outage_owner = await exec_live.execute(
            "lookup_sector_outages",
            {"location": "Bayview"},
            default_caller_phone="ANON-CA" + "a" * 32,
        )
        match_owner = next(i for i in outage_owner["active_incidents"] if i["incident_id"] == inc_id)
        assert match_owner["owned_by_caller"] is True and "Private alley" in match_owner["details"]

        # 2. Single-TX TOCTOU board-reset generation rejection across dispatch, escalate, and live SMS slot
        gen1 = db.get_board_generation()
        db.reset_demo_board()
        gen2 = db.get_board_generation()
        assert gen2 > gen1
        assert db.dispatch_nearest_unit(inc_id, "electrical", caller_phone="ANON-CA" + "a" * 32, expected_board_generation=gen1)["ok"] is False
        assert db.escalate_incident(inc_id, "late", caller_phone="ANON-CA" + "a" * 32, expected_board_generation=gen1)["ok"] is False
        ok_slot, _ = db.reserve_live_sms_slot("CA" + "a" * 32, inc_id, "+14158901234", 5, 60, caller_phone="ANON-CA" + "a" * 32, expected_board_generation=gen1)
        assert ok_slot is False
    finally:
        await exec_live.http_client.aclose()

    # 3. SlidingWindowRateLimiter max_keys preserves live buckets at saturation (minimum floor 16)
    lim = SlidingWindowRateLimiter(max_requests=2, window_seconds=60, max_keys=16)
    assert lim.allow("10.0.0.0")
    for idx in range(25):
        assert lim.allow(f"10.0.0.{idx}") is (idx < 16)
    assert not lim.allow("10.0.0.0")
    assert len(lim._hits) <= 16

    # 4. HUD per-IP cap (4) & max_queue_size - 1 history replay
    class _MemWS:
        def __init__(self) -> None:
            self.sent: list[str] = []
            self.closed = False

        async def accept(self) -> None:
            return None

        async def send_text(self, text: str) -> None:
            self.sent.append(text)

        async def close(self, code: int = 1000) -> None:
            self.closed = True

    hub = HubManager(max_queue_size=4, max_clients=10, max_clients_per_ip=2)
    ip_sockets = [_MemWS(), _MemWS(), _MemWS()]
    assert await hub.connect(ip_sockets[0], client_ip="203.0.113.5") is True
    assert await hub.connect(ip_sockets[1], client_ip="203.0.113.5") is True
    assert await hub.connect(ip_sockets[2], client_ip="203.0.113.5") is False
    assert ip_sockets[2].closed is True

    for i in range(6):
        await hub.broadcast({"type": "dtmf", "digit": str(i)})

    slow_ws = _MemWS()
    assert await hub.connect_with_snapshot(
        slow_ws,  # type: ignore[arg-type]
        lambda: {"type": "snapshot"},
        client_ip="203.0.113.9",
    )
    assert len(hub._history) == 3  # max_queue_size (4) - 1
    await hub.close_all()


@pytest.mark.asyncio
async def test_gate12_wstoken_replay_stirverstat_sms_opt_in_and_cancel(tmp_path: Path) -> None:
    import asyncio
    from app.cr_protocol import DispatchCallSession
    from app.db import DispatchDB
    from app.llm import StreamEvent
    from app.tools import ToolExecutor

    auth_token = "tok_gate12_dz_secret_32chars_ok"
    op_token = "op_gate12_secret_token_32chars_valid"
    validator = RequestValidator(auth_token)

    # 1. Production guard rejects <24 char operator token and /twiml rejects >16KB body with 413
    bad_cfg = _make_settings(
        tmp_path,
        twilio_account_sid="AC" + "1" * 32,
        twilio_auth_token=auth_token,
        twilio_phone_number="+14158900000",
        require_twilio_signature=True,
        enable_outbound_calls=True,
        outbound_operator_token="short_token",
    )
    bad_app = create_app(bad_cfg)
    with pytest.raises(ValueError, match="24 characters"):
        with TestClient(bad_app):
            pass

    cfg = _make_settings(
        tmp_path,
        twilio_account_sid="AC" + "1" * 32, max_daily_live_sms=10,
        twilio_auth_token=auth_token,
        twilio_phone_number="+14158900000",
        require_twilio_signature=True,
        enable_outbound_calls=True,
        outbound_operator_token=op_token,
        supervisor_phone_number="+14158909999",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        big_body = b"CallSid=" + b"C" * 17000
        assert client.post("/twiml", content=big_body, headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 413

        ca_fail = "CA" + "1" * 32
        p_fail = {"AccountSid":cfg.twilio_account_sid, "CallSid": ca_fail, "Direction": "inbound", "From": "+14158901234", "To": "+14158900000", "StirVerstat": "TN-Validation-Failed-C"}
        sig_fail = validator.compute_signature("https://voice.example.test/twiml", p_fail)
        r_fail = client.post("/twiml", data=p_fail, headers={"X-Twilio-Signature": sig_fail})
        assert r_fail.status_code == 200
        root_fail = ET.fromstring(r_fail.text)
        ws_tok_fail = next(p.attrib["value"] for p in root_fail.findall(".//Parameter") if p.attrib.get("name") == "wsToken")

        ws_url_sig = validator.compute_signature("https://voice.example.test/ws/call", {})
        with client.websocket_connect("/ws/call", headers={"X-Twilio-Signature": ws_url_sig}) as ws:
            ws.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX-STIR-0",
                    "callSid": ca_fail,
                    "from": "+14158901234",
                    "accountSid": cfg.twilio_account_sid, "direction": "inbound", "to": cfg.twilio_phone_number,
                    "customParameters": {"wsToken": ws_tok_fail},
                }
            )
            ws.send_json({"type": "dtmf", "digit": "2"})
            deny_frame = ws.receive_json()
            assert "verified us or canadian number" in deny_frame["token"].lower()
            assert app.state.db.has_sms_opt_in("+14158901234") is False

        # Replaying the exact same single-use wsToken fails closed
        with client.websocket_connect("/ws/call", headers={"X-Twilio-Signature": ws_url_sig}) as ws_replay:
            ws_replay.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX-REPLAY",
                    "callSid": ca_fail,
                    "from": "+14158901234",
                    "accountSid": cfg.twilio_account_sid, "direction": "inbound", "to": cfg.twilio_phone_number,
                    "customParameters": {"wsToken": ws_tok_fail},
                }
            )
            rej = ws_replay.receive_json()
            assert rej["token"] == "Expired or replayed call setup token."

        # Attested TN-Validation-Passed-A allows DTMF-2 opt-in (distinct From avoids inbound cooldown)
        ca_ok = "CA" + "2" * 32
        p_ok = {"AccountSid":cfg.twilio_account_sid, "CallSid": ca_ok, "Direction": "inbound", "From": "+14158902222", "To": "+14158900000", "StirVerstat": "TN-Validation-Passed-A"}
        sig_ok = validator.compute_signature("https://voice.example.test/twiml", p_ok)
        r_ok = client.post("/twiml", data=p_ok, headers={"X-Twilio-Signature": sig_ok})
        root_ok = ET.fromstring(r_ok.text)
        ws_tok_ok = next(p.attrib["value"] for p in root_ok.findall(".//Parameter") if p.attrib.get("name") == "wsToken")
        with client.websocket_connect("/ws/call", headers={"X-Twilio-Signature": ws_url_sig}) as ws_ok:
            ws_ok.send_json(
                {
                    "type": "setup",
                    "sessionId": "VX-STIR-1",
                    "callSid": ca_ok,
                    "from": "+14158902222",
                    "accountSid": cfg.twilio_account_sid, "direction": "inbound", "to": cfg.twilio_phone_number,
                    "customParameters": {"wsToken": ws_tok_ok},
                }
            )
            ws_ok.send_json({"type": "dtmf", "digit": "2"})
            ack = ws_ok.receive_json()
            assert "opt-in recorded" in ack["token"].lower()
            assert app.state.db.has_sms_opt_in("+14158902222") is True

    # 2. Mid-SMS task cancellation persists UNKNOWN_CANCELLED and barge-in preserves pending_handoff_reason
    db2 = DispatchDB(str(tmp_path / "cancel_sms.db"))
    inc = db2.create_or_merge_incident("+14158901234", "Bayview Sub", "electrical", "HIGH", "Pole fire", False)
    db2.record_sms_opt_in("+14158901234", "CA" + "3" * 32, "dtmf_2_caller_opt_in")

    post_entered = asyncio.Event()

    async def _slow_sms_post(*_a, **_kw):
        post_entered.set()
        await asyncio.Event().wait()
        return httpx.Response(201, json={"sid": "SM" + "9" * 32})

    mock_http = httpx.AsyncClient()
    mock_http.post = AsyncMock(side_effect=_slow_sms_post)  # type: ignore[method-assign]
    exec_sms = ToolExecutor(db=db2, settings=cfg, http_client=mock_http, is_simulator=False)
    sms_task = asyncio.create_task(exec_sms._send_sms(inc["incident_id"], "+14158901234", "CA" + "3" * 32, caller_attested=True))
    await asyncio.wait_for(post_entered.wait(), timeout=2)
    sms_task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await sms_task
    await mock_http.aclose()
    receipts = db2.list_sms_receipts(limit=5)
    assert any(r["delivery_mode"] == "UNKNOWN_CANCELLED" for r in receipts)

    class _StubWS:
        async def send_json(self, _payload: dict) -> None:
            return None

    class _NoopLLM:
        async def stream_turn(self, **_kw):
            yield StreamEvent(kind="text", text="Checking.")
            yield StreamEvent(kind="done")

    sess = DispatchCallSession(
        websocket=_StubWS(),  # type: ignore[arg-type]
        db=db2,
        settings=cfg,
        llm=_NoopLLM(),  # type: ignore[arg-type]
        tool_executor=exec_sms,
        broadcast_hud=lambda _p: asyncio.sleep(0),
        is_simulator=True,
    )
    await sess.handle_message({"type": "setup", "sessionId": "VX-H"})
    assert sess.setup_done
    sess.pending_handoff_reason = "Requested shift supervisor"
    await sess.handle_message({"type": "interrupt", "utteranceUntilInterrupt": "Check", "durationUntilInterruptMs": 100})
    assert sess.pending_handoff_reason == "Requested shift supervisor"
    assert db2.get_call(sess.call_sid, include_simulator=True)["barge_in_count"] == 1
    await sess.close()


@pytest.mark.parametrize("number", ["", " ", "123", "+14155550101 ", "not-a-phone"])
def test_signed_startup_requires_an_exact_project_line(tmp_path, number):
    cfg = _make_settings(tmp_path, require_twilio_signature=True, twilio_phone_number=number,
                         twilio_auth_token="test-auth-token")
    with pytest.raises(ValueError, match="TWILIO_PHONE_NUMBER"), TestClient(create_app(cfg, llm_override=object())):
        pass


def test_signed_startup_needs_signing_secret(tmp_path):
    cfg = _make_settings(tmp_path, require_twilio_signature=True, twilio_phone_number="+14155550102",
                         twilio_auth_token="")
    with pytest.raises(ValueError, match="TWILIO_AUTH_TOKEN"), TestClient(create_app(cfg, llm_override=object())):
        pass


@pytest.mark.parametrize("account", ["", " ", "AC123", "AC"+"g"*32, "ZZ"+"1"*32])
def test_signed_startup_requires_project_account(tmp_path, account):
    cfg = _make_settings(tmp_path, require_twilio_signature=True, twilio_phone_number="+14155550102",
                         twilio_account_sid=account, twilio_auth_token="test-auth-token")
    with pytest.raises(ValueError, match="TWILIO_ACCOUNT_SID"), TestClient(create_app(cfg, llm_override=object())):
        pass


def test_signed_account_check_precedes_admission_and_persists_on_grant(tmp_path):
    import sqlite3
    from contextlib import closing
    account, other, line = "AC"+"1"*32, "AC"+"2"*32, "+14155550102"
    cfg = _make_settings(tmp_path, require_twilio_signature=True, twilio_phone_number=line,
                         twilio_account_sid=account, twilio_auth_token="test-auth-token")
    origin = cfg.public_base_url
    signer = RequestValidator(cfg.twilio_auth_token)
    sid = "CA"+"3"*32
    params = {"CallSid":sid, "To":line, "From":"+14155550101", "Direction":"inbound"}
    def issue(extra):
        data = {**params, **extra}
        sig = signer.compute_signature(origin+"/twiml", data)
        return client.post("/twiml", data=data, headers={"X-Twilio-Signature":sig})

    with TestClient(create_app(cfg, llm_override=object())) as client, closing(sqlite3.connect(cfg.db_path)) as conn:
        for invalid in ({}, {"AccountSid":other}, {"AccountSid":""}, {"AccountSid":account,"From":""}):
            assert "<Reject" in issue(invalid).text
        for table in ("admitted_call_digests", "inbound_calls", "twiml_handshakes"):
            assert not conn.execute(f"SELECT 1 FROM {table}").fetchone()
        result = issue({"AccountSid":account})
        assert "<ConversationRelay" in result.text
        assert conn.execute("SELECT account_sid FROM twiml_handshakes").fetchone() == (account,)
        from xml.etree import ElementTree
        grant = ElementTree.fromstring(result.text).find(".//Parameter[@name='wsToken']").attrib["value"]
        # A grant from another account must fail even with a matching setup header.
        with conn:
            conn.execute("UPDATE twiml_handshakes SET account_sid=?", (other,))
        signature = signer.compute_signature(origin+"/ws/call", {})
        with client.websocket_connect("/ws/call", headers={"X-Twilio-Signature":signature}) as ws:
            ws.send_json({"type":"setup", "accountSid":account, "callSid":sid, "direction":"inbound",
                          "from":params["From"], "to":line, "customParameters":{"wsToken":grant}})
            assert ws.receive_json()["token"] == "Call route not authorized."
