# DispatchZero

Real-time AI emergency municipal utility dispatch **prototype & voice simulation** built with **Twilio ConversationRelay**, **Deepgram Nova-3**, **ElevenLabs v4**, and **Google Vertex AI Gemini streaming**.

> **Safety & Simulation Notice:** DispatchZero is a hackathon demonstration prototype. All field units, ETAs, and dispatch tickets are simulated in local SQLite state — no real emergency crews are dispatched. For real life-safety emergencies, call **911** (or your local emergency number).

## Call paths

| Interface | Purpose |
| --- | --- |
| `POST /twiml` | Signed voice webhook for the project number |
| `WSS /ws/call` | ConversationRelay connection using a signed upgrade and single-use setup token |
| `WSS /ws/sim` | Browser test client on the configured origin |
| `WSS /ws/hud` | Public dashboard with limited telemetry |

## Try the browser simulator

Use the local setup below. This exercise uses the app's simulator. It does not prove phone connectivity.

1. Select **Start Simulated Call** and **Scenario: Oakridge Cluster**. Use fictional data only.
2. When the first response arrives, press **1** to hear the linked ticket status. Ask whether another caller reported the same incident.
3. Press **9** to change languages. Interrupt a reply and correct the location. Check that the next response uses the correction.
4. Press **0** to hear the supervisor availability message. A real transfer requires a configured supervisor and an authorized reservation.

No SMS leaves the browser simulation. Live SMS is disabled by default. If a deployment enables it, **2** opts in for that call only. Carrier delivery depends on sender registration and recipient eligibility.

The phone route sets both `interruptible="any"` and `reportInputDuringAgentSpeech="any"` so speech and keypad presses can arrive during playback. The browser uses `/ws/sim` with optional local speech synthesis. It does not place a phone call. The video below illustrates that path.

## Simulator walkthrough

- Narrated browser simulation with synthetic audio (`2:15`): https://youtu.be/eomfa8IF-kc

## Why DispatchZero

Municipal storm lines collapse when dozens of callers report the same downed feeder line or gas main break simultaneously. DispatchZero merges duplicate reports into active sector clusters, assigns a simulated crew with a calculated ETA, supports opt-in SMS receipts, handles natural caller barge-in interruptions without losing context, and lets callers switch live between English, Spanish, and Turkish mid-call with a single keypress (`DTMF 9`).

## Architecture

![DispatchZero Architecture](docs/architecture.svg)

```
Caller PSTN
   │
   ▼ POST /twiml (<ConversationRelay>, Deepgram nova-3-general, ElevenLabs v4, Google Failover)
Twilio ConversationRelay  ◄═══ wss://.../ws/call ═══►  FastAPI Call Session
   │  setup / prompt(turnState) / interrupt / dtmf         │
   │  text(last=false|true) / config(lang) / end           ├──► Vertex AI Gemini SSE (streaming text)
   │                                                       │      └── Native Tool Loop:
   │                                                       │          1. lookup_sector_outages
   │                                                       │          2. create_or_merge_incident
   │                                                       │          3. dispatch_nearest_unit
   │                                                       │          4. send_caller_sms_receipt
   │                                                       │          5. escalate_to_supervisor
   ▼ POST /connect-action (HandoffData)                    │
Supervisor Bridge (<Dial> / <Hangup>)                      └──► SQLite WAL + /ws/hud Radar Console
```

## ConversationRelay Features Used

- **Partial & Final Turn Detection**: `turnDetection="true"`, `includeInPrompt="turn-state"`, `partialPrompts="true"`, `echoPromptFiltering="true"`, `ignoreBackchannel="true"`
- **Interruption / Barge-In Recovery**: `interruptible="any"`, `interruptSensitivity="high"`, immediate async task cancellation and history rewrite to `utteranceUntilInterrupt`
- **Dynamic Multilingual Reconfiguration (`DTMF 9`)**: Sends live `{"type": "config", "language": ..., "session": ...}` across `en-US`, `es-US`, and `tr-TR` without dropping the call
- **Supervisor Escalation (`DTMF 0` or tool)**: Emits `{"type": "end", "handoffData": ...}` handled by `POST /connect-action`
- **Cloud Provider Resilience**: Declares `<Failover>` to Google Journey TTS and Google telephony STT inside TwiML

## Quickstart (Local or Judge Verification)

```bash
uv sync --locked --dev
cp -n .env.example .env
# In .env, set VERTEX_ADC_PRIMARY and VERTEX_PROJECT_PRIMARY first.
# Local browser demo only. In .env use:
# PUBLIC_BASE_URL=http://127.0.0.1:3120
# REQUIRE_TWILIO_SIGNATURE=false
# ENABLE_OUTBOUND_CALLS=false
# ALLOW_LOCAL_SIM_ORIGINS=false
# Keep all Twilio credentials blank in this local-only mode.
uv run uvicorn app.main:app --host 127.0.0.1 --port 3120
```

Run the test suite:

```bash
uv run pytest -q --ignore=tests/test_live_vertex.py
```

Open `http://127.0.0.1:3120` and click **Start Simulated Call** to interact with the live WebSocket voice pipeline from your browser, test barge-in interrupts, or cycle languages with **DTMF 9**.

## Verify a phone deployment

The browser simulator runs only with signatures and outbound calling both disabled, on a private loopback server. Signed deployments disable the simulator and show a phone guide. Set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN and TWILIO_PHONE_NUMBER for signed calls. Both webhook and WebSocket setup must match the configured account and line. The database retains one SHA-256 digest per admitted CallSid to reject duplicate calls after temporary authentication data expires. This protection covers new admissions and records available at migration time.

For a judge calling in, use the project number supplied privately in the testing instructions. No operator token is needed to call in. The optional **Operator call** control is hidden when the outbound API is disabled or unconfigured. A carrier can still restrict outbound destinations.

1. Use a Twilio account with ConversationRelay enabled. Set the public HTTPS origin and the Twilio settings below. Set `REQUIRE_TWILIO_SIGNATURE=true` and `ALLOW_LOCAL_SIM_ORIGINS=false` before exposing the server. Never expose the unsigned loopback configuration. Keep the operator-only outbound dialer off unless explicitly needed.
2. Configure the voice number to send an HTTP **POST** to `https://voice.example.com/twiml` (replace the example host with your own domain). Serve `/ws/call` over WSS and preserve the public host through the proxy. Use one application worker for the in-memory connection limits.
3. Dial the assigned number. Confirm the greeting, a spoken exchange, an interruption and a keypad action. Check the corresponding completed call in Twilio. A green `/health`, a simulated WebSocket or a signed fixture alone cannot establish phone readiness.

To test the model separately, export the Vertex environment variables in the shell and run `REQUIRE_LIVE_VERTEX=1 uv run pytest -q tests/test_live_vertex.py`. This uses the configured cloud project. Never commit credentials or include operator tokens in public demo instructions.

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `PUBLIC_BASE_URL` | Public HTTPS origin used for `wss://.../ws/call` and signature verification |
| `PORT` | HTTP listen port (`3120`) |
| `DB_PATH` | SQLite WAL file path |
| `VERTEX_ADC_PRIMARY` | Path to Google authorized-user ADC JSON (refresh token) for Vertex AI |
| `VERTEX_PROJECT_PRIMARY` | Primary GCP project ID for Vertex AI endpoint |
| `VERTEX_MODEL` | Streaming model (`gemini-3.5-flash`) |
| `TWILIO_ACCOUNT_SID` | Account identity required for signed calls |
| `MAX_DAILY_LIVE_SMS` | Defaults to 0. Only a positive limit can enable live SMS. |
| `TWILIO_AUTH_TOKEN` | Enables `X-Twilio-Signature` validation on `/twiml`, `/connect-action`, and `/ws/call` |
| `TWILIO_PHONE_NUMBER` | Required project phone number in E.164 format. Signed inbound calls must match this destination at admission and setup. |
| `REQUIRE_TWILIO_SIGNATURE` | Defaults `true`; validates Twilio webhooks & `/ws/call` upgrades |
| `ENABLE_OUTBOUND_CALLS` | Defaults `false`; set `true` with `OUTBOUND_OPERATOR_TOKEN` for gated US/CA demo calls |
| `OUTBOUND_OPERATOR_TOKEN` | Secret required in `X-Operator-Token` header when `/api/outbound-call` is enabled |

## License

MIT — see [LICENSE](LICENSE).
