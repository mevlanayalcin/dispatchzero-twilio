# DispatchZero

Real-time AI emergency municipal utility dispatch **prototype & voice simulation** built with **Twilio ConversationRelay**, **Deepgram Nova-3**, **ElevenLabs v4**, and **Google Vertex AI Gemini streaming**.

> **Safety & Simulation Notice:** DispatchZero is a hackathon demonstration prototype. All field units, ETAs, and dispatch tickets are simulated in local SQLite state — no real emergency crews are dispatched. For real life-safety emergencies, call **911** (or your local emergency number).

Live hosted dashboard and ConversationRelay endpoint:

- Web HUD & Browser Simulator: `https://dispatch-voice.94-237-97-125.sslip.io`
- TwiML Webhook: `POST https://dispatch-voice.94-237-97-125.sslip.io/twiml` (`X-Twilio-Signature` required)
- Twilio ConversationRelay WebSocket: `wss://dispatch-voice.94-237-97-125.sslip.io/ws/call` (`X-Twilio-Signature` required)
- Browser Simulator WebSocket: `wss://dispatch-voice.94-237-97-125.sslip.io/ws/sim` (origin-verified)
- Twilio Trial PSTN Line: `+1 (737) 221-2163`

## Demo Video

- Public 1080p Live Demo (`2:15`): https://youtu.be/eomfa8IF-kc

## Why DispatchZero

Municipal storm lines collapse when dozens of callers report the same downed feeder line or gas main break simultaneously. DispatchZero answers in sub-second voice turns, merges duplicate reports into active sector clusters, dispatches the nearest available field crew with calculated ETA, sends an SMS ticket confirmation, handles natural caller barge-in interruptions without losing context, and lets callers switch live between English, Spanish, and Turkish mid-call with a single keypress (`DTMF 9`).

## Architecture

![DispatchZero Architecture](docs/architecture.svg)

```
Caller PSTN / Browser Sim
   │
   ▼ POST /twiml (<ConversationRelay>, Deepgram nova-3-general, ElevenLabs v4, Google Failover)
Twilio ConversationRelay  ◄═══ wss://.../ws/call ═══►  FastAPI Call Session
   │  setup / prompt(turnState) / interrupt / dtmf         │
   │  text(last=false|true) / config(lang) / end           ├──► Vertex AI Gemini SSE (~250ms TTFT)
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
uv sync --dev
cp .env.example .env
uv run uvicorn app.main:app --host 127.0.0.1 --port 3120
```

Run the test suite:

```bash
uv run pytest -v
```

Open `http://127.0.0.1:3120` (or the live deployment URL) and click **Start Simulated Call** to interact with the live WebSocket voice pipeline from your browser, test barge-in interrupts, or cycle languages with **DTMF 9**.

## Environment Variables

| Variable | Purpose |
| --- | --- |
| `PUBLIC_BASE_URL` | Public HTTPS origin used for `wss://.../ws/call` and signature verification |
| `PORT` | HTTP listen port (`3120`) |
| `DB_PATH` | SQLite WAL file path |
| `VERTEX_ADC_PRIMARY` | Path to Google Authorized User ADC JSON for Vertex AI |
| `VERTEX_PROJECT_PRIMARY` | Primary GCP project ID for Vertex AI endpoint |
| `VERTEX_MODEL` | Streaming model (`gemini-3.5-flash`) |
| `TWILIO_ACCOUNT_SID` | Enables outbound `/api/outbound-call` and live SMS receipts |
| `TWILIO_AUTH_TOKEN` | Enables `X-Twilio-Signature` validation on `/twiml`, `/connect-action`, and `/ws/call` |
| `TWILIO_PHONE_NUMBER` | E.164 Twilio sender number |
| `REQUIRE_TWILIO_SIGNATURE` | Defaults `true`; validates Twilio webhooks & `/ws/call` upgrades |
| `ENABLE_OUTBOUND_CALLS` | Defaults `false`; set `true` with `OUTBOUND_OPERATOR_TOKEN` for gated US/CA demo calls |
| `OUTBOUND_OPERATOR_TOKEN` | Secret required in `X-Operator-Token` header when `/api/outbound-call` is enabled |

## License

MIT — see [LICENSE](LICENSE).
