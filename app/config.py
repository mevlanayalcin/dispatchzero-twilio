"""Runtime configuration for DispatchZero."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from pydantic_settings import BaseSettings, SettingsConfigDict


@dataclass(frozen=True)
class LanguageProfile:
    """ConversationRelay voice & STT configuration for a supported language."""

    code: str
    label: str
    tts_provider: str
    voice: str
    transcription_provider: str
    speech_model: str
    hints: str


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    public_base_url: str = ""
    port: int = 3120
    db_path: str = "./data/dispatchzero.db"

    vertex_adc_primary: str = ""
    vertex_adc_fallback: str = ""
    vertex_project_primary: str = ""
    vertex_project_fallback: str = ""
    google_cloud_project: str = ""
    vertex_model: str = "gemini-3.5-flash"
    vertex_fallback_model: str = "gemini-3.1-flash-lite"

    twilio_account_sid: str = ""
    twilio_auth_token: str = ""
    twilio_phone_number: str = ""
    supervisor_phone_number: str = ""
    require_twilio_signature: bool = True

    enable_outbound_calls: bool = False
    outbound_operator_token: str = ""
    allow_local_sim_origins: bool = False
    outbound_rate_limit_max: int = 5
    outbound_rate_limit_window_sec: int = 300
    max_daily_outbound_calls: int = 20
    outbound_dest_cooldown_sec: int = 120
    max_daily_live_sms: int = 0
    sms_dest_cooldown_sec: int = 120

    voice_en_us: str = "UgBBYS2sOqTuMpoF3BR0-v4_turbo"
    voice_es_us: str = "uDhfdG2VwEjWZ4JYzggn-v4_turbo"
    voice_tr_tr: str = "IuRRIAcbQK5AQk1XevPj-v4_turbo"

    def resolve_public_base_url(self) -> str:
        """Pin callbacks and the simulator to one configured origin at startup."""
        base = self.public_base_url.strip()
        live = self.require_twilio_signature or self.enable_outbound_calls
        if not base:
            if live:
                raise ValueError(
                    "PUBLIC_BASE_URL is required when REQUIRE_TWILIO_SIGNATURE or "
                    "ENABLE_OUTBOUND_CALLS is enabled."
                )
            return f"http://127.0.0.1:{self.port}"

        error = "PUBLIC_BASE_URL must be an HTTPS origin without credentials, path, query or fragment."
        try:
            parsed = urlsplit(base)
            port = parsed.port
        except ValueError:
            raise ValueError(error) from None
        local_http = not live and parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
        if (
            (parsed.scheme != "https" and not local_http)
            or not parsed.hostname
            or parsed.username is not None
            or parsed.path not in ("", "/")
            or port == 0
            or parsed.netloc.endswith(":")
            or any(c.isspace() or c in "\\?#" for c in base)
        ):
            raise ValueError(error)
        return f"{parsed.scheme}://{parsed.netloc}"

    @property
    def ws_url(self) -> str:
        """Public WebSocket URL advertised in `<ConversationRelay>` TwiML."""
        return self.resolve_public_base_url().replace("http", "ws", 1) + "/ws/call"

    @property
    def connect_action_url(self) -> str:
        """Public HTTPS callback URL for `<Connect action=...>`."""
        return f"{self.resolve_public_base_url()}/connect-action"

    @property
    def language_profiles(self) -> list[LanguageProfile]:
        """Supported mid-call ConversationRelay languages ordered for DTMF 9 cycling."""
        shared_hints = "transformer,substation,gas leak,downed line,Oakridge,Northgate,Harborview,Midtown,Riverside"
        return [
            LanguageProfile(
                code="en-US",
                label="English (US)",
                tts_provider="ElevenLabs",
                voice=self.voice_en_us,
                transcription_provider="Deepgram",
                speech_model="nova-3-general",
                hints=shared_hints,
            ),
            LanguageProfile(
                code="es-US",
                label="Spanish (US)",
                tts_provider="ElevenLabs",
                voice=self.voice_es_us,
                transcription_provider="Deepgram",
                speech_model="nova-3-general",
                hints=f"fuga de gas,cable caído,transformador,{shared_hints}",
            ),
            LanguageProfile(
                code="tr-TR",
                label="Turkish (TR)",
                tts_provider="ElevenLabs",
                voice=self.voice_tr_tr,
                transcription_provider="Deepgram",
                speech_model="nova-3-general",
                hints=f"gaz kaçağı,trafo,elektrik kesintisi,{shared_hints}",
            ),
        ]

    @property
    def twilio_rest_configured(self) -> bool:
        """Return True when outbound REST calls and SMS receipts have valid credentials."""
        return bool(
            self.twilio_account_sid.startswith("AC")
            and len(self.twilio_auth_token) >= 16
            and self.twilio_phone_number.startswith("+")
        )
