"""Proxy-aware Twilio webhook signature validation, single-use WS tokens, E.164 guards, and bounded rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import deque
from typing import Any
from urllib.parse import urlparse

import phonenumbers
from fastapi import Request, WebSocket
from phonenumbers import PhoneNumberType
from twilio.request_validator import RequestValidator

from app.config import Settings

E164_REGEX = re.compile(r"^\+[1-9][0-9]{6,14}$", re.ASCII)
TWILIO_CA_SID_REGEX = re.compile(r"^CA[0-9a-fA-F]{32}$", re.ASCII)
_US_CA_PARTS_REGEX = re.compile(r"^\+1([2-9][0-9]{2})([2-9][0-9]{2})([0-9]{4})$", re.ASCII)
_ALLOWED_NUMBER_TYPES = frozenset(
    {
        PhoneNumberType.FIXED_LINE,
        PhoneNumberType.MOBILE,
        PhoneNumberType.FIXED_LINE_OR_MOBILE,
    }
)


def validate_e164(phone: str) -> bool:
    """Validate strict ASCII E.164 phone number formatting."""
    return bool(E164_REGEX.fullmatch((phone or "").strip()))


def validate_call_sid(value: Any) -> bool:
    """Return True if value is a strict 34-char Twilio CallSid (CA + 32 hex chars)."""
    if not isinstance(value, str):
        return False
    return bool(TWILIO_CA_SID_REGEX.fullmatch(value.strip()))


def mask_call_sid(call_sid: Any) -> str:
    """Mask Twilio CallSids before exposing telemetry in public HUDs or REST APIs."""
    if not isinstance(call_sid, str):
        return "unknown"
    raw = call_sid.strip()
    if not raw:
        return "unknown"
    if raw.startswith("SIM-"):
        return raw[:16]
    if TWILIO_CA_SID_REGEX.fullmatch(raw):
        return f"{raw[:6]}...{raw[-4:]}"
    if len(raw) > 16:
        return f"{raw[:6]}...{raw[-4:]}"
    return raw


def validate_outbound_phone(phone: str) -> bool:
    """Allow valid US/CA (+1) geographic/mobile destinations only; block Unicode digits, toll-free, 5XX/900/976, N11, and non-US/CA NANP."""
    cleaned = (phone or "").strip()
    m = _US_CA_PARTS_REGEX.fullmatch(cleaned)
    if not m:
        return False
    npa, nxx, _ = m.groups()
    if npa[1:] == "11" or nxx[1:] == "11" or nxx in {"976", "555"}:
        return False
    try:
        parsed = phonenumbers.parse(cleaned, None)
    except phonenumbers.NumberParseException:
        return False
    if not phonenumbers.is_valid_number(parsed):
        return False
    if phonenumbers.region_code_for_number(parsed) not in {"US", "CA"}:
        return False
    return phonenumbers.number_type(parsed) in _ALLOWED_NUMBER_TYPES


def mask_phone(phone: Any) -> str:
    """Mask phone numbers before exposing telemetry in public HUDs/APIs, safely rejecting non-strings."""
    if not isinstance(phone, str):
        return "***"
    raw = phone.strip()
    if len(raw) <= 4:
        return "***"
    return f"***-{raw[-4:]}"


def extract_client_ip(peer_host: str | None, x_forwarded_for: str | None) -> str:
    """Derive client IP strictly from trusted local proxy hops; ignore spoofed headers from direct peers."""
    peer = (peer_host or "").strip()
    if peer in {"127.0.0.1", "::1"} and isinstance(x_forwarded_for, str) and x_forwarded_for.strip():
        parts = [p.strip()[:64] for p in x_forwarded_for.split(",") if p.strip()]
        for cand in reversed(parts):
            if cand not in {"127.0.0.1", "::1"}:
                return cand
        if parts:
            return parts[-1]
    return (peer[:64] if peer else "unknown")


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter with bounded key cardinality."""

    def __init__(self, max_requests: int = 5, window_seconds: int = 300, max_keys: int = 4096) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.max_keys = max(16, int(max_keys))
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune_locked(self, cutoff: float) -> None:
        empty_keys: list[str] = []
        for k, b in self._hits.items():
            while b and b[0] < cutoff:
                b.popleft()
            if not b:
                empty_keys.append(k)
        for k in empty_keys:
            self._hits.pop(k, None)

    def allow(self, key: str) -> bool:
        """Return True and record a hit when under the rate limit; False otherwise."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits.get(key)
            if bucket is not None:
                while bucket and bucket[0] < cutoff:
                    bucket.popleft()
                if not bucket:
                    self._hits.pop(key, None)
                    bucket = None
            if bucket is None:
                if len(self._hits) >= self.max_keys:
                    self._prune_locked(cutoff)
                    while len(self._hits) >= self.max_keys:
                        oldest_key = next(iter(self._hits), None)
                        if oldest_key is None:
                            break
                        self._hits.pop(oldest_key, None)
                bucket = deque()
                self._hits[key] = bucket
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True


def verify_twilio_signature(request: Request, form_params: dict[str, str], settings: Settings) -> bool:
    """Validate `X-Twilio-Signature` across direct URLs and reverse-proxied public URLs."""
    if not settings.require_twilio_signature:
        return True
    if not settings.twilio_auth_token:
        return False

    signature = request.headers.get("X-Twilio-Signature", "")
    if not signature:
        return False

    validator = RequestValidator(settings.twilio_auth_token)
    query = f"?{request.url.query}" if request.url.query else ""
    pinned_url = f"{settings.public_base_url.rstrip('/')}{request.url.path}{query}"
    return bool(validator.validate(pinned_url, form_params, signature))


def verify_websocket_twilio_signature(websocket: WebSocket, settings: Settings) -> bool:
    """Validate `X-Twilio-Signature` on ConversationRelay `/ws/call` upgrades."""
    if not settings.require_twilio_signature:
        return True
    if not settings.twilio_auth_token:
        return False

    signature = websocket.headers.get("x-twilio-signature", "")
    if not signature:
        return False

    validator = RequestValidator(settings.twilio_auth_token)
    query = f"?{websocket.url.query}" if websocket.url.query else ""
    public_base = settings.public_base_url.rstrip("/")
    ws_base = settings.ws_url.rsplit("/ws/call", 1)[0]
    candidates = [
        f"{ws_base}{websocket.url.path}{query}",
        f"{public_base}{websocket.url.path}{query}",
    ]
    return any(validator.validate(url, {}, signature) for url in dict.fromkeys(candidates))


def mint_ws_setup_token(secret: str, call_sid: str, expires_at: int) -> str:
    """Mint a short-lived CallSid-bound HMAC token embedded in /twiml for single-use WS setup."""
    msg = f"{call_sid}|{int(expires_at)}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"{int(expires_at)}.{digest}"


def verify_ws_setup_token(secret: str, call_sid: str, token: str | None, now_ts: int | None = None) -> bool:
    """Verify CallSid-bound WS setup token signature and expiry in constant time."""
    if not secret or not call_sid or not isinstance(token, str) or "." not in token:
        return False
    exp_str, _, sig_hex = token.strip().partition(".")
    if not exp_str.isdigit() or not sig_hex:
        return False
    expires_at = int(exp_str)
    cur = int(time.time()) if now_ts is None else int(now_ts)
    if cur > expires_at:
        return False
    expected = mint_ws_setup_token(secret, call_sid, expires_at)
    return constant_time_equal(token.strip(), expected)


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of a token for persistent single-use tracking."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_sim_origin(websocket: WebSocket, settings: Settings) -> bool:
    """Require an explicit browser Origin header matching the configured public origin (or local test origins when enabled)."""
    origin = (websocket.headers.get("origin") or "").strip()
    if not origin:
        return False
    parsed_origin = urlparse(origin)
    parsed_public = urlparse(settings.public_base_url)
    if (
        parsed_origin.scheme == parsed_public.scheme
        and parsed_origin.netloc == parsed_public.netloc
        and bool(parsed_origin.netloc)
    ):
        return True
    if settings.allow_local_sim_origins and parsed_origin.scheme in {"http", "https"}:
        return parsed_origin.hostname in {"localhost", "127.0.0.1", "testserver"}
    return False


def constant_time_equal(provided: str | None, expected: str | None) -> bool:
    """Compare secret tokens safely as UTF-8 bytes without raising on invalid/surrogate inputs."""
    if not isinstance(provided, str) or not isinstance(expected, str):
        return False
    if not provided or not expected:
        return False
    try:
        a = provided.encode("utf-8")
        b = expected.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return secrets.compare_digest(a, b)
