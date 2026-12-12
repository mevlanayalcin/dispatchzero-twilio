"""Persistent Vertex AI OAuth2 + SSE streaming client with tool calling and ADC failover."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable

import httpx

logger = logging.getLogger(__name__)

_MARKDOWN_STRIP_RE = re.compile(r"[*`#]+")
_MULTISPACE_RE = re.compile(r"[ \t]{2,}")


def sanitize_stream_chunk(chunk: str) -> str:
    """Remove markdown formatting that TTS engines read literally, preserving token spacing."""
    cleaned = _MARKDOWN_STRIP_RE.sub("", chunk)
    cleaned = cleaned.replace("\r", "").replace("\n", " ")
    return _MULTISPACE_RE.sub(" ", cleaned)


@dataclass
class ADCState:
    """Loaded Authorized User ADC credentials and cached bearer token."""

    label: str
    path: str
    project_id: str
    client_id: str
    client_secret: str
    refresh_token: str
    access_token: str = ""
    expires_at: float = 0.0
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


@dataclass
class StreamEvent:
    """Chunk emitted by an LLM streaming turn."""

    kind: str  # "text" | "tool_call" | "tool_result" | "done" | "error"
    text: str = ""
    tool_name: str = ""
    tool_args: dict[str, Any] = field(default_factory=dict)
    tool_result: dict[str, Any] = field(default_factory=dict)
    ttft_ms: float | None = None
    total_ms: float | None = None


def _load_adc(path_str: str, label: str, explicit_project: str = "") -> ADCState | None:
    if not path_str:
        return None
    p = Path(path_str)
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        project_id = (
            explicit_project
            or data.get("quota_project_id")
            or data.get("project_id")
            or ""
        )
        if not project_id or not data.get("refresh_token"):
            return None
        return ADCState(
            label=label,
            path=str(p),
            project_id=project_id,
            client_id=data["client_id"],
            client_secret=data["client_secret"],
            refresh_token=data["refresh_token"],
        )
    except Exception as exc:  # pragma: no cover
        logger.warning("Failed to load ADC %s: %s", path_str, exc)
        return None


class VertexStreamingClient:
    """Low-latency Vertex AI Gemini SSE client with persistent HTTP/2 keep-alive & failover."""

    def __init__(
        self,
        adc_primary: str,
        adc_fallback: str = "",
        primary_model: str = "gemini-3.5-flash",
        fallback_model: str = "gemini-3.1-flash-lite",
        project_primary: str = "",
        project_fallback: str = "",
        first_part_timeout_sec: float = 4.5,
        total_attempt_budget_sec: float = 14.0,
        round_completion_timeout_sec: float = 30.0,
    ) -> None:
        self.primary_model = primary_model
        self.fallback_model = fallback_model
        self.first_part_timeout_sec = first_part_timeout_sec
        self.total_attempt_budget_sec = total_attempt_budget_sec
        self.round_completion_timeout_sec = max(0.05, float(round_completion_timeout_sec))
        self.http_client = httpx.AsyncClient(
            timeout=httpx.Timeout(connect=5.0, read=10.0, write=10.0, pool=5.0),
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
        )
        self.adcs: list[ADCState] = [
            adc
            for adc in (
                _load_adc(adc_primary, "primary", project_primary),
                _load_adc(adc_fallback, "fallback", project_fallback or project_primary),
            )
            if adc is not None
        ]

    @property
    def configured(self) -> bool:
        """Return True if at least one Vertex ADC JSON credential file loaded cleanly."""
        return len(self.adcs) > 0

    async def close(self) -> None:
        await self.http_client.aclose()

    async def warmup(self) -> bool:
        """Pre-refresh access tokens for all configured ADCs so failover hits warm TLS + token cache."""
        if not self.adcs:
            return False
        results = await asyncio.gather(
            *(self._get_token(adc) for adc in self.adcs),
            return_exceptions=True,
        )
        ok = False
        for adc, res in zip(self.adcs, results):
            if isinstance(res, Exception):
                logger.warning("Vertex warmup failed (%s): %s", adc.label, res)
            else:
                ok = True
        return ok

    async def _get_token(self, adc: ADCState) -> str:
        now = time.time()
        if adc.access_token and now < adc.expires_at - 60:
            return adc.access_token
        async with adc.lock:
            now = time.time()
            if adc.access_token and now < adc.expires_at - 60:
                return adc.access_token
            resp = await self.http_client.post(
                "https://oauth2.googleapis.com/token",
                data={
                    "client_id": adc.client_id,
                    "client_secret": adc.client_secret,
                    "refresh_token": adc.refresh_token,
                    "grant_type": "refresh_token",
                },
            )
            resp.raise_for_status()
            payload = resp.json()
            adc.access_token = payload["access_token"]
            adc.expires_at = time.time() + float(payload.get("expires_in", 3600))
            return adc.access_token

    async def stream_turn(
        self,
        *,
        system_prompt: str,
        contents: list[dict[str, Any]],
        tool_declarations: list[dict[str, Any]],
        tool_runner: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
        max_tool_rounds: int = 5,
    ) -> AsyncIterator[StreamEvent]:
        """Resolve tools between streaming rounds.

        Each round has a shared first-part failover budget (14 seconds by
        default), then a separate 30-second deadline from its first usable
        part to completion. Later chunks never extend the deadline.
        """
        if not self.adcs:
            yield StreamEvent(
                kind="text",
                text="Dispatch system is running without a configured AI credential. Press 0 to reach an operator.",
                ttft_ms=1.0,
            )
            yield StreamEvent(kind="done", ttft_ms=1.0, total_ms=1.0)
            return

        working_contents = [dict(item) for item in contents]
        preferred_target: list[tuple[str, str]] = []
        turn_start = time.perf_counter()
        first_token_ms: float | None = None

        for round_idx in range(max_tool_rounds + 1):
            model_parts: list[dict[str, Any]] = []
            function_calls: list[dict[str, Any]] = []
            allow_tools = tool_declarations if round_idx < max_tool_rounds else []

            async with contextlib.aclosing(
                self._stream_once(
                    system_prompt=system_prompt,
                    contents=working_contents,
                    tool_declarations=allow_tools,
                    preferred_target=preferred_target,
                )
            ) as inner:
                async for part in inner:
                    if part.get("thought"):
                        continue
                    model_parts.append(part)
                    if "text" in part and part["text"]:
                        cleaned = sanitize_stream_chunk(str(part["text"]))
                        if cleaned:
                            if first_token_ms is None:
                                first_token_ms = (time.perf_counter() - turn_start) * 1000.0
                            yield StreamEvent(kind="text", text=cleaned, ttft_ms=first_token_ms)
                    if "functionCall" in part:
                        function_calls.append(part["functionCall"])

            if not function_calls or not allow_tools:
                total_ms = (time.perf_counter() - turn_start) * 1000.0
                yield StreamEvent(kind="done", ttft_ms=first_token_ms, total_ms=total_ms)
                return

            working_contents.append({"role": "model", "parts": model_parts})
            fn_responses: list[dict[str, Any]] = []
            for fc in function_calls:
                fname = str(fc.get("name", ""))
                fargs = dict(fc.get("args") or {})
                yield StreamEvent(kind="tool_call", tool_name=fname, tool_args=fargs)
                result = await tool_runner(fname, fargs)
                yield StreamEvent(
                    kind="tool_result",
                    tool_name=fname,
                    tool_args=fargs,
                    tool_result=result,
                )
                fn_responses.append(
                    {
                        "functionResponse": {
                            "name": fname,
                            "response": result,
                        }
                    }
                )
            working_contents.append({"role": "user", "parts": fn_responses})

        total_ms = (time.perf_counter() - turn_start) * 1000.0
        yield StreamEvent(kind="done", ttft_ms=first_token_ms, total_ms=total_ms)

    async def _stream_once(
        self,
        *,
        system_prompt: str,
        contents: list[dict[str, Any]],
        tool_declarations: list[dict[str, Any]],
        preferred_target: list[tuple[str, str]] | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        body: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": contents,
            "generationConfig": {
                "temperature": 0.25,
                "maxOutputTokens": 320,
                "thinkingConfig": {"thinkingLevel": "MINIMAL"},
            },
        }
        if tool_declarations:
            body["tools"] = [{"functionDeclarations": tool_declarations}]

        models = [self.primary_model]
        if self.fallback_model and self.fallback_model != self.primary_model:
            models.append(self.fallback_model)

        candidates = [(adc, model) for model in models for adc in self.adcs]
        if preferred_target:
            pref = preferred_target[0]
            candidates = sorted(
                candidates,
                key=lambda item: 0 if (item[0].label, item[1]) == pref else 1,
            )

        last_err: Exception | None = None
        round_deadline = time.monotonic() + self.total_attempt_budget_sec
        for adc, model in candidates:
            remaining_budget = round_deadline - time.monotonic()
            if remaining_budget <= 0:
                if last_err is None:
                    last_err = TimeoutError("Vertex failover retry budget exhausted")
                break
            attempt_budget = min(self.first_part_timeout_sec, remaining_budget)
            emitted_any_part = False
            url = (
                f"https://aiplatform.googleapis.com/v1/projects/{adc.project_id}"
                f"/locations/global/publishers/google/models/{model}:streamGenerateContent?alt=sse"
            )
            try:
                async with asyncio.timeout(attempt_budget) as first_part_cm:
                    token = await self._get_token(adc)
                    headers = {
                        "Authorization": f"Bearer {token}",
                        "x-goog-user-project": adc.project_id,
                        "Content-Type": "application/json",
                    }
                    async with self.http_client.stream("POST", url, headers=headers, json=body) as resp:
                        if resp.status_code in (401, 403, 429, 500, 502, 503):
                            err_text = (await resp.aread()).decode("utf-8", errors="ignore")[:300]
                            last_err = RuntimeError(
                                f"Vertex {adc.label}/{model} HTTP {resp.status_code}: {err_text}"
                            )
                            logger.warning("%s", last_err)
                            continue
                        resp.raise_for_status()
                        async for line in resp.aiter_lines():
                            if not line.startswith("data:"):
                                continue
                            raw = line[5:].strip()
                            if not raw or raw == "[DONE]":
                                continue
                            chunk = json.loads(raw)
                            for cand in chunk.get("candidates", []):
                                for part in cand.get("content", {}).get("parts", []):
                                    is_usable = (not part.get("thought")) and (
                                        bool(part.get("text")) or ("functionCall" in part)
                                    )
                                    if not is_usable:
                                        continue
                                    if not emitted_any_part:
                                        emitted_any_part = True
                                        first_part_cm.reschedule(
                                            asyncio.get_running_loop().time() + self.round_completion_timeout_sec
                                        )
                                    yield part
                        if not emitted_any_part:
                            last_err = RuntimeError(
                                f"Vertex {adc.label}/{model} returned empty stream without usable part"
                            )
                            logger.warning("%s", last_err)
                            continue
                        if preferred_target is not None:
                            preferred_target[:] = [(adc.label, model)]
                        return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if emitted_any_part:
                    raise
                last_err = exc
                logger.warning("Vertex stream error (%s/%s): %s: %s", adc.label, model, type(exc).__name__, exc)
                continue

        if last_err is not None:
            raise last_err
