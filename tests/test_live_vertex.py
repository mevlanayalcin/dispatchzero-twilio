"""Live Vertex AI streaming + native tool execution smoke test (skips cleanly in CI without ADC)."""

from __future__ import annotations

import os
import time
from pathlib import Path

import httpx
import pytest

from app.config import Settings
from app.db import DispatchDB
from app.llm import VertexStreamingClient
from app.tools import TOOL_DECLARATIONS, ToolExecutor

ADC_PATH = os.getenv("VERTEX_ADC_PRIMARY", "")
ADC_FALLBACK = os.getenv("VERTEX_ADC_FALLBACK", "")
PROJECT_ID = os.getenv("VERTEX_PROJECT_PRIMARY") or os.getenv("GOOGLE_CLOUD_PROJECT", "")
PROJECT_FALLBACK = os.getenv("VERTEX_PROJECT_FALLBACK", "")
REQUIRE_LIVE = os.getenv("REQUIRE_LIVE_VERTEX", "").strip().lower() in {"1", "true", "yes"}


@pytest.mark.skipif(
    not REQUIRE_LIVE and (not ADC_PATH or not Path(ADC_PATH).exists()),
    reason="Vertex ADC not configured in CI",
)
async def test_live_vertex_streaming_and_tool_call(tmp_path: Path) -> None:
    assert ADC_PATH and Path(ADC_PATH).exists(), "VERTEX_ADC_PRIMARY must exist when REQUIRE_LIVE_VERTEX=1"
    cfg = Settings(
        db_path=str(tmp_path / "live_dispatch.db"),
        vertex_adc_primary=ADC_PATH,
        vertex_adc_fallback=ADC_FALLBACK,
        vertex_project_primary=PROJECT_ID,
        vertex_project_fallback=PROJECT_FALLBACK,
    )
    db = DispatchDB(cfg.db_path)
    llm = VertexStreamingClient(
        adc_primary=cfg.vertex_adc_primary,
        adc_fallback=cfg.vertex_adc_fallback,
        project_primary=cfg.vertex_project_primary,
        project_fallback=cfg.vertex_project_fallback,
    )
    await llm.warmup()
    async with httpx.AsyncClient() as http:
        executor = ToolExecutor(db=db, settings=cfg, http_client=http)
        tools_called: list[str] = []

        async def _run_tool(name: str, args: dict):
            tools_called.append(name)
            return await executor.execute(name, args, "+15550191122")

        start = time.perf_counter()
        text_parts: list[str] = []
        ttft_ms = None
        async for ev in llm.stream_turn(
            system_prompt=(
                "You are DispatchZero emergency dispatcher. Call create_or_merge_incident once and "
                "dispatch_nearest_unit once for the gas crew, then immediately speak a concise 2-sentence plain text reply."
            ),
            contents=[
                {
                    "role": "user",
                    "parts": [
                        {
                            "text": "Help! I smell strong natural gas on River Road in Riverside and someone is coughing."
                        }
                    ],
                }
            ],
            tool_declarations=TOOL_DECLARATIONS,
            tool_runner=_run_tool,
        ):
            if ev.kind == "text":
                if ttft_ms is None:
                    ttft_ms = (time.perf_counter() - start) * 1000.0
                text_parts.append(ev.text)

        await llm.close()
        full = "".join(text_parts)
        assert full.strip() != ""
        assert "*" not in full and "#" not in full
        assert len(tools_called) >= 1
        assert ttft_ms is not None and ttft_ms < 12000.0
        riverside_gas = [
            i for i in db.list_incidents() if i["sector"] == "Riverside" and "gas" in i["hazard_type"]
        ]
        assert len(riverside_gas) >= 1
        gas_unit = next(u for u in db.list_units() if u["unit_id"] == "GAS-04")
        assert gas_unit["status"] == "DISPATCHED"
        assert gas_unit["assigned_incident_id"] in {i["incident_id"] for i in riverside_gas}
