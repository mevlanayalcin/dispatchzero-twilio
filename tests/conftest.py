"""Keep collection and offline tests independent of service settings and .env."""
import os

from app.config import Settings

# Explicit live test reads credentials from its own environment at collection.
# Never pass ambient service credentials or senders to an app under test.
Settings.model_config["env_file"] = None
_live = os.getenv("REQUIRE_LIVE_VERTEX", "").strip().lower() in {"1", "true", "yes"}
for key in list(os.environ):
    if key.lower() in Settings.model_fields:
        if _live and key in {"VERTEX_ADC_PRIMARY", "VERTEX_ADC_FALLBACK", "VERTEX_PROJECT_PRIMARY",
                             "VERTEX_PROJECT_FALLBACK", "GOOGLE_CLOUD_PROJECT"}:
            continue
        del os.environ[key]


import pytest


@pytest.fixture(autouse=True)
def isolate_runtime(monkeypatch, request):
    if request.node.path.name != "test_live_vertex.py":
        for key in list(os.environ):
            if key.lower() in Settings.model_fields:
                monkeypatch.delenv(key)

