from __future__ import annotations

import os
from importlib.util import find_spec
from pathlib import Path

import pytest

# guard-pii ships its own requirements.txt and is not part of the core's
# dependency set, so the suite has to stay green without it installed. The cases
# are still collected and reported as skipped rather than dropped at import,
# which keeps `pytest tests/pii_service` from exiting "no tests collected".
SERVICE_REQUIREMENTS = ("fastapi", "onnxruntime", "tokenizers", "numpy")
MISSING = tuple(name for name in SERVICE_REQUIREMENTS if find_spec(name) is None)
_MODEL_DIR = Path(os.environ.get("PII_MODEL_DIR", "/app/models/guard_pii_ner"))
_MODEL_MISSING = not (
    _MODEL_DIR / os.environ.get("PII_MODEL_FILE", "guard_pii_ner.int8.onnx")
).is_file()
pytestmark = pytest.mark.skipif(
    bool(MISSING) or _MODEL_MISSING,
    reason=(
        f"guard-pii requirements are not installed: {', '.join(MISSING)}"
        if MISSING
        else f"ONNX PII model bundle not present in {_MODEL_DIR}"
    ),
)

if not MISSING and not _MODEL_MISSING:
    from fastapi.testclient import TestClient
    from services.pii.app import AnalyzeResponse, _State, app


@pytest.fixture(scope="module")
def client() -> TestClient:
    with TestClient(app) as test_client:
        yield test_client


def test_healthz_reports_models(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert set(body["models"]) == {"ru", "en"}


def test_analyze_finds_snils_and_person(client: TestClient) -> None:
    text = "Клиент Иванов Пётр Сергеевич, СНИЛС 112-233-445 95, телефон +7 912 345-67-89"
    response = client.post(
        "/v1/analyze",
        json={"segments": [{"id": "s1", "text": text, "lang": "ru"}], "deadline_ms": 5000},
    )
    assert response.status_code == 200
    parsed = AnalyzeResponse.model_validate(response.json())
    assert parsed.failed is False
    types = {span.entity_type for span in parsed.spans}
    assert {"PERSON", "SNILS", "PHONE"} <= types
    for span in parsed.spans:
        assert span.segment_id == "s1"
        assert 0 <= span.start < span.end <= len(text)


def test_analyze_finds_russian_pii_in_mostly_english_json(client: TestClient) -> None:
    """Mixed RU+EN JSON (<50% Cyrillic) must detect Russian names and addresses regardless of lang."""
    text = (
        '{"status": "ok", "source": "amocrm_mcp", "request_id": "req_4219", '
        '"customer_name": "Смирновой Елене Александровне", '
        '"shipping_address": "г. Москва, ул. Тверская, д. 12, кв. 45"}'  # noqa: RUF001
    )
    response = client.post(
        "/v1/analyze",
        json={"segments": [{"id": "s1", "text": text, "lang": "en"}], "deadline_ms": 5000},
    )
    assert response.status_code == 200
    parsed = AnalyzeResponse.model_validate(response.json())
    assert parsed.failed is False
    types = {span.entity_type for span in parsed.spans}
    assert {"PERSON", "LOCATION"} <= types


@pytest.mark.parametrize("lang", ["de", None])
def test_unknown_language_is_analyzed_as_english(client: TestClient, lang: str | None) -> None:
    text = "Please send the contract to John Smith before Friday."
    english = client.post(
        "/v1/analyze",
        json={"segments": [{"id": "s1", "text": text, "lang": "en"}], "deadline_ms": 5000},
    )
    response = client.post(
        "/v1/analyze",
        json={"segments": [{"id": "s1", "text": text, "lang": lang}], "deadline_ms": 5000},
    )
    assert response.status_code == 200
    parsed = AnalyzeResponse.model_validate(response.json())
    assert parsed.failed is False
    assert "PERSON" in {span.entity_type for span in parsed.spans}
    assert parsed.spans == AnalyzeResponse.model_validate(english.json()).spans


def test_analyze_rejects_unknown_fields(client: TestClient) -> None:
    response = client.post("/v1/analyze", json={"segments": [], "unexpected": 1})
    assert response.status_code == 422


def test_analyze_reports_an_analyzer_failure(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Exploding:
        def analyze(self, **kwargs: object) -> list[object]:
            raise RuntimeError("recognizer failed")

    monkeypatch.setattr(_State, "analyzer", Exploding())
    response = client.post(
        "/v1/analyze",
        json={"segments": [{"id": "s1", "text": "hello", "lang": "en"}], "deadline_ms": 5000},
    )
    assert response.status_code == 200
    parsed = AnalyzeResponse.model_validate(response.json())
    assert parsed.failed is True
    assert parsed.error == "RuntimeError: recognizer failed"
    assert parsed.spans == []
