from fastapi.testclient import TestClient

from app.main import app
from app.services.examples import load_examples

client = TestClient(app)


def _example(example_id: str):
    return next(example for example in load_examples() if example.id == example_id)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_ready():
    response = client.get("/ready")
    assert response.status_code == 200


def test_rules_listed():
    response = client.get("/api/rules")
    assert response.status_code == 200
    assert len(response.json()) >= 20


def test_examples_listed():
    response = client.get("/api/examples")
    assert response.status_code == 200
    assert len(response.json()) >= 8


def test_analyze_risky_aws():
    example = _example("aws-risky")
    response = client.post("/api/analyze", json={"content": example.content, "provider": "auto"})
    assert response.status_code == 200
    body = response.json()
    assert body["provider_detected"] == "aws"
    assert body["score"] < 60
    assert body["severity_counts"]["critical"] >= 1
    assert len(body["findings"]) >= 6
    assert body["score_card"]["checks_run"] > body["score_card"]["checks_failed"]


def test_hardened_has_fewer_findings():
    risky = client.post("/api/analyze", json={"content": _example("aws-risky").content}).json()
    hardened = client.post("/api/analyze", json={"content": _example("aws-hardened").content}).json()
    assert len(hardened["findings"]) < len(risky["findings"])
    assert hardened["score"] > risky["score"]


def test_invalid_input_returns_400():
    response = client.post("/api/analyze", json={"content": "}{ not valid"})
    assert response.status_code == 400


def test_empty_resources_returns_400():
    response = client.post("/api/analyze", json={"content": "{\"resources\": []}"})
    assert response.status_code == 400


def test_category_filter():
    example = _example("aws-risky")
    response = client.post(
        "/api/analyze",
        json={"content": example.content, "enabled_categories": ["Network Exposure"]},
    )
    body = response.json()
    assert body["findings"]
    assert {f["category"] for f in body["findings"]} == {"Network Exposure"}


def test_ai_summarize_default_disabled():
    analysis = client.post("/api/analyze", json={"content": _example("aws-risky").content}).json()
    response = client.post("/api/ai/summarize", json={"result": analysis, "audience": "executive"})
    assert response.status_code == 200
    body = response.json()
    assert body["enabled"] is False
    assert "score" in body["content"].lower()


def test_ai_remediate():
    analysis = client.post("/api/analyze", json={"content": _example("aws-risky").content}).json()
    finding = analysis["findings"][0]
    response = client.post("/api/ai/remediate", json={"finding": finding, "format": "ticket"})
    assert response.status_code == 200
    assert "Remediation" in response.json()["content"]
