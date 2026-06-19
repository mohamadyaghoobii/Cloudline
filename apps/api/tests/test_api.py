from fastapi.testclient import TestClient
from app.main import app
from app.services.examples import EXAMPLES

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_ready():
    response = client.get("/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "ready"


def test_rules():
    response = client.get("/api/rules")
    assert response.status_code == 200
    assert len(response.json()) >= 5


def test_examples():
    response = client.get("/api/examples")
    assert response.status_code == 200
    assert len(response.json()) >= 3


def test_analyze_risky_aws():
    risky = next(example for example in EXAMPLES if example.id == "aws-risky")
    response = client.post("/api/analyze", json={"content": risky.content, "input_type": "aws_inventory"})
    assert response.status_code == 200
    body = response.json()
    assert body["score"] < 80
    assert body["severity_counts"]["critical"] >= 1
    assert len(body["findings"]) >= 4
