import json

import pytest
from act_audit_trail import AuditLog
from fastapi.testclient import TestClient

from act_control_plane import create_app


@pytest.fixture
def audit_log(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append({"agent_id": "agent-1", "tool_id": "get_order_status", "allowed": True, "matched_policies": ["permit-low-medium-risk-tools"]})
    log.append({"agent_id": "agent-1", "tool_id": "delete_database", "allowed": False, "matched_policies": []})
    log.append({"agent_id": "agent-2", "tool_id": "get_order_status", "allowed": True, "matched_policies": ["permit-low-medium-risk-tools"]})
    return log


@pytest.fixture
def client(audit_log):
    return TestClient(create_app(audit_log))


def test_dashboard_serves_html(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]
    assert "ACT Control Plane" in resp.text
    assert "fetch(" in resp.text  # sanity check it's the interactive page, not a stub


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_list_decisions_returns_all_newest_first(client):
    resp = client.get("/decisions")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 3
    assert [d["sequence"] for d in body] == [2, 1, 0]


def test_list_decisions_filters_by_agent_id(client):
    resp = client.get("/decisions", params={"agent_id": "agent-2"})
    body = resp.json()
    assert len(body) == 1
    assert body[0]["agent_id"] == "agent-2"


def test_list_decisions_filters_by_tool_id(client):
    resp = client.get("/decisions", params={"tool_id": "delete_database"})
    body = resp.json()
    assert len(body) == 1
    assert body[0]["tool_id"] == "delete_database"


def test_list_decisions_filters_by_allowed(client):
    resp = client.get("/decisions", params={"allowed": False})
    body = resp.json()
    assert len(body) == 1
    assert body[0]["allowed"] is False


def test_list_decisions_respects_limit(client):
    resp = client.get("/decisions", params={"limit": 1})
    assert len(resp.json()) == 1


def test_get_decision_by_sequence(client):
    resp = client.get("/decisions/1")
    assert resp.status_code == 200
    assert resp.json()["tool_id"] == "delete_database"


def test_get_decision_missing_sequence_404s(client):
    resp = client.get("/decisions/999")
    assert resp.status_code == 404


def test_verify_ok_on_untouched_log(client):
    resp = client.get("/verify")
    body = resp.json()
    assert body["ok"] is True
    assert body["record_count"] == 3


def test_verify_detects_tampering(audit_log, client, tmp_path):
    path = audit_log.log_path
    lines = path.read_text().splitlines()
    tampered = json.loads(lines[0])
    tampered["record"]["allowed"] = not tampered["record"]["allowed"]
    lines[0] = json.dumps(tampered)
    path.write_text("\n".join(lines) + "\n")

    resp = client.get("/verify")
    body = resp.json()
    assert body["ok"] is False
    assert body["broken_at_sequence"] == 0


def test_stats(client):
    resp = client.get("/stats")
    body = resp.json()
    assert body["total"] == 3
    assert body["allowed"] == 2
    assert body["denied"] == 1
    assert body["matched_policy_counts"] == {"permit-low-medium-risk-tools": 2}
