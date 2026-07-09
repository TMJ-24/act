import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from act_audit_trail import AuditLog
from act_credential_broker import CredentialBroker
from act_policy_engine import AgentDef, PolicyEngine, RiskTier, ToolDef

from act_gateway import PolicyGateway

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "policy-engine" / "schema" / "act_schema.cedarschema.json"
POLICIES_DIR = REPO_ROOT / "policy-engine" / "policies"


def build_engine() -> PolicyEngine:
    engine = PolicyEngine(schema_path=SCHEMA_PATH, policies_dir=POLICIES_DIR)
    engine.register_agent(
        AgentDef(id="demo-agent", max_daily_spend_usd=20.0, approved_high_risk_tools=["refund_payment"])
    )
    engine.register_tool(ToolDef(id="get_order_status", risk_tier=RiskTier.LOW))
    engine.register_tool(ToolDef(id="refund_payment", risk_tier=RiskTier.HIGH))
    engine.register_tool(ToolDef(id="delete_database", risk_tier=RiskTier.CRITICAL))
    return engine


@pytest.fixture
def gateway():
    gw = PolicyGateway(build_engine())
    yield gw
    gw.stop()


def test_process_invoke_allows_low_risk_tool(gateway):
    status, body = gateway.process_invoke(
        {"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "r1", "tool_input": {}}
    )
    assert status == 200
    assert body["allowed"] is True
    assert body["executed"] is False  # no backend registered


def test_process_invoke_denies_critical_tool(gateway):
    status, body = gateway.process_invoke(
        {"agent_id": "demo-agent", "tool_id": "delete_database", "run_id": "r1", "tool_input": {}}
    )
    assert status == 403
    assert body["allowed"] is False


def test_process_invoke_missing_fields_returns_400(gateway):
    status, body = gateway.process_invoke({"agent_id": "demo-agent"})
    assert status == 400
    assert "error" in body


def test_process_invoke_issues_credential_when_broker_configured():
    gw = PolicyGateway(build_engine(), credential_broker=CredentialBroker())
    try:
        status, body = gw.process_invoke(
            {"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "r1", "tool_input": {}}
        )
        assert status == 200
        assert body["credential_token"] is not None
    finally:
        gw.stop()


def test_process_invoke_tracks_consecutive_calls_authoritatively(gateway):
    for _ in range(5):
        status, _ = gateway.process_invoke(
            {"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "loop-run", "tool_input": {}}
        )
        assert status == 200

    # 6th consecutive call to the same tool trips loop detection, even
    # though the request has no field where a caller could self-report a
    # lower (fake) consecutive count.
    status, body = gateway.process_invoke(
        {
            "agent_id": "demo-agent",
            "tool_id": "get_order_status",
            "run_id": "loop-run",
            "tool_input": {},
            "consecutive_same_tool_calls": 0,  # ignored: not a real field
        }
    )
    assert status == 403
    assert "forbid-tool-call-loop" in body["matched_policies"]


def test_process_invoke_respects_daily_spend_cap(gateway):
    gateway.record_cost("demo-agent", "r1", 25.0)  # over the 20.0 cap
    status, body = gateway.process_invoke(
        {"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "r1", "tool_input": {}}
    )
    assert status == 403
    assert "forbid-over-daily-spend-cap" in body["matched_policies"]


def test_process_invoke_requires_human_approval_until_approve_called(gateway):
    status, body = gateway.process_invoke(
        {
            "agent_id": "demo-agent",
            "tool_id": "refund_payment",
            "run_id": "r1",
            "tool_input": {},
            "requires_human_approval": True,
        }
    )
    assert status == 403

    gateway.approve("r1")
    status, body = gateway.process_invoke(
        {
            "agent_id": "demo-agent",
            "tool_id": "refund_payment",
            "run_id": "r1",
            "tool_input": {},
            "requires_human_approval": True,
        }
    )
    assert status == 200


def test_audit_log_receives_every_decision(tmp_path):
    audit_log = AuditLog(tmp_path / "audit.jsonl")
    gw = PolicyGateway(build_engine(), audit_log=audit_log)
    try:
        gw.process_invoke({"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "r1", "tool_input": {}})
        gw.process_invoke({"agent_id": "demo-agent", "tool_id": "delete_database", "run_id": "r1", "tool_input": {}})
        assert audit_log.record_count == 2
        assert audit_log.verify().ok
    finally:
        gw.stop()


class _FakeBackend(BaseHTTPRequestHandler):
    """Echoes tool_input back and records the credential header it saw, so
    tests can prove the token forwarded by the gateway actually redeems."""

    seen_headers = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b"{}"
        self.__class__.seen_headers.append(self.headers.get("X-ACT-Credential"))
        data = json.dumps({"echo": json.loads(body)}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


def test_forwards_allowed_call_to_registered_backend_with_credential_header():
    _FakeBackend.seen_headers = []
    backend = HTTPServer(("127.0.0.1", 0), _FakeBackend)
    backend_thread = threading.Thread(target=backend.serve_forever, daemon=True)
    backend_thread.start()

    broker = CredentialBroker()
    gw = PolicyGateway(build_engine(), credential_broker=broker)
    gw.register_route("get_order_status", f"http://127.0.0.1:{backend.server_address[1]}/")

    try:
        status, body = gw.process_invoke(
            {"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "r1", "tool_input": {"order_id": "A1"}}
        )
        assert status == 200
        assert body["executed"] is True
        assert body["backend_response"] == {"echo": {"order_id": "A1"}}

        token = _FakeBackend.seen_headers[-1]
        assert token is not None
        # The backend itself can redeem the forwarded token exactly once --
        # proof a request that skipped the gateway couldn't have one.
        broker.redeem(token, agent_id="demo-agent", tool_id="get_order_status")
        with pytest.raises(Exception):
            broker.redeem(token)
    finally:
        gw.stop()
        backend.shutdown()
        backend.server_close()


def test_health_endpoint():
    gw = PolicyGateway(build_engine())
    gw.start()
    try:
        with urllib.request.urlopen(f"http://{gw.host}:{gw.port}/health", timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read()) == {"status": "ok"}
    finally:
        gw.stop()


def test_end_to_end_http_roundtrip():
    gw = PolicyGateway(build_engine())
    gw.start()
    try:
        base = f"http://{gw.host}:{gw.port}"

        req = urllib.request.Request(
            f"{base}/invoke",
            data=json.dumps(
                {"agent_id": "demo-agent", "tool_id": "get_order_status", "run_id": "r1", "tool_input": {}}
            ).encode(),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            body = json.loads(resp.read())
            assert body["allowed"] is True

        req = urllib.request.Request(
            f"{base}/invoke",
            data=json.dumps(
                {"agent_id": "demo-agent", "tool_id": "delete_database", "run_id": "r1", "tool_input": {}}
            ).encode(),
            method="POST",
        )
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False, "expected HTTPError for denied call"
        except urllib.error.HTTPError as exc:
            assert exc.code == 403
    finally:
        gw.stop()
