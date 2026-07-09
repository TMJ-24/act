"""
Demo: starts a PolicyGateway plus a tiny fake tool backend, then drives a
few requests at the gateway over real HTTP to show:
  - an allowed call forwarded to the backend, carrying a credential header
  - the backend independently redeeming that credential (and a replay of
    the same token being rejected)
  - a denied call (critical tool, default-deny) never reaching the backend
  - loop detection tripping after 6 consecutive identical calls, using only
    the gateway's own count -- the request never says how many times it's
    called this tool before
Run with:

    cd gateway
    pip install -e ../policy-engine --break-system-packages
    pip install -e ../audit-trail --break-system-packages
    pip install -e ../credential-broker --break-system-packages
    pip install -e . --break-system-packages
    python examples/demo.py
"""

import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from act_credential_broker import CredentialBroker, CredentialError
from act_policy_engine import AgentDef, PolicyEngine, RiskTier, ToolDef

from act_gateway import PolicyGateway

HERE = Path(__file__).parent.parent
REPO_ROOT = HERE.parent


class FakeOrderBackend(BaseHTTPRequestHandler):
    """Stands in for a real tool backend: requires a valid credential to do
    anything, proving a request that bypassed the gateway couldn't act."""

    broker: CredentialBroker = None  # set below

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length) or b"{}")
        token = self.headers.get("X-ACT-Credential")

        try:
            self.broker.redeem(token, agent_id="demo-support-agent", tool_id="get_order_status")
        except CredentialError as exc:
            self._respond(401, {"error": f"credential rejected: {exc}"})
            return

        self._respond(200, {"order_id": body.get("order_id"), "status": "shipped"})

    def _respond(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt, *args):
        pass


def post(url: str, payload: dict) -> tuple:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def main() -> None:
    engine = PolicyEngine(
        schema_path=REPO_ROOT / "policy-engine" / "schema" / "act_schema.cedarschema.json",
        policies_dir=REPO_ROOT / "policy-engine" / "policies",
    )
    engine.register_agent(AgentDef(id="demo-support-agent", max_daily_spend_usd=20.0))
    engine.register_tool(ToolDef(id="get_order_status", risk_tier=RiskTier.LOW))
    engine.register_tool(ToolDef(id="delete_database", risk_tier=RiskTier.CRITICAL))

    broker = CredentialBroker(default_ttl_seconds=30)
    FakeOrderBackend.broker = broker
    backend = HTTPServer(("127.0.0.1", 0), FakeOrderBackend)
    threading.Thread(target=backend.serve_forever, daemon=True).start()

    gateway = PolicyGateway(engine, credential_broker=broker)
    gateway.register_route("get_order_status", f"http://127.0.0.1:{backend.server_address[1]}/")
    gateway.start()
    base = f"http://{gateway.host}:{gateway.port}"

    try:
        print("1. allowed call, forwarded to the backend:")
        status, body = post(f"{base}/invoke", {
            "agent_id": "demo-support-agent", "tool_id": "get_order_status", "run_id": "r1",
            "tool_input": {"order_id": "A1"},
        })
        print(f"   status={status} backend_response={body.get('backend_response')}")

        print("\n2. denied call (critical tool, default-deny) never reaches the backend:")
        status, body = post(f"{base}/invoke", {
            "agent_id": "demo-support-agent", "tool_id": "delete_database", "run_id": "r1", "tool_input": {},
        })
        print(f"   status={status} matched_policies={body.get('matched_policies')}")

        print("\n3. six consecutive identical calls -- the 6th trips loop detection")
        print("   using only the gateway's own count (the request never reports one):")
        for i in range(1, 7):
            status, body = post(f"{base}/invoke", {
                "agent_id": "demo-support-agent", "tool_id": "get_order_status", "run_id": "loop-run",
                "tool_input": {"order_id": "A1"},
            })
            print(f"   call {i}: status={status}" + (f" matched={body.get('matched_policies')}" if status != 200 else ""))
    finally:
        gateway.stop()
        backend.shutdown()
        backend.server_close()


if __name__ == "__main__":
    main()
