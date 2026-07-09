"""
Runs the same ControlTower scenarios as example_agent.py, then starts the
act-control-plane dashboard pointed at the real audit log that run just
produced -- so what you see in the browser is this script's own decisions,
not the seeded fake data in control-plane/examples/demo.py. Run with:

    pip install -e ../policy-engine
    pip install -e ../audit-trail
    pip install -e ../credential-broker
    pip install -e ../control-plane
    pip install -e .
    python example_agent_with_dashboard.py
"""

import threading
import time
from pathlib import Path

import uvicorn
from act_audit_trail import AuditLog
from act_control_plane import create_app
from act_policy_engine import RiskTier

from agent_control_tower import ControlTower, ToolSpec

AUDIT_LOG_PATH = Path(__file__).parent / "demo_audit.jsonl"


def run_agent_scenarios() -> None:
    AUDIT_LOG_PATH.unlink(missing_ok=True)  # start each run from a clean chain

    tower = ControlTower(
        agent_name="demo-support-agent",
        environment="prod",
        team="support-eng",
        max_daily_spend_usd=20.00,
        approved_high_risk_tools=["refund_payment"],
        tools=[
            ToolSpec(name="get_order_status", risk_tier=RiskTier.LOW, category="read_only"),
            ToolSpec(name="refund_payment", risk_tier=RiskTier.HIGH, category="financial"),
            ToolSpec(name="send_payment", risk_tier=RiskTier.HIGH, category="financial"),
            ToolSpec(name="delete_database", risk_tier=RiskTier.CRITICAL, category="destructive"),
        ],
        audit_log_path=AUDIT_LOG_PATH,
    )

    run_id = tower.start_run()
    tower.intercept_tool_call(run_id, "get_order_status", {"order_id": "A1"})
    tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A1", "amount_usd": 12.5})
    tower.intercept_tool_call(run_id, "send_payment", {"to": "vendor-x", "amount_usd": 500})
    tower.intercept_tool_call(run_id, "delete_database", {})
    tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A2"}, requires_human_approval=True)
    tower.approve(run_id)
    tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A2"}, requires_human_approval=True)

    print(f"Ran 6 tool calls through ControlTower. Audit log written to {AUDIT_LOG_PATH}")


def serve_dashboard() -> None:
    audit_log = AuditLog(AUDIT_LOG_PATH)
    app = create_app(audit_log)
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)

    port = server.servers[0].sockets[0].getsockname()[1]
    print(f"\nDashboard running at http://127.0.0.1:{port}/ -- open it in a browser now.")
    print("Staying up for 60s, Ctrl+C to stop sooner.")
    try:
        time.sleep(60)
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        thread.join(timeout=5)


if __name__ == "__main__":
    run_agent_scenarios()
    serve_dashboard()
