"""
Same scenarios as example_agent.py, but with ControlTower in gateway mode:
instead of holding its own PolicyEngine, it's a thin HTTP client for a real
PolicyGateway (act_gateway) running in this same process on a local port.

This is the phase-4 story end to end: the agent's tool-calling code (this
script) never imports act_policy_engine or evaluates anything itself -- it
can only ask the gateway "can I call this tool?" over HTTP, exactly as a
compromised or buggy agent process would be limited to doing too. Run with:

    pip install -e ../policy-engine
    pip install -e ../audit-trail
    pip install -e ../credential-broker
    pip install -e ../gateway
    pip install -e .
    python example_agent_gateway_mode.py
"""

from pathlib import Path

from act_gateway import PolicyGateway
from act_policy_engine import AgentDef, PolicyEngine, RiskTier, ToolDef

from agent_control_tower import ControlTower, InterceptResult, PolicyBlockedError

REPO_ROOT = Path(__file__).resolve().parent.parent


def show(label: str, result: InterceptResult) -> None:
    verdict = "ALLOW" if result.allowed else "DENY"
    credential_note = f"  credential={result.credential_token[:10]}..." if result.credential_token else ""
    print(f"{label:62s} -> {verdict}{credential_note}")


def build_gateway() -> PolicyGateway:
    """Stands in for a separately-operated gateway process: registers the
    agent and its tools with a PolicyEngine, same as ControlTower's local
    mode does internally, but here that registration lives on the gateway,
    not the agent-facing SDK."""
    engine = PolicyEngine(
        schema_path=REPO_ROOT / "policy-engine" / "schema" / "act_schema.cedarschema.json",
        policies_dir=REPO_ROOT / "policy-engine" / "policies",
    )
    engine.register_agent(
        AgentDef(
            id="demo-support-agent",
            environment="prod",
            team="support-eng",
            max_daily_spend_usd=20.0,
            approved_high_risk_tools=["refund_payment"],
        )
    )
    engine.register_tool(ToolDef(id="get_order_status", risk_tier=RiskTier.LOW, category="read_only"))
    engine.register_tool(ToolDef(id="refund_payment", risk_tier=RiskTier.HIGH, category="financial"))
    engine.register_tool(ToolDef(id="send_payment", risk_tier=RiskTier.HIGH, category="financial"))
    engine.register_tool(ToolDef(id="delete_database", risk_tier=RiskTier.CRITICAL, category="destructive"))
    return PolicyGateway(engine)


def main() -> None:
    gateway = build_gateway()
    gateway.start()

    try:
        tower = ControlTower(
            agent_name="demo-support-agent",
            gateway_url=f"http://{gateway.host}:{gateway.port}",
        )
        run_id = tower.start_run()

        show(
            "1. low-risk tool, clean context",
            tower.intercept_tool_call(run_id, "get_order_status", {"order_id": "A1"}),
        )
        show(
            "2. high-risk tool, agent is allowlisted for it",
            tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A1", "amount_usd": 12.5}),
        )
        show(
            "3. high-risk tool, agent NOT allowlisted for it",
            tower.intercept_tool_call(run_id, "send_payment", {"to": "vendor-x", "amount_usd": 500}),
        )
        show(
            "4. critical tool -- no permit exists anywhere (default deny)",
            tower.intercept_tool_call(run_id, "delete_database", {}),
        )
        show(
            "5. refund_payment flagged for human approval, not yet approved",
            tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A2"}, requires_human_approval=True),
        )
        tower.approve(run_id)
        show(
            "6. same as 5, but a human has now approved the run (via the gateway)",
            tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A2"}, requires_human_approval=True),
        )

        print()
        print("7. tool with no registered Tool entity (fail-closed):")
        try:
            tower.intercept_tool_call(run_id, "wire_transfer_all_funds", {}, raise_on_block=True)
            print("   UNEXPECTED: call was allowed")
        except PolicyBlockedError as exc:
            print(f"   DENY (raised PolicyBlockedError: {exc})")

        print()
        print("8. six consecutive identical calls -- the gateway counts these itself:")
        for i in range(1, 7):
            result = tower.intercept_tool_call(run_id, "get_order_status", {"order_id": "A1"})
            print(f"   call {i}: {'ALLOW' if result else 'DENY'}")

        print()
        print("9. constructing a ControlTower against an unreachable gateway (fail-closed):")
        try:
            ControlTower(agent_name="demo-support-agent", gateway_url="http://127.0.0.1:1")
            print("   UNEXPECTED: started with no reachable gateway")
        except RuntimeError as exc:
            print(f"   refused to start: {exc}")
    finally:
        gateway.stop()


if __name__ == "__main__":
    main()
