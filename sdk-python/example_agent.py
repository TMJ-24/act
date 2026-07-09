"""
End-to-end smoke test for ControlTower wired to the Cedar policy engine.

Mirrors policy-engine/examples/demo.py's scenarios, but drives them through
the SDK's ControlTower.intercept_tool_call() -- the same seam a real
tool-calling agent loop would call before executing each tool -- rather than
the engine directly. Run with:

    pip install -e ../policy-engine
    pip install -e .
    python example_agent.py
"""

from act_policy_engine import RiskTier

from agent_control_tower import ControlTower, PolicyBlockedError, ToolSpec


def show(label: str, allowed: bool) -> None:
    print(f"{label:62s} -> {'ALLOW' if allowed else 'DENY'}")


def main() -> None:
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
        "6. same as 5, but a human has now approved the run",
        tower.intercept_tool_call(run_id, "refund_payment", {"order_id": "A2"}, requires_human_approval=True),
    )

    print()
    print("7. tool with no registered Tool entity (fail-closed):")
    try:
        tower.intercept_tool_call(run_id, "wire_transfer_all_funds", {}, raise_on_block=True)
        print("   UNEXPECTED: call was allowed")
    except PolicyBlockedError as exc:
        print(f"   DENY (raised PolicyBlockedError: {exc})")


if __name__ == "__main__":
    main()
