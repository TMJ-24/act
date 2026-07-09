"""
Demo: exercises every branch of the phase-1 policy set against the real
PolicyEngine class (not the throwaway test harness used to design the
policies). Run with:

    cd policy-engine
    pip install -e . --break-system-packages
    python examples/demo.py
"""

from pathlib import Path

from act_policy_engine import AgentDef, EvalContext, PolicyEngine, RiskTier, ToolDef

HERE = Path(__file__).parent.parent


def build_engine() -> PolicyEngine:
    engine = PolicyEngine(
        schema_path=HERE / "schema" / "act_schema.cedarschema.json",
        policies_dir=HERE / "policies",
    )

    engine.register_agent(
        AgentDef(
            id="demo-support-agent",
            environment="prod",
            team="support-eng",
            max_daily_spend_usd=20.00,
            approved_high_risk_tools=["refund_payment"],
        )
    )
    engine.register_tool(ToolDef(id="get_order_status", risk_tier=RiskTier.LOW, category="read_only"))
    engine.register_tool(ToolDef(id="refund_payment", risk_tier=RiskTier.HIGH, category="financial"))
    engine.register_tool(ToolDef(id="send_payment", risk_tier=RiskTier.HIGH, category="financial"))
    engine.register_tool(ToolDef(id="delete_database", risk_tier=RiskTier.CRITICAL, category="destructive"))
    return engine


def show(label: str, decision) -> None:
    matched = ", ".join(decision.matched_policies) if decision.matched_policies else "(no policy matched -- default deny)"
    flag = " [FAIL-CLOSED]" if decision.fail_closed else ""
    print(f"{label:62s} -> {decision.decision:5s}{flag}  [{matched}]  ({decision.latency_ms:.3f} ms)")


def main() -> None:
    engine = build_engine()

    show(
        "1. read-only tool, clean context",
        engine.evaluate("demo-support-agent", "get_order_status", EvalContext(daily_spend_usd=2)),
    )
    show(
        "2. high-risk tool, agent is allowlisted for it",
        engine.evaluate("demo-support-agent", "refund_payment", EvalContext(daily_spend_usd=2)),
    )
    show(
        "3. high-risk tool, agent NOT allowlisted for it",
        engine.evaluate("demo-support-agent", "send_payment", EvalContext(daily_spend_usd=2)),
    )
    show(
        "4. critical tool -- no permit exists anywhere (default deny)",
        engine.evaluate("demo-support-agent", "delete_database", EvalContext(daily_spend_usd=2)),
    )
    show(
        "5. read-only tool, but agent is over its daily spend cap",
        engine.evaluate("demo-support-agent", "get_order_status", EvalContext(daily_spend_usd=25)),
    )
    show(
        "6. read-only tool, but stuck in a call loop",
        engine.evaluate(
            "demo-support-agent", "get_order_status", EvalContext(daily_spend_usd=2, consecutive_same_tool_calls=9)
        ),
    )
    show(
        "7. allowlisted high-risk tool, flagged for human approval, not yet approved",
        engine.evaluate(
            "demo-support-agent", "refund_payment", EvalContext(daily_spend_usd=2, requires_human_approval=True)
        ),
    )
    show(
        "8. same as 7, but a human has approved it",
        engine.evaluate(
            "demo-support-agent",
            "refund_payment",
            EvalContext(daily_spend_usd=2, requires_human_approval=True, human_approved=True),
        ),
    )
    show(
        "9. unregistered agent (simulates a stale/unsynced registry)",
        engine.evaluate("some-rogue-agent", "get_order_status", EvalContext()),
    )


if __name__ == "__main__":
    main()
