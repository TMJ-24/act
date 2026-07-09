from pathlib import Path

import pytest

from act_policy_engine import AgentDef, EvalContext, PolicyEngine, RiskTier, ToolDef

ROOT = Path(__file__).parent.parent


@pytest.fixture()
def engine() -> PolicyEngine:
    eng = PolicyEngine(
        schema_path=ROOT / "schema" / "act_schema.cedarschema.json",
        policies_dir=ROOT / "policies",
    )
    eng.register_agent(
        AgentDef(
            id="agent-a",
            max_daily_spend_usd=20.00,
            approved_high_risk_tools=["refund_payment"],
        )
    )
    eng.register_tool(ToolDef(id="get_order_status", risk_tier=RiskTier.LOW))
    eng.register_tool(ToolDef(id="refund_payment", risk_tier=RiskTier.HIGH))
    eng.register_tool(ToolDef(id="send_payment", risk_tier=RiskTier.HIGH))
    eng.register_tool(ToolDef(id="delete_database", risk_tier=RiskTier.CRITICAL))
    return eng


def test_low_risk_tool_allowed(engine):
    d = engine.evaluate("agent-a", "get_order_status", EvalContext())
    assert d.allow is True
    assert d.fail_closed is False


def test_high_risk_tool_allowed_when_allowlisted(engine):
    d = engine.evaluate("agent-a", "refund_payment", EvalContext())
    assert d.allow is True
    assert "permit-high-risk-if-allowlisted" in d.matched_policies


def test_high_risk_tool_denied_when_not_allowlisted(engine):
    d = engine.evaluate("agent-a", "send_payment", EvalContext())
    assert d.allow is False


def test_critical_tool_always_denied_by_default(engine):
    d = engine.evaluate("agent-a", "delete_database", EvalContext())
    assert d.allow is False
    assert d.matched_policies == []  # no policy matched at all -- pure default-deny


def test_spend_cap_forbids_even_normally_safe_tool(engine):
    d = engine.evaluate("agent-a", "get_order_status", EvalContext(daily_spend_usd=25))
    assert d.allow is False
    assert "forbid-over-daily-spend-cap" in d.matched_policies


def test_loop_detection_forbids_regardless_of_risk_tier(engine):
    d = engine.evaluate("agent-a", "get_order_status", EvalContext(consecutive_same_tool_calls=6))
    assert d.allow is False
    assert "forbid-tool-call-loop" in d.matched_policies


def test_pending_human_approval_blocks_until_approved(engine):
    pending = engine.evaluate("agent-a", "refund_payment", EvalContext(requires_human_approval=True))
    assert pending.allow is False

    approved = engine.evaluate(
        "agent-a", "refund_payment", EvalContext(requires_human_approval=True, human_approved=True)
    )
    assert approved.allow is True


def test_unknown_agent_fails_closed(engine):
    d = engine.evaluate("agent-that-does-not-exist", "get_order_status", EvalContext())
    assert d.allow is False
    assert d.fail_closed is True
    assert d.error is not None


def test_unknown_tool_fails_closed(engine):
    d = engine.evaluate("agent-a", "tool-that-does-not-exist", EvalContext())
    assert d.allow is False
    assert d.fail_closed is True


def test_evaluation_is_fast(engine):
    # Not a hard perf gate in CI, but documents the intent: steady-state
    # evaluation should be well under the ~10ms hot-path budget.
    d = engine.evaluate("agent-a", "get_order_status", EvalContext())
    assert d.latency_ms < 10.0


def test_bad_reload_keeps_previous_good_policy_set(engine, tmp_path):
    # Point reload at a directory with an invalid policy and confirm the
    # engine keeps serving the last good policy set instead of breaking.
    bad_dir = tmp_path / "bad_policies"
    bad_dir.mkdir()
    (bad_dir / "broken.cedar").write_text("this is not valid cedar syntax {{{")

    engine.policies_dir = bad_dir
    engine.reload()  # should log an error internally, not raise

    d = engine.evaluate("agent-a", "get_order_status", EvalContext())
    assert d.allow is True  # old policy set (low-risk permit) is still active
