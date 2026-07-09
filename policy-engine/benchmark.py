"""
Benchmarks steady-state evaluate() latency to validate the sub-10ms hot-path
requirement from the enforcement roadmap. First call is excluded as warm-up
(handle construction / OS page cache effects), matching how this engine
actually runs in production -- entities and policies parsed once, evaluated
many times.

Run with:
    python benchmark.py
"""

import statistics
import time
from pathlib import Path

from act_policy_engine import AgentDef, EvalContext, PolicyEngine, RiskTier, ToolDef

HERE = Path(__file__).parent


def main() -> None:
    engine = PolicyEngine(
        schema_path=HERE / "schema" / "act_schema.cedarschema.json",
        policies_dir=HERE / "policies",
    )
    engine.register_agent(AgentDef(id="bench-agent", max_daily_spend_usd=20.0, approved_high_risk_tools=["refund_payment"]))
    engine.register_tool(ToolDef(id="get_order_status", risk_tier=RiskTier.LOW))
    engine.register_tool(ToolDef(id="refund_payment", risk_tier=RiskTier.HIGH))

    n = 2000
    latencies_ms = []
    for i in range(n):
        ctx = EvalContext(daily_spend_usd=2, consecutive_same_tool_calls=i % 3)
        tool = "get_order_status" if i % 2 == 0 else "refund_payment"
        d = engine.evaluate("bench-agent", tool, ctx)
        latencies_ms.append(d.latency_ms)

    latencies_ms.sort()
    p50 = statistics.median(latencies_ms)
    p99 = latencies_ms[int(n * 0.99)]
    worst = latencies_ms[-1]
    mean = statistics.mean(latencies_ms)

    print(f"n={n} evaluations")
    print(f"mean = {mean:.4f} ms")
    print(f"p50  = {p50:.4f} ms")
    print(f"p99  = {p99:.4f} ms")
    print(f"max  = {worst:.4f} ms")
    print(f"budget = 10.0 ms  ->  {'PASS' if p99 < 10.0 else 'FAIL'}")


if __name__ == "__main__":
    main()
