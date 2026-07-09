"""
End-to-end smoke test for ControlTower wired to the Cedar policy engine.

Mirrors policy-engine/examples/demo.py's scenarios, but drives them through
the SDK's ControlTower.intercept_tool_call() -- the same seam a real
tool-calling agent loop would call before executing each tool -- rather than
the engine directly. Also exercises:
  - phase 2 (audit trail): every call's merged trace+decision payload gets
    appended to a hash-chained log, which is verified (and then shown
    catching tampering) at the end.
  - phase 3 (credential broker): every allowed call also gets a short-lived,
    single-use credential, shown being redeemed once and then rejected on
    replay.
Run with:

    pip install -e ../policy-engine
    pip install -e ../audit-trail
    pip install -e ../credential-broker
    pip install -e .
    python example_agent.py
"""

import json
import tempfile
from pathlib import Path

from act_credential_broker import CredentialBroker, CredentialError
from act_policy_engine import RiskTier

from agent_control_tower import ControlTower, InterceptResult, PolicyBlockedError, ToolSpec


def show(label: str, result: InterceptResult) -> None:
    verdict = "ALLOW" if result.allowed else "DENY"
    credential_note = f"  credential={result.credential.token[:10]}..." if result.credential else ""
    print(f"{label:62s} -> {verdict}{credential_note}")


def main() -> None:
    audit_log_path = Path(tempfile.mkdtemp()) / "audit.jsonl"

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
        audit_log_path=audit_log_path,
        credential_broker=CredentialBroker(default_ttl_seconds=30),
    )

    run_id = tower.start_run()

    result_1 = tower.intercept_tool_call(run_id, "get_order_status", {"order_id": "A1"})
    show("1. low-risk tool, clean context", result_1)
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

    print()
    result = tower.verify_audit_log()
    print(f"8. audit log verify() on untouched chain -> ok={result.ok}, records={result.record_count}")

    lines = audit_log_path.read_text().splitlines()
    tampered = json.loads(lines[0])
    original = tampered["record"]["allowed"]
    tampered["record"]["allowed"] = not original
    print(f"   tampering with record 0 on disk (flipping 'allowed' from {original} to {not original})...")
    lines[0] = json.dumps(tampered)
    audit_log_path.write_text("\n".join(lines) + "\n")

    result = tower.verify_audit_log()
    print(f"   verify() after tampering -> ok={result.ok}, broken_at_sequence={result.broken_at_sequence}")

    print()
    print("9. redeem the credential issued in scenario 1, then attempt a replay:")
    credential = result_1.credential
    live = tower.credential_broker.redeem(credential.token, agent_id="demo-support-agent", tool_id="get_order_status")
    print(f"   first redeem OK -- decision_id={live.decision_id}")
    try:
        tower.credential_broker.redeem(credential.token)
        print("   UNEXPECTED: replay succeeded")
    except CredentialError as exc:
        print(f"   replay rejected: {exc}")


if __name__ == "__main__":
    main()
