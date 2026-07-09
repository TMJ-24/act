"""
Demo: issues a credential for an allowed decision, redeems it, shows a
second redemption of the same token being rejected (single-use), then shows
issue() refusing to mint anything for a denied decision. Run with:

    cd credential-broker
    pip install -e . --break-system-packages
    python examples/demo.py
"""

from act_credential_broker import CredentialBroker, CredentialError


def main() -> None:
    broker = CredentialBroker(default_ttl_seconds=30)

    print("1. issue() for an allowed decision:")
    credential = broker.issue(
        agent_id="demo-support-agent", tool_id="get_order_status", decision_id="dec-1", allowed=True,
    )
    print(f"   issued token={credential.token[:12]}...  expires_at={credential.expires_at}")

    print("\n2. redeem() the token to actually make the call:")
    live = broker.redeem(credential.token, agent_id="demo-support-agent", tool_id="get_order_status")
    print(f"   redeemed OK -- decision_id={live.decision_id}")

    print("\n3. redeem() the same token again (replay attempt):")
    try:
        broker.redeem(credential.token)
        print("   UNEXPECTED: replay succeeded")
    except CredentialError as exc:
        print(f"   rejected: {exc}")

    print("\n4. issue() for a denied decision (fail-closed):")
    try:
        broker.issue(agent_id="demo-support-agent", tool_id="delete_database", decision_id="dec-2", allowed=False)
        print("   UNEXPECTED: credential issued for a denied call")
    except CredentialError as exc:
        print(f"   rejected: {exc}")

    print("\n5. redeem() with the wrong tool scope:")
    credential2 = broker.issue(
        agent_id="demo-support-agent", tool_id="refund_payment", decision_id="dec-3", allowed=True,
    )
    try:
        broker.redeem(credential2.token, tool_id="send_payment")
        print("   UNEXPECTED: scope mismatch accepted")
    except CredentialError as exc:
        print(f"   rejected: {exc}")


if __name__ == "__main__":
    main()
