import pytest

from act_credential_broker import CredentialBroker, CredentialError


def test_issue_succeeds_for_allowed_decision():
    broker = CredentialBroker()
    credential = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    assert credential.agent_id == "agent-1"
    assert credential.tool_id == "get_order_status"
    assert credential.decision_id == "d1"
    assert not credential.is_expired()


def test_issue_raises_for_denied_decision():
    broker = CredentialBroker()
    with pytest.raises(CredentialError):
        broker.issue(agent_id="agent-1", tool_id="delete_database", decision_id="d2", allowed=False)


def test_redeem_returns_credential_for_valid_token():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    redeemed = broker.redeem(issued.token)
    assert redeemed == issued


def test_redeem_raises_for_unknown_token():
    broker = CredentialBroker()
    with pytest.raises(CredentialError):
        broker.redeem("not-a-real-token")


def test_redeem_raises_for_expired_credential():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True, ttl_seconds=-1)

    with pytest.raises(CredentialError, match="expired"):
        broker.redeem(issued.token)


def test_redeem_is_single_use_by_default():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    broker.redeem(issued.token)
    with pytest.raises(CredentialError, match="already been redeemed"):
        broker.redeem(issued.token)


def test_redeem_allows_multiple_uses_when_single_use_disabled():
    broker = CredentialBroker(single_use=False)
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    broker.redeem(issued.token)
    broker.redeem(issued.token)  # should not raise


def test_revoke_prevents_redemption():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    broker.revoke(issued.token)
    with pytest.raises(CredentialError, match="revoked"):
        broker.redeem(issued.token)


def test_redeem_rejects_mismatched_agent_scope():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    with pytest.raises(CredentialError):
        broker.redeem(issued.token, agent_id="some-other-agent")


def test_redeem_rejects_mismatched_tool_scope():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    with pytest.raises(CredentialError, match="scoped to tool"):
        broker.redeem(issued.token, tool_id="delete_database")


def test_redeem_accepts_matching_scope():
    broker = CredentialBroker()
    issued = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)

    redeemed = broker.redeem(issued.token, agent_id="agent-1", tool_id="get_order_status")
    assert redeemed == issued


def test_opaque_token_provider_generates_unique_tokens():
    broker = CredentialBroker()
    a = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d1", allowed=True)
    b = broker.issue(agent_id="agent-1", tool_id="get_order_status", decision_id="d2", allowed=True)

    assert a.token != b.token
