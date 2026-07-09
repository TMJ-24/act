"""Secret providers for the credential broker (see broker.py).

A SecretProvider turns an (agent_id, tool_id) pair into the actual secret
material a Credential wraps. Only OpaqueTokenProvider is implemented here:
it generates a random local token with no meaning outside this process --
useful when tool execution itself is mediated by ACT, i.e. the executor
calls broker.redeem(token) immediately before invoking the tool, rather than
the token being handed directly to an external system.

Wiring a provider that mints *real* upstream credentials -- a scoped AWS STS
temporary key via sts:AssumeRole, a Vault dynamic secret lease, an OAuth
client-credentials token for a third-party API -- needs infra decisions this
package can't make on its own: which tools map to which external system,
role ARNs / Vault mount paths / OAuth client IDs, and how long-lived the
*provider's own* upstream credentials are allowed to be. A real provider
should implement the same `provision()` signature as SecretProvider below.
"""

from __future__ import annotations

import secrets
from typing import Protocol


class SecretProvider(Protocol):
    def provision(self, *, agent_id: str, tool_id: str) -> str: ...


class OpaqueTokenProvider:
    """Default provider: a random, locally-meaningful-only token.

    Carries no capability outside this process by itself -- whatever
    consumes it must call CredentialBroker.redeem() to prove it's holding a
    live, correctly-scoped, unexpired credential before acting.
    """

    def provision(self, *, agent_id: str, tool_id: str) -> str:
        return secrets.token_urlsafe(32)
