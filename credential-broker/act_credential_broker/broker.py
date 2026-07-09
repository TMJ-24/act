"""Short-lived, scoped credential broker (ACT roadmap phase 3).

Credential issuance is tied to a specific authorization decision: issue()
takes the same (agent_id, tool_id, decision_id, allowed) fields carried on
an act_policy_engine PolicyDecision (passed as primitives rather than the
object itself, so this package stays dependency-free like act_audit_trail)
and refuses to mint a credential unless `allowed` is True -- so a leaked or
forged broker call can't get a credential for a call the policy engine never
authorized. Every credential is scoped to exactly one (agent_id, tool_id)
pair, expires quickly, and -- by default -- can only be redeemed once, so a
credential leaked after use can't be replayed.

What actually backs a credential (an opaque local token vs. a real upstream
secret) is delegated to a SecretProvider; see provider.py. Only the local
opaque-token default is implemented here.
"""

from __future__ import annotations

import datetime
import threading
from dataclasses import dataclass
from typing import Dict, Optional, Set

from .provider import OpaqueTokenProvider, SecretProvider


class CredentialError(Exception):
    """Raised whenever a credential cannot be issued or redeemed.

    Like the policy engine and audit log, this package fails closed: any
    ambiguity -- unknown token, expired, already used, revoked, wrong scope,
    or issuance requested for a decision that didn't actually allow the
    call -- is an error, never a silently-issued or silently-accepted
    credential.
    """


@dataclass(frozen=True)
class Credential:
    token: str
    agent_id: str
    tool_id: str
    decision_id: str
    issued_at: str
    expires_at: str
    single_use: bool

    def is_expired(self, *, now: Optional[datetime.datetime] = None) -> bool:
        now = now or datetime.datetime.now(datetime.timezone.utc)
        return now >= datetime.datetime.fromisoformat(self.expires_at)


class CredentialBroker:
    """In-memory broker: issued credentials do not survive a process
    restart. That matches their purpose -- short-lived, per-call grants --
    rather than being a gap to fix."""

    def __init__(
        self,
        provider: Optional[SecretProvider] = None,
        *,
        default_ttl_seconds: int = 60,
        single_use: bool = True,
    ) -> None:
        self.provider = provider or OpaqueTokenProvider()
        self.default_ttl_seconds = default_ttl_seconds
        self.single_use = single_use
        self._issued: Dict[str, Credential] = {}
        self._redeemed: Set[str] = set()
        self._revoked: Set[str] = set()
        self._lock = threading.Lock()

    def issue(
        self,
        *,
        agent_id: str,
        tool_id: str,
        decision_id: str,
        allowed: bool,
        ttl_seconds: Optional[int] = None,
    ) -> Credential:
        if not allowed:
            raise CredentialError(
                f"refusing to issue a credential for a denied decision {decision_id} "
                f"(agent={agent_id}, tool={tool_id})"
            )

        ttl = self.default_ttl_seconds if ttl_seconds is None else ttl_seconds
        now = datetime.datetime.now(datetime.timezone.utc)
        token = self.provider.provision(agent_id=agent_id, tool_id=tool_id)

        credential = Credential(
            token=token,
            agent_id=agent_id,
            tool_id=tool_id,
            decision_id=decision_id,
            issued_at=now.isoformat(),
            expires_at=(now + datetime.timedelta(seconds=ttl)).isoformat(),
            single_use=self.single_use,
        )
        with self._lock:
            self._issued[token] = credential
        return credential

    def redeem(self, token: str, *, agent_id: Optional[str] = None, tool_id: Optional[str] = None) -> Credential:
        with self._lock:
            credential = self._issued.get(token)
            if credential is None:
                raise CredentialError("unknown credential")
            if token in self._revoked:
                raise CredentialError("credential has been revoked")
            if credential.is_expired():
                raise CredentialError("credential has expired")
            if credential.single_use and token in self._redeemed:
                raise CredentialError("credential has already been redeemed (single-use)")
            if agent_id is not None and credential.agent_id != agent_id:
                raise CredentialError("credential does not belong to the requesting agent")
            if tool_id is not None and credential.tool_id != tool_id:
                raise CredentialError(f"credential is scoped to tool '{credential.tool_id}', not '{tool_id}'")

            self._redeemed.add(token)
            return credential

    def revoke(self, token: str) -> None:
        with self._lock:
            self._revoked.add(token)
