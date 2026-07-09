"""Agent Control Tower Python SDK.

Wraps a tool-calling agent loop with a policy-enforcement interceptor backed
by the ACT Cedar policy engine (`act_policy_engine`), plus the run/day spend
and consecutive-call tracking that engine needs as per-call context. See
../policy-engine/INTEGRATION.md for the design this file implements.
"""

from __future__ import annotations

import collections
import dataclasses
import datetime
import logging
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional

from act_audit_trail import AuditLog, VerificationResult
from act_credential_broker import Credential, CredentialBroker
from act_policy_engine import (
    AgentDef,
    EvalContext,
    PolicyDecision,
    PolicyEngine,
    PolicyEngineError,
    RiskTier,
    ToolDef,
)

logger = logging.getLogger("act.control_tower")

# sdk-python/agent_control_tower/tower.py -> repo root -> policy-engine/
_REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCHEMA_PATH = _REPO_ROOT / "policy-engine" / "schema" / "act_schema.cedarschema.json"
DEFAULT_POLICIES_DIR = _REPO_ROOT / "policy-engine" / "policies"


@dataclass
class Policy:
    """Legacy static policy config.

    Superseded by the Cedar policies in policy-engine/policies/, which are
    now the source of truth for authorization decisions -- see
    policy-engine/INTEGRATION.md. ControlTower keeps accepting this so code
    that still constructs one doesn't break, but no longer consults it when
    deciding whether to allow a tool call.
    """

    blocked_tools: List[str] = field(default_factory=list)
    max_spend_per_run_usd: float = 5.0
    max_spend_per_day_usd: float = 20.0
    max_consecutive_same_tool_calls: int = 5


@dataclass
class ToolSpec:
    """A tool the agent may call, and the risk tier to register it under in
    the policy engine. Must be one of the four scoped risk tiers -- there is
    no fifth tier to fall back to, so an unclear tool should be flagged to a
    human rather than guessed at."""

    name: str
    risk_tier: RiskTier
    category: str = "general"


@dataclass
class TraceEvent:
    """A single tool-call trace sent to the control-plane backend."""

    run_id: str
    tool_name: str
    tool_input: dict
    allowed: bool
    cost_usd: float
    run_spend_usd: float
    daily_spend_usd: float
    timestamp: str
    blocked_by_policy: Optional[str] = None
    audit: dict = field(default_factory=dict)

    def to_payload(self) -> dict:
        """Base trace fields merged with the policy engine's audit record
        (matched_policies, decision_id, policy_engine_latency_ms, ...) so the
        trace view can show why a call was blocked, not just that it was."""
        payload = dataclasses.asdict(self)
        payload.update(payload.pop("audit"))
        return payload


class PolicyBlockedError(RuntimeError):
    """Raised by intercept_tool_call(..., raise_on_block=True) when the
    policy engine denies the call."""

    def __init__(self, decision: PolicyDecision):
        self.decision = decision
        reason = decision.to_audit_record()["blocked_by_policy"] or "blocked by policy"
        super().__init__(reason)


@dataclass
class InterceptResult:
    """Return value of intercept_tool_call(). Truthy iff the call was
    allowed, so `if tower.intercept_tool_call(...):` keeps working -- the
    credential is there for callers that go on to actually invoke the tool
    and need to redeem() it first."""

    allowed: bool
    credential: Optional[Credential] = None

    def __bool__(self) -> bool:
        return self.allowed


class ControlTower:
    def __init__(
        self,
        agent_name: str,
        *,
        environment: str = "prod",
        team: str = "unassigned",
        max_daily_spend_usd: float = 20.0,
        approved_high_risk_tools: Optional[List[str]] = None,
        tools: Optional[List[ToolSpec]] = None,
        policy: Optional[Policy] = None,
        schema_path: Path = DEFAULT_SCHEMA_PATH,
        policies_dir: Path = DEFAULT_POLICIES_DIR,
        send_trace_event: Optional[Callable[[dict], None]] = None,
        audit_log_path: Optional[Path] = None,
        credential_broker: Optional[CredentialBroker] = None,
    ) -> None:
        self.agent_name = agent_name
        # Kept for callers that still construct/pass one; see Policy's docstring.
        self.policy = policy or Policy()
        self._send_trace_event = send_trace_event or self._log_trace_event
        # None unless a path is given: appending to a hash-chained log is an
        # opt-in on top of whatever send_trace_event already does, not a
        # replacement for it -- see audit-trail/README.md for what it does
        # and does not protect against without a real AnchorBackend.
        self.audit_log = AuditLog(audit_log_path) if audit_log_path else None
        # None unless a broker is given: without one, intercept_tool_call()
        # only returns allow/deny, same as before phase 3 -- see
        # credential-broker/README.md for what a credential does and does
        # not stand in for without a real SecretProvider.
        self.credential_broker = credential_broker

        try:
            self.policy_engine = PolicyEngine(schema_path=schema_path, policies_dir=policies_dir)
            self.policy_engine.register_agent(
                AgentDef(
                    id=agent_name,
                    environment=environment,
                    team=team,
                    max_daily_spend_usd=max_daily_spend_usd,
                    approved_high_risk_tools=approved_high_risk_tools or [],
                )
            )
            for tool in tools or []:
                self.policy_engine.register_tool(
                    ToolDef(id=tool.name, risk_tier=tool.risk_tier, category=tool.category)
                )
        except PolicyEngineError as exc:
            # Fail-closed at the SDK boundary too: no policy engine, no agent.
            raise RuntimeError(
                f"ControlTower cannot start: policy engine failed to initialize ({exc}). "
                "Refusing to run the agent without policy enforcement."
            ) from exc

        self._run_spend: Dict[str, float] = collections.defaultdict(float)
        self._today = datetime.date.today().isoformat()
        self._daily_spend: Dict[str, float] = collections.defaultdict(float)
        self._last_tool_by_run: Dict[str, Optional[str]] = {}
        self._consecutive_calls: Dict[str, Dict[str, int]] = collections.defaultdict(
            lambda: collections.defaultdict(int)
        )
        self._approval_status: Dict[str, bool] = {}

    def register_tool(self, tool: ToolSpec) -> None:
        """Register another tool with the policy engine after startup (e.g.
        when the control plane pushes an updated tool registry)."""
        self.policy_engine.register_tool(ToolDef(id=tool.name, risk_tier=tool.risk_tier, category=tool.category))

    def start_run(self, run_id: Optional[str] = None) -> str:
        run_id = run_id or str(uuid.uuid4())
        self._run_spend[run_id] = 0.0
        self._last_tool_by_run[run_id] = None
        return run_id

    def approve(self, run_id: str) -> None:
        """Record a human sign-off for a run, so a subsequent tool call
        flagged with requires_human_approval=True is allowed."""
        self._approval_status[run_id] = True

    def record_cost(self, run_id: str, cost_usd: float) -> None:
        self._roll_day()
        self._run_spend[run_id] += cost_usd
        self._daily_spend[self._today] += cost_usd

    def intercept_tool_call(
        self,
        run_id: str,
        tool_name: str,
        tool_input: dict,
        *,
        requires_human_approval: bool = False,
        raise_on_block: bool = False,
        credential_ttl_seconds: Optional[int] = None,
    ) -> InterceptResult:
        """The single interceptor every tool call passes through before it
        executes. Delegates the authorization decision to the Cedar policy
        engine, tracks the state the engine needs as context (spend,
        consecutive same-tool calls), and emits a TraceEvent carrying the
        engine's full audit record. If a credential_broker is configured and
        the call is allowed, also issues a short-lived credential scoped to
        this exact (agent, tool) pair. Returns an InterceptResult, truthy
        iff the call was allowed."""
        self._roll_day()

        last_tool = self._last_tool_by_run.get(run_id)
        consecutive = self._consecutive_calls[run_id][tool_name] + 1 if last_tool == tool_name else 1
        self._consecutive_calls[run_id][tool_name] = consecutive
        self._last_tool_by_run[run_id] = tool_name

        decision = self.policy_engine.evaluate(
            agent_id=self.agent_name,
            tool_id=tool_name,
            context=EvalContext(
                run_spend_usd=self._run_spend[run_id],
                daily_spend_usd=self._daily_spend[self._today],
                consecutive_same_tool_calls=consecutive,
                requires_human_approval=requires_human_approval,
                human_approved=self._approval_status.get(run_id, False),
            ),
        )
        audit = decision.to_audit_record()

        event = TraceEvent(
            run_id=run_id,
            tool_name=tool_name,
            tool_input=tool_input,
            allowed=decision.allow,
            cost_usd=0.0,
            run_spend_usd=self._run_spend[run_id],
            daily_spend_usd=self._daily_spend[self._today],
            timestamp=audit["evaluated_at"],
            blocked_by_policy=audit["blocked_by_policy"],
            audit=audit,
        )
        payload = event.to_payload()
        self._send_trace_event(payload)
        if self.audit_log is not None:
            self.audit_log.append(payload)

        if not decision.allow and raise_on_block:
            raise PolicyBlockedError(decision)

        credential = None
        if decision.allow and self.credential_broker is not None:
            credential = self.credential_broker.issue(
                agent_id=self.agent_name,
                tool_id=tool_name,
                decision_id=decision.decision_id,
                allowed=decision.allow,
                ttl_seconds=credential_ttl_seconds,
            )

        return InterceptResult(allowed=decision.allow, credential=credential)

    def verify_audit_log(self) -> VerificationResult:
        """Walk the hash chain and confirm no entry was tampered with or
        removed after being written. Raises if no audit_log_path was given
        at construction time."""
        if self.audit_log is None:
            raise RuntimeError("ControlTower was constructed without audit_log_path -- nothing to verify")
        return self.audit_log.verify()

    def _roll_day(self) -> None:
        today = datetime.date.today().isoformat()
        if today != self._today:
            self._today = today
            self._daily_spend[today] = 0.0

    @staticmethod
    def _log_trace_event(payload: dict) -> None:
        logger.info("trace_event %s", payload)
