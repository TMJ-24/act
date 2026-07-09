"""Data models for the Agent Control Tower policy engine.

Money is always handled as integer cents (never float dollars) once it
crosses into a Cedar request -- Cedar's Long type is integer-only, and
floating point has no business representing currency anyway. The dataclasses
below accept dollars as floats at the edges (for ergonomic call sites) and
convert internally.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class RiskTier(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class ToolDef:
    """A tool the agent might call, and how dangerous it is."""

    id: str
    risk_tier: RiskTier
    category: str = "general"


@dataclass
class AgentDef:
    """An agent identity known to the control plane."""

    id: str
    environment: str = "prod"
    team: str = "unassigned"
    max_daily_spend_usd: float = 5.0
    approved_high_risk_tools: List[str] = field(default_factory=list)

    @property
    def max_daily_spend_cents_usd(self) -> int:
        return round(self.max_daily_spend_usd * 100)


@dataclass
class EvalContext:
    """Per-call context passed in at evaluation time (not static entity state)."""

    run_spend_usd: float = 0.0
    daily_spend_usd: float = 0.0
    consecutive_same_tool_calls: int = 0
    requires_human_approval: bool = False
    human_approved: bool = False

    @property
    def run_spend_cents_usd(self) -> int:
        return round(self.run_spend_usd * 100)

    @property
    def daily_spend_cents_usd(self) -> int:
        return round(self.daily_spend_usd * 100)


@dataclass
class PolicyDecision:
    """The verdict for a single tool-call authorization request.

    This is the object that gets logged to the audit trail (phase 2) and
    returned to the SDK interceptor, which either lets the tool call proceed
    or raises/blocks it.
    """

    allow: bool
    agent_id: str
    tool_id: str
    matched_policies: List[str]
    fail_closed: bool
    latency_ms: float
    decision_id: str
    evaluated_at: str
    error: Optional[str] = None

    @property
    def decision(self) -> str:
        return "Allow" if self.allow else "Deny"

    def to_audit_record(self) -> dict:
        """Shape matching the SDK's existing TraceEvent fields, so this can be
        merged straight into the event the SDK already sends to the backend."""
        return {
            "decision_id": self.decision_id,
            "evaluated_at": self.evaluated_at,
            "allowed": self.allow,
            "blocked_by_policy": None if self.allow else ", ".join(self.matched_policies) or "default-deny",
            "matched_policies": self.matched_policies,
            "policy_engine_latency_ms": round(self.latency_ms, 4),
            "policy_engine_fail_closed": self.fail_closed,
            "policy_engine_error": self.error,
        }
