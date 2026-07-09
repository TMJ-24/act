"""Local, embeddable Cedar-based policy engine for Agent Control Tower.

Design goals, straight from the enforcement roadmap this implements (phase 1
of 4: policy engine -> audit trail -> credential broker -> proxy/gateway):

  - Fail-closed. Any evaluation error -- bad policy reload, unknown agent,
    a bug in this file -- resolves to Deny, never Allow. A security product
    that fails open isn't a security product.
  - Fast. Policies and entities are parsed once into reusable Cedar handles
    (PolicySet / Entities). Steady-state evaluate() calls do not re-parse
    anything, keeping this comfortably under the ~10ms latency budget needed
    to sit in the hot path of every tool call without the agent noticing.
  - No SaaS dependency. This class holds everything it needs in-process.
    That's what makes "the policy engine is unreachable" a non-event instead
    of an outage -- there's nothing remote to be unreachable.
  - Hot-reloadable. reload() re-reads policy files from disk so a control
    plane can push new policy without restarting agent processes. A failed
    reload keeps serving the last-known-good policy set rather than going
    policy-less.
"""

from __future__ import annotations

import datetime
import json
import logging
import time
import uuid
from pathlib import Path
from typing import Dict, Optional, Union

import cedarpy

from .models import AgentDef, EvalContext, PolicyDecision, ToolDef

logger = logging.getLogger("act.policy_engine")


class PolicyEngineError(Exception):
    """Raised only when there is truly no safe policy set to serve at all
    (e.g. the very first load fails). Once initialized, the engine never
    raises out of evaluate() -- it returns a fail-closed PolicyDecision instead."""


class PolicyEngine:
    def __init__(self, schema_path: Union[str, Path], policies_dir: Union[str, Path]):
        self.schema_path = Path(schema_path)
        self.policies_dir = Path(policies_dir)

        self._schema: dict = {}
        self._policy_set: Optional[cedarpy.PolicySet] = None
        self._entities: Optional[cedarpy.Entities] = None
        self._agents: Dict[str, AgentDef] = {}
        self._tools: Dict[str, ToolDef] = {}

        self.reload()  # raises PolicyEngineError if the *initial* load is bad

    # ------------------------------------------------------------------ #
    # Registry: agents and tools                                         #
    # ------------------------------------------------------------------ #
    def register_agent(self, agent: AgentDef) -> None:
        self._agents[agent.id] = agent
        self._rebuild_entities()

    def register_tool(self, tool: ToolDef) -> None:
        self._tools[tool.id] = tool
        self._rebuild_entities()

    def known_agents(self) -> Dict[str, AgentDef]:
        return dict(self._agents)

    def known_tools(self) -> Dict[str, ToolDef]:
        return dict(self._tools)

    # ------------------------------------------------------------------ #
    # Loading / hot reload                                                #
    # ------------------------------------------------------------------ #
    def reload(self) -> None:
        try:
            new_schema = json.loads(self.schema_path.read_text())
            policy_text = "\n\n".join(
                p.read_text() for p in sorted(self.policies_dir.glob("*.cedar"))
            )
            if not policy_text.strip():
                raise PolicyEngineError(f"no .cedar policy files found in {self.policies_dir}")
            new_policy_set = cedarpy.PolicySet.from_str(policy_text)
            validation = cedarpy.validate_policies(policy_text, new_schema)
            if validation.errors:
                raise PolicyEngineError(f"policy validation failed: {validation.errors}")
        except Exception as exc:
            if self._policy_set is None:
                # No previous good state to fall back to -- this is fatal.
                raise PolicyEngineError(f"initial policy load failed: {exc}") from exc
            logger.error("policy reload failed, keeping previous policy set in place: %s", exc)
            return

        self._schema = new_schema
        self._policy_set = new_policy_set
        self._rebuild_entities()
        logger.info(
            "policy set reloaded: %d policies file(s), %d agents, %d tools",
            len(list(self.policies_dir.glob("*.cedar"))),
            len(self._agents),
            len(self._tools),
        )

    def _rebuild_entities(self) -> None:
        if not self._schema:
            return  # nothing to validate against yet; reload() will call us again

        entity_json = []
        for a in self._agents.values():
            entity_json.append(
                {
                    "uid": {"type": "Agent", "id": a.id},
                    "attrs": {
                        "environment": a.environment,
                        "team": a.team,
                        "maxDailySpendCentsUsd": a.max_daily_spend_cents_usd,
                        "approvedHighRiskTools": [
                            {"type": "Tool", "id": t} for t in a.approved_high_risk_tools
                        ],
                    },
                    "parents": [],
                }
            )
        for t in self._tools.values():
            entity_json.append(
                {
                    "uid": {"type": "Tool", "id": t.id},
                    "attrs": {"riskTier": t.risk_tier.value, "category": t.category},
                    "parents": [],
                }
            )
        self._entities = cedarpy.Entities.from_json_str(json.dumps(entity_json), schema=self._schema)

    # ------------------------------------------------------------------ #
    # Evaluation                                                          #
    # ------------------------------------------------------------------ #
    def evaluate(self, agent_id: str, tool_id: str, context: EvalContext) -> PolicyDecision:
        start = time.perf_counter()
        decision_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()

        try:
            if self._policy_set is None or self._entities is None:
                raise PolicyEngineError("policy engine not initialized")
            if agent_id not in self._agents:
                raise PolicyEngineError(f"unknown agent '{agent_id}' -- refusing to evaluate")
            if tool_id not in self._tools:
                raise PolicyEngineError(f"unknown tool '{tool_id}' -- refusing to evaluate")

            request = {
                "principal": {"type": "Agent", "id": agent_id},
                "action": {"type": "Action", "id": "InvokeTool"},
                "resource": {"type": "Tool", "id": tool_id},
                "context": {
                    "runSpendCentsUsd": context.run_spend_cents_usd,
                    "dailySpendCentsUsd": context.daily_spend_cents_usd,
                    "consecutiveSameToolCalls": context.consecutive_same_tool_calls,
                    "requiresHumanApproval": context.requires_human_approval,
                    "humanApproved": context.human_approved,
                },
            }
            result = cedarpy.is_authorized(request, self._policy_set, self._entities, schema=self._schema)
            annotations = result.diagnostics.id_annotations_by_reason
            matched = [annotations.get(r, r) for r in result.diagnostics.reasons]

            return PolicyDecision(
                allow=result.allowed,
                agent_id=agent_id,
                tool_id=tool_id,
                matched_policies=matched,
                fail_closed=False,
                latency_ms=(time.perf_counter() - start) * 1000,
                decision_id=decision_id,
                evaluated_at=now,
            )
        except Exception as exc:
            logger.warning("policy evaluation error for agent=%s tool=%s -- failing closed: %s", agent_id, tool_id, exc)
            return PolicyDecision(
                allow=False,
                agent_id=agent_id,
                tool_id=tool_id,
                matched_policies=[],
                fail_closed=True,
                latency_ms=(time.perf_counter() - start) * 1000,
                decision_id=decision_id,
                evaluated_at=now,
                error=str(exc),
            )
