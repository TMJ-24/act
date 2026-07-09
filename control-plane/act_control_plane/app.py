"""Minimal, unauthenticated, read-only control-plane API over the audit
trail -- the "FastAPI backend" that policy-engine/INTEGRATION.md and the
other phase READMEs assume exists alongside the SDK and a dashboard.

Deliberately read-only and unauthenticated: this is scaffolding for
whatever comes next, not a production control plane. Auth design (who logs
in, how -- API keys? OAuth? SSO?) is a decision only whoever operates this
can make, so nothing here pretends to have solved it; see README.md
"What this deliberately does not do". Point it at a ControlTower's or
PolicyGateway's audit_log_path (an act_audit_trail.AuditLog) and it turns
the raw hash-chained JSONL into browsable, filterable JSON.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from act_audit_trail import AuditLog
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse

_DASHBOARD_HTML = (Path(__file__).parent / "static" / "dashboard.html").read_text(encoding="utf-8")


def create_app(audit_log: AuditLog) -> FastAPI:
    app = FastAPI(
        title="ACT Control Plane",
        version="0.1.0",
        description="Read-only, unauthenticated view over an ACT audit trail. Not for production use as-is.",
    )

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    def dashboard() -> str:
        # Same-origin as the JSON endpoints below, so its fetch() calls need
        # no CORS handling -- and no auth handling either, which is exactly
        # the gap documented in README.md.
        return _DASHBOARD_HTML

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok"}

    @app.get("/decisions")
    def list_decisions(
        agent_id: Optional[str] = None,
        tool_id: Optional[str] = None,
        allowed: Optional[bool] = None,
        limit: int = Query(default=100, ge=1, le=1000),
    ) -> list:
        records = []
        for chained in audit_log:
            r = chained.record
            if agent_id is not None and r.get("agent_id") != agent_id:
                continue
            if tool_id is not None and r.get("tool_id") != tool_id:
                continue
            if allowed is not None and r.get("allowed") != allowed:
                continue
            records.append({"sequence": chained.sequence, "chained_at": chained.chained_at, **r})

        records.sort(key=lambda r: r["sequence"], reverse=True)
        return records[:limit]

    @app.get("/decisions/{sequence}")
    def get_decision(sequence: int) -> dict:
        for chained in audit_log:
            if chained.sequence == sequence:
                return {"sequence": chained.sequence, "chained_at": chained.chained_at, **chained.record}
        raise HTTPException(status_code=404, detail=f"no decision with sequence {sequence}")

    @app.get("/verify")
    def verify() -> dict:
        result = audit_log.verify()
        return {
            "ok": result.ok,
            "record_count": result.record_count,
            "broken_at_sequence": result.broken_at_sequence,
            "reason": result.reason,
        }

    @app.get("/stats")
    def stats() -> dict:
        total = 0
        allowed_count = 0
        matched_policy_counts: dict = {}
        for chained in audit_log:
            total += 1
            r = chained.record
            if r.get("allowed"):
                allowed_count += 1
            for policy_id in r.get("matched_policies") or []:
                matched_policy_counts[policy_id] = matched_policy_counts.get(policy_id, 0) + 1
        return {
            "total": total,
            "allowed": allowed_count,
            "denied": total - allowed_count,
            "matched_policy_counts": matched_policy_counts,
        }

    return app
