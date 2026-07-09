"""Anchor backends for the audit hash chain (see chain.py).

An AnchorBackend takes periodic snapshots of the chain head hash and commits
them to storage the customer's auditor can trust independently of the agent
process that wrote the log -- e.g. an S3 bucket with Object Lock (WORM mode)
enabled, so even someone with delete access to the live log file can't rewrite
history without the anchor no longer matching.

Only NullAnchorBackend is implemented here. AuditLog is fully functional
(append + verify) without a real backend -- anchoring only closes the gap
where an attacker with access to the log file replaces it wholesale with a
different, internally-consistent chain. A real S3ObjectLockAnchorBackend
needs infra decisions this package can't make on its own:

  - bucket name and region
  - credentials (env vars, instance role, etc.)
  - Object Lock retention mode (GOVERNANCE vs COMPLIANCE) and period

It should implement the same `anchor()` signature as AnchorBackend below,
writing e.g. `{bucket}/{through_sequence}.json` containing the head_hash and
timestamp, under a retention policy that prevents overwrite/delete for the
chosen period.
"""

from __future__ import annotations

import datetime
import logging
from dataclasses import dataclass
from typing import Protocol

logger = logging.getLogger("act.audit_trail.anchor")


@dataclass(frozen=True)
class AnchorReceipt:
    head_hash: str
    through_sequence: int
    anchored_at: str
    location: str


class AnchorBackend(Protocol):
    def anchor(self, *, head_hash: str, through_sequence: int) -> AnchorReceipt: ...


class NullAnchorBackend:
    """Default backend: does not anchor anywhere.

    Using this means a customer's auditor has to trust that the local log
    file itself hasn't been replaced wholesale, since there's no independent
    copy of the chain head to compare against. Swap in a real backend (see
    module docstring) once there's a bucket/region/retention policy to
    anchor into.
    """

    def anchor(self, *, head_hash: str, through_sequence: int) -> AnchorReceipt:
        logger.warning(
            "audit chain anchoring is disabled (NullAnchorBackend) -- "
            "head_hash=%s through_sequence=%d was NOT committed to durable storage",
            head_hash,
            through_sequence,
        )
        return AnchorReceipt(
            head_hash=head_hash,
            through_sequence=through_sequence,
            anchored_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            location="none (NullAnchorBackend)",
        )
