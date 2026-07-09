"""Hash-chained, append-only audit log (ACT roadmap phase 2).

Wraps arbitrary JSON-serializable records -- e.g. the dicts returned by
act_policy_engine's `PolicyDecision.to_audit_record()` -- in a tamper-evident
chain: each stored record's hash is SHA256(previous_hash + canonical form of
the record), so editing or deleting any earlier entry breaks every hash after
it. verify() walks the whole chain, recomputes every hash, and reports the
first break, if any.

Persistence is a local append-only JSONL file -- no database, no network --
matching the "no SaaS dependency" philosophy of act_policy_engine. Anchoring
the chain head to durable, independent storage (e.g. S3 Object Lock) is a
separate concern, injected via the AnchorBackend protocol; see anchor.py.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import json
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Optional, Union

from .anchor import AnchorBackend, NullAnchorBackend

GENESIS_HASH = "0" * 64


def _canonical_json(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def _record_hash(sequence: int, record: dict, previous_hash: str, chained_at: str) -> str:
    payload = {
        "sequence": sequence,
        "record": record,
        "previous_hash": previous_hash,
        "chained_at": chained_at,
    }
    return hashlib.sha256((previous_hash + _canonical_json(payload)).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ChainedRecord:
    sequence: int
    record: dict
    previous_hash: str
    record_hash: str
    chained_at: str

    def to_json_line(self) -> str:
        return json.dumps(dataclasses.asdict(self), sort_keys=True)

    @staticmethod
    def from_json_line(line: str) -> "ChainedRecord":
        return ChainedRecord(**json.loads(line))


@dataclass
class VerificationResult:
    ok: bool
    record_count: int
    broken_at_sequence: Optional[int] = None
    reason: Optional[str] = None


class AuditLog:
    """Append-only, hash-chained audit log backed by a local JSONL file.

    Not safe for concurrent writers across processes (the log file has no
    cross-process lock) -- a single ControlTower process is expected to own
    one AuditLog.
    """

    def __init__(
        self,
        log_path: Union[str, Path],
        *,
        anchor_backend: Optional[AnchorBackend] = None,
        anchor_every_n_records: int = 100,
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.anchor_backend = anchor_backend or NullAnchorBackend()
        self.anchor_every_n_records = anchor_every_n_records
        self._lock = threading.Lock()

        self._head_hash = GENESIS_HASH
        self._count = 0
        if self.log_path.exists():
            for rec in self._read_all():
                self._head_hash = rec.record_hash
                self._count = rec.sequence + 1

    @property
    def head_hash(self) -> str:
        return self._head_hash

    @property
    def record_count(self) -> int:
        return self._count

    def append(self, record: dict) -> ChainedRecord:
        with self._lock:
            sequence = self._count
            previous_hash = self._head_hash
            chained_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
            record_hash = _record_hash(sequence, record, previous_hash, chained_at)

            chained = ChainedRecord(
                sequence=sequence,
                record=record,
                previous_hash=previous_hash,
                record_hash=record_hash,
                chained_at=chained_at,
            )
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(chained.to_json_line() + "\n")

            self._head_hash = record_hash
            self._count += 1

            if self._count % self.anchor_every_n_records == 0:
                self.anchor_backend.anchor(head_hash=self._head_hash, through_sequence=sequence)

            return chained

    def verify(self) -> VerificationResult:
        previous_hash = GENESIS_HASH
        count = 0
        for i, rec in enumerate(self._read_all()):
            if rec.sequence != i:
                return VerificationResult(
                    ok=False, record_count=count, broken_at_sequence=i,
                    reason=f"out-of-order sequence: expected {i}, got {rec.sequence}",
                )
            if rec.previous_hash != previous_hash:
                return VerificationResult(
                    ok=False, record_count=count, broken_at_sequence=i,
                    reason="previous_hash does not match the prior record's hash",
                )
            expected = _record_hash(rec.sequence, rec.record, rec.previous_hash, rec.chained_at)
            if expected != rec.record_hash:
                return VerificationResult(
                    ok=False, record_count=count, broken_at_sequence=i,
                    reason="record_hash does not match recomputed hash -- record was tampered with",
                )
            previous_hash = rec.record_hash
            count += 1

        return VerificationResult(ok=True, record_count=count)

    def _read_all(self) -> Iterator[ChainedRecord]:
        if not self.log_path.exists():
            return
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                yield ChainedRecord.from_json_line(line)

    def __iter__(self) -> Iterator[ChainedRecord]:
        return self._read_all()
