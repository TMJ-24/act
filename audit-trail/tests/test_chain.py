import json

import pytest

from act_audit_trail import AuditLog
from act_audit_trail.anchor import AnchorReceipt
from act_audit_trail.chain import GENESIS_HASH


class RecordingAnchorBackend:
    def __init__(self):
        self.calls = []

    def anchor(self, *, head_hash, through_sequence):
        self.calls.append((head_hash, through_sequence))
        return AnchorReceipt(
            head_hash=head_hash, through_sequence=through_sequence,
            anchored_at="2026-01-01T00:00:00+00:00", location="test",
        )


def test_empty_log_verifies_ok(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    assert log.head_hash == GENESIS_HASH
    assert log.record_count == 0
    result = log.verify()
    assert result.ok
    assert result.record_count == 0


def test_append_chains_sequential_records(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")

    first = log.append({"decision_id": "a", "allowed": True})
    second = log.append({"decision_id": "b", "allowed": False})

    assert first.sequence == 0
    assert first.previous_hash == GENESIS_HASH
    assert second.sequence == 1
    assert second.previous_hash == first.record_hash
    assert log.head_hash == second.record_hash
    assert log.record_count == 2


def test_verify_ok_on_untouched_log(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(5):
        log.append({"decision_id": str(i)})

    result = log.verify()
    assert result.ok
    assert result.record_count == 5
    assert result.broken_at_sequence is None


def test_verify_detects_edited_record_content(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append({"decision_id": "a", "allowed": True})
    log.append({"decision_id": "b", "allowed": False})

    lines = path.read_text().splitlines()
    tampered = json.loads(lines[0])
    tampered["record"]["allowed"] = False  # attacker flips a denied call to allowed
    lines[0] = json.dumps(tampered)
    path.write_text("\n".join(lines) + "\n")

    result = AuditLog(path).verify()
    assert not result.ok
    assert result.broken_at_sequence == 0
    assert "tampered" in result.reason


def test_verify_detects_deleted_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append({"decision_id": "a"})
    log.append({"decision_id": "b"})
    log.append({"decision_id": "c"})

    lines = path.read_text().splitlines()
    del lines[1]  # remove the middle record
    path.write_text("\n".join(lines) + "\n")

    result = AuditLog(path).verify()
    assert not result.ok
    assert result.broken_at_sequence == 1


def test_reopening_log_resumes_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    log1 = AuditLog(path)
    log1.append({"decision_id": "a"})
    head_after_first = log1.head_hash

    log2 = AuditLog(path)
    assert log2.head_hash == head_after_first
    assert log2.record_count == 1

    second = log2.append({"decision_id": "b"})
    assert second.previous_hash == head_after_first

    result = AuditLog(path).verify()
    assert result.ok
    assert result.record_count == 2


def test_anchor_backend_called_every_n_records(tmp_path):
    backend = RecordingAnchorBackend()
    log = AuditLog(tmp_path / "audit.jsonl", anchor_backend=backend, anchor_every_n_records=3)

    for i in range(7):
        log.append({"decision_id": str(i)})

    assert [seq for _, seq in backend.calls] == [2, 5]


def test_null_anchor_backend_is_default_and_noop(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", anchor_every_n_records=1)
    log.append({"decision_id": "a"})
    result = log.verify()
    assert result.ok


def test_iterating_log_yields_chained_records_in_order(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append({"decision_id": "a"})
    log.append({"decision_id": "b"})

    records = list(log)
    assert [r.record["decision_id"] for r in records] == ["a", "b"]
    assert [r.sequence for r in records] == [0, 1]
