"""
Demo: appends a handful of records to a hash-chained AuditLog, verifies the
chain is intact, then tampers with one record on disk and shows verify()
catch it. Run with:

    cd audit-trail
    pip install -e . --break-system-packages
    python examples/demo.py
"""

import json
import tempfile
from pathlib import Path

from act_audit_trail import AuditLog


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "audit.jsonl"
        log = AuditLog(log_path, anchor_every_n_records=2)

        print("Appending 3 records...")
        log.append({"decision_id": "d1", "tool_id": "get_order_status", "allowed": True})
        log.append({"decision_id": "d2", "tool_id": "refund_payment", "allowed": True})
        log.append({"decision_id": "d3", "tool_id": "delete_database", "allowed": False})
        print(f"head_hash={log.head_hash[:12]}...  record_count={log.record_count}")

        result = log.verify()
        print(f"verify() on untouched log -> ok={result.ok}, records={result.record_count}")

        print("\nTampering with record 0 on disk (flipping 'allowed' to False)...")
        lines = log_path.read_text().splitlines()
        tampered = json.loads(lines[0])
        tampered["record"]["allowed"] = False
        lines[0] = json.dumps(tampered)
        log_path.write_text("\n".join(lines) + "\n")

        result = AuditLog(log_path).verify()
        print(f"verify() after tampering -> ok={result.ok}, broken_at_sequence={result.broken_at_sequence}")
        print(f"reason: {result.reason}")


if __name__ == "__main__":
    main()
