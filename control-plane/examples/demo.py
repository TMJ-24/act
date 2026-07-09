"""
Demo: writes a few decisions into a temporary AuditLog (standing in for one
a ControlTower/PolicyGateway would have produced), then starts the
control-plane API over it and prints what each endpoint returns. Run with:

    cd control-plane
    pip install -e ../audit-trail --break-system-packages
    pip install -e . --break-system-packages
    python examples/demo.py
"""

import json
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

import uvicorn
from act_audit_trail import AuditLog

from act_control_plane import create_app


def get(url: str) -> object:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return json.loads(resp.read())


def main() -> None:
    log_path = Path(tempfile.mkdtemp()) / "audit.jsonl"
    audit_log = AuditLog(log_path)
    audit_log.append({"agent_id": "demo-support-agent", "tool_id": "get_order_status", "allowed": True, "matched_policies": ["permit-low-medium-risk-tools"]})
    audit_log.append({"agent_id": "demo-support-agent", "tool_id": "delete_database", "allowed": False, "matched_policies": []})
    audit_log.append({"agent_id": "demo-support-agent", "tool_id": "refund_payment", "allowed": True, "matched_policies": ["permit-high-risk-if-allowlisted"]})

    app = create_app(audit_log)
    config = uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)

    port = server.servers[0].sockets[0].getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    print(f"Dashboard running at {base}/ -- open it in a browser before this script exits.\n")

    try:
        print("GET /decisions:")
        print(json.dumps(get(f"{base}/decisions"), indent=2))

        print("\nGET /decisions?allowed=false:")
        print(json.dumps(get(f"{base}/decisions?allowed=false"), indent=2))

        print("\nGET /stats:")
        print(json.dumps(get(f"{base}/stats"), indent=2))

        print("\nGET /verify:")
        print(json.dumps(get(f"{base}/verify"), indent=2))

        print(f"\nOpen {base}/ in a browser now -- staying up for 60s, Ctrl+C to stop sooner.")
        time.sleep(60)
    except KeyboardInterrupt:
        pass
    finally:
        server.should_exit = True
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
