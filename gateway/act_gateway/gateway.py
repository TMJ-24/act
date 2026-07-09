"""Local HTTP gateway enforcing policy + credential checks in front of tool
calls (ACT roadmap phase 4).

Phases 1-3 give an agent process the pieces to check policy and use scoped
credentials *if it chooses to*. This phase takes that choice away: the
agent's tool-calling code talks to this gateway over HTTP instead of
calling a tool's backend directly, so a compromised or just-buggy agent
can't skip PolicyEngine.evaluate() or CredentialBroker.issue() even if it
wanted to -- the code that would let it isn't in the agent process at all.

Two fields the gateway can observe directly are tracked authoritatively
here, not trusted from the request body:
  - consecutive_same_tool_calls, from the actual sequence of /invoke calls
    seen for a run_id. A compromised agent reporting a favorable number
    can't talk its way past loop detection, because there's no field in
    the request for it to report in the first place.
  - human_approved, from an explicit POST /approve call (meant to come from
    the control-plane dashboard/API, not the agent).

Spend is the one exception, and matches the trust boundary act_control_tower
already has: actual dollar cost is only known after a call executes (e.g.
from an LLM provider's usage response), so it's reported via POST /cost
after the fact rather than computed by the gateway itself.

Built on the stdlib http.server -- no new dependency -- matching the rest
of the roadmap's "no SaaS dependency" philosophy, with the one structural
difference that this phase's entire point is to run as a separate process
from the agent.
"""

from __future__ import annotations

import collections
import datetime
import json
import logging
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Tuple

from act_audit_trail import AuditLog
from act_credential_broker import Credential, CredentialBroker
from act_policy_engine import EvalContext, PolicyEngine

logger = logging.getLogger("act.gateway")


class PolicyGateway:
    def __init__(
        self,
        policy_engine: PolicyEngine,
        *,
        credential_broker: Optional[CredentialBroker] = None,
        audit_log: Optional[AuditLog] = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ) -> None:
        self.policy_engine = policy_engine
        self.credential_broker = credential_broker
        self.audit_log = audit_log
        self.host = host
        self._routes: Dict[str, str] = {}

        self._run_spend: Dict[str, float] = collections.defaultdict(float)
        self._daily_spend: Dict[Tuple[str, str], float] = collections.defaultdict(float)
        self._last_tool_by_run: Dict[str, Optional[str]] = {}
        self._consecutive: Dict[str, Dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
        self._approved_runs: set = set()
        self._lock = threading.Lock()

        self._httpd = ThreadingHTTPServer((host, port), self._make_handler())
        self._thread: Optional[threading.Thread] = None

    @property
    def port(self) -> int:
        return self._httpd.server_address[1]

    def register_route(self, tool_id: str, backend_url: str) -> None:
        self._routes[tool_id] = backend_url

    def approve(self, run_id: str) -> None:
        with self._lock:
            self._approved_runs.add(run_id)

    def record_cost(self, agent_id: str, run_id: str, cost_usd: float) -> None:
        today = datetime.date.today().isoformat()
        with self._lock:
            self._run_spend[run_id] += cost_usd
            self._daily_spend[(agent_id, today)] += cost_usd

    def start(self) -> None:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._thread is not None:
            # shutdown() blocks waiting for serve_forever()'s loop to
            # notice and exit -- only meaningful if start() actually ran it.
            self._httpd.shutdown()
            self._thread.join(timeout=5)
        self._httpd.server_close()

    # ------------------------------------------------------------------ #
    # Core logic, transport-independent: exercised directly by tests, and
    # by the HTTP handler below.
    # ------------------------------------------------------------------ #
    def process_invoke(self, payload: dict) -> Tuple[int, dict]:
        try:
            agent_id = payload["agent_id"]
            tool_id = payload["tool_id"]
            run_id = payload["run_id"]
        except KeyError as exc:
            return 400, {"error": f"missing required field: {exc}"}

        tool_input = payload.get("tool_input", {})
        requires_human_approval = bool(payload.get("requires_human_approval", False))

        with self._lock:
            last_tool = self._last_tool_by_run.get(run_id)
            consecutive = self._consecutive[run_id][tool_id] + 1 if last_tool == tool_id else 1
            self._consecutive[run_id][tool_id] = consecutive
            self._last_tool_by_run[run_id] = tool_id
            run_spend = self._run_spend[run_id]
            daily_spend = self._daily_spend[(agent_id, datetime.date.today().isoformat())]
            human_approved = run_id in self._approved_runs

        decision = self.policy_engine.evaluate(
            agent_id=agent_id,
            tool_id=tool_id,
            context=EvalContext(
                run_spend_usd=run_spend,
                daily_spend_usd=daily_spend,
                consecutive_same_tool_calls=consecutive,
                requires_human_approval=requires_human_approval,
                human_approved=human_approved,
            ),
        )
        audit = decision.to_audit_record()
        identity = {"run_id": run_id, "agent_id": agent_id, "tool_id": tool_id}

        if self.audit_log is not None:
            self.audit_log.append({**identity, "tool_input": tool_input, **audit})

        if not decision.allow:
            return 403, {"allowed": False, **identity, **audit}

        credential: Optional[Credential] = None
        if self.credential_broker is not None:
            credential = self.credential_broker.issue(
                agent_id=agent_id, tool_id=tool_id, decision_id=decision.decision_id, allowed=True,
            )

        backend_url = self._routes.get(tool_id)
        if backend_url is None:
            return 200, {
                "allowed": True,
                "executed": False,
                "note": f"no backend registered for tool '{tool_id}' -- call authorized but not forwarded",
                "credential_token": credential.token if credential else None,
                **identity,
                **audit,
            }

        try:
            backend_response = self._forward(backend_url, tool_input, credential)
        except urllib.error.URLError as exc:
            return 502, {"allowed": True, "executed": False, "error": f"backend unreachable: {exc}", **identity, **audit}

        return 200, {"allowed": True, "executed": True, "backend_response": backend_response, **identity, **audit}

    def _forward(self, backend_url: str, tool_input: dict, credential: Optional[Credential]) -> dict:
        body = json.dumps(tool_input).encode("utf-8")
        req = urllib.request.Request(backend_url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        if credential is not None:
            req.add_header("X-ACT-Credential", credential.token)
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))

    # ------------------------------------------------------------------ #
    # HTTP transport
    # ------------------------------------------------------------------ #
    def _make_handler(self):
        gateway = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                logger.debug(fmt, *args)

            def do_GET(self) -> None:
                if self.path == "/health":
                    self._respond(200, {"status": "ok"})
                else:
                    self._respond(404, {"error": "not found"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length) if length else b""
                try:
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                except json.JSONDecodeError:
                    self._respond(400, {"error": "invalid JSON body"})
                    return

                if self.path == "/invoke":
                    status, body = gateway.process_invoke(payload)
                elif self.path == "/approve":
                    gateway.approve(payload.get("run_id", ""))
                    status, body = 200, {"approved": True}
                elif self.path == "/cost":
                    gateway.record_cost(
                        payload.get("agent_id", ""), payload.get("run_id", ""), float(payload.get("cost_usd", 0.0))
                    )
                    status, body = 200, {"recorded": True}
                else:
                    status, body = 404, {"error": "not found"}

                self._respond(status, body)

            def _respond(self, status: int, body: dict) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return _Handler
