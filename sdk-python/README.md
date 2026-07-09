# Agent Control Tower Python SDK

Wraps a tool-calling agent loop with policy enforcement backed by
[`act-policy-engine`](../policy-engine), spend/loop tracking, and trace-event
emission for the control-plane backend.

Authorization decisions are made by the Cedar policies in
`../policy-engine/policies/`, evaluated through a single long-lived
`PolicyEngine` instance held by `ControlTower`. See
`../policy-engine/INTEGRATION.md` for the design rationale.

```bash
pip install -e ../policy-engine
pip install -e .
python example_agent.py
```
