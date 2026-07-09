// Hard forbid: an agent calling the same tool more than 5 times in a row is
// almost always a stuck loop, not legitimate work. Block regardless of the
// tool's own risk tier -- a "safe" tool called in an infinite loop is still
// a cost and reliability incident.
@id("forbid-tool-call-loop")
forbid (
  principal,
  action == Action::"InvokeTool",
  resource
)
when {
  context has consecutiveSameToolCalls &&
  context.consecutiveSameToolCalls > 5
};
