// Hard forbid: some tool calls are flagged upstream (by the SDK or the caller)
// as requiring a human sign-off -- e.g. a refund over a threshold, or any
// action on a VIP account. Block until a reviewer has explicitly approved it.
// This is what a "require human approval" verdict in the control plane
// dashboard actually enforces underneath.
@id("forbid-pending-human-approval")
forbid (
  principal,
  action == Action::"InvokeTool",
  resource
)
when {
  context has requiresHumanApproval &&
  context.requiresHumanApproval &&
  !(context has humanApproved && context.humanApproved)
};
