// Low- and medium-risk tools (read-only lookups, non-destructive actions) are
// permitted for any registered agent, in any environment.
@id("permit-low-medium-risk-tools")
permit (
  principal,
  action == Action::"InvokeTool",
  resource
)
when {
  resource.riskTier == "low" || resource.riskTier == "medium"
};

// High-risk tools (e.g. anything that moves money or touches PII at scale)
// require the agent to be explicitly allowlisted for that specific tool.
// approvedHighRiskTools holds entity references, so this compares the actual
// Tool entity, not a string -- no typo-based privilege escalation.
@id("permit-high-risk-if-allowlisted")
permit (
  principal,
  action == Action::"InvokeTool",
  resource
)
when {
  resource.riskTier == "high" &&
  principal.approvedHighRiskTools.contains(resource)
};

// Deliberately no policy here for riskTier == "critical" (e.g. delete_database,
// wipe_infrastructure). Cedar's authorization model is default-deny: absent an
// explicit permit, these are always blocked. That absence IS the control.
