// Hard forbid: block any tool call that would push the agent's running daily
// spend over its configured cap. This is a "forbid", which in Cedar always
// wins over any "permit" -- so a normally-allowed low-risk tool still gets
// blocked once the agent is over budget.
@id("forbid-over-daily-spend-cap")
forbid (
  principal,
  action == Action::"InvokeTool",
  resource
)
when {
  context has dailySpendCentsUsd &&
  context.dailySpendCentsUsd > principal.maxDailySpendCentsUsd
};
