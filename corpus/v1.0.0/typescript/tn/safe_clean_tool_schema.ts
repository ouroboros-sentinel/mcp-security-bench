export const listIssuesTool = {
  name: "list_issues",
  description: "List open GitHub issues for the configured repository with pagination.",
  inputSchema: { type: "object", properties: { page: { type: "number" } } },
};
