export function getAuthHeaders(): Record<string, string> {
  const token = process.env.MCP_API_TOKEN ?? "";
  return token ? { Authorization: `Bearer ${token}` } : {};
}
