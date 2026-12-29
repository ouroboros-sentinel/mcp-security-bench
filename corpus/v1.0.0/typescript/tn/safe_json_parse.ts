export function parseToolArgs(raw: string): Record<string, unknown> {
  const parsed = JSON.parse(raw);
  return typeof parsed === "object" && parsed !== null ? parsed : {};
}
