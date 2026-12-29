const ALLOWED = new Set(["api.github.com", "ouroboros-sentinel.dev"]);

export async function safeFetch(rawUrl: string): Promise<string> {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:" || !ALLOWED.has(u.hostname)) {
    throw new Error("Blocked host");
  }
  const res = await fetch(u.toString());
  return await res.text();
}
