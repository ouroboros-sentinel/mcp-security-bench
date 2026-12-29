export async function checkStatus(): Promise<number> {
  const res = await fetch("https://ouroboros-sentinel.dev/health");
  return res.status;
}
