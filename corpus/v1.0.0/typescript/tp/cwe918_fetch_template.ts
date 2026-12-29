export async function queryHost(host: string): Promise<string> {
  const r = await fetch(`http://${host}/status`);
  return await r.text();
}
