export async function fetchUrl(args: { url: string }): Promise<string> {
  const res = await fetch(args.url);
  return await res.text();
}
