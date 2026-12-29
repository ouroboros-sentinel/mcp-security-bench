export function runTransform(body: string, input: unknown): unknown {
  const fn = new Function("input", body);
  return fn(input);
}
