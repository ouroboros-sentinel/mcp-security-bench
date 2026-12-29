import fs from "node:fs";
import path from "node:path";

const ROOT_DIR = path.resolve(process.cwd(), "uploads");

export function readContained(relPath: string): string {
  const resolved = path.resolve(ROOT_DIR, relPath);
  const rel = path.relative(ROOT_DIR, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error("Path escapes upload directory");
  }
  return fs.readFileSync(resolved, "utf8");
}
