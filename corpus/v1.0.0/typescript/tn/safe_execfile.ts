import { execFileSync } from "node:child_process";

export function gitRevParse(cwd: string): string {
  return execFileSync("git", ["rev-parse", "HEAD"], { cwd, encoding: "utf8" }).trim();
}
