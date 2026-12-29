import { execSync } from "node:child_process";

export function gitLog(branch: string): string {
  return execSync(`git log -n 5 ${branch}`, { encoding: "utf8" });
}
