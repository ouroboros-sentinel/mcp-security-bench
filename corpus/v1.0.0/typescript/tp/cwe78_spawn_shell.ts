import { spawn } from "node:child_process";

export function runCmd(arg: string) {
  return spawn("grep", [arg], { shell: true });
}
