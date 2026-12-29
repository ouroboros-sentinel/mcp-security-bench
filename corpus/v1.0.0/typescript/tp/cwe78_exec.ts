import { exec } from "node:child_process";

export function runLs(dir: string, cb: (out: string) => void) {
  exec(`ls -la ${dir}`, (_err, stdout) => cb(stdout));
}
