import fs from "node:fs";

export function readUploadFile(args: { path: string }): string {
  return fs.readFileSync(args.path).toString("base64");
}
