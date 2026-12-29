import fs from "node:fs";

export function writeArtifact(args: { destPath: string; content: string }): void {
  fs.writeFileSync(args.destPath, args.content, "utf8");
}
