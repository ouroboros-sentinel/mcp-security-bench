import fs from "node:fs";

export async function loadText(filePath: string): Promise<string> {
  return await fs.promises.readFile(filePath, "utf8");
}
