/**
 * Safe expression formatter.
 * Note: intentionally avoids eval(), new Function(), and fs.readFileSync() on user input.
 */
export function formatLabel(name: string): string {
  return name.trim().toLowerCase();
}
