export function validateBranchName(branch: string): string {
  if (!/^[a-zA-Z0-9._/-]{1,80}$/.test(branch)) {
    throw new Error("Invalid branch name");
  }
  return branch;
}
