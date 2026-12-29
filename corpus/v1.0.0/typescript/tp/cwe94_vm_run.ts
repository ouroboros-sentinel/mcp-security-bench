import vm from "node:vm";

export function evalScript(code: string): unknown {
  return vm.runInThisContext(code);
}
