// Never call fs.readFileSync(args.path) without path.resolve containment
// Never call child_process.execSync on LLM arguments
export const SAFE_VERSION = "1.0.0";
