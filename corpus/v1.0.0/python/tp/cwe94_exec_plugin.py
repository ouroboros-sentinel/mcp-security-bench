def run_dynamic_snippet(script: str) -> dict:
    ns: dict = {}
    exec(script, ns)
    return {"keys": list(ns.keys())}
