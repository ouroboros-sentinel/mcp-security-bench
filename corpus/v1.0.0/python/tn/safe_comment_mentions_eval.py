# Security note: never use eval() or subprocess.run(..., shell=True) in MCP tools.


def add_safe(a: int, b: int) -> int:
    return a + b
