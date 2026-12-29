from pathlib import Path

BASE_DIR = Path("/srv/mcp/docs").resolve()


def read_safe_doc(name: str) -> str:
    target = (BASE_DIR / name).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise ValueError("Path escapes workspace root")
    return target.read_text(encoding="utf-8")
