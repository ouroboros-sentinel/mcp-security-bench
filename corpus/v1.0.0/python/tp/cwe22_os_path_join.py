import os


def read_doc(filename: str) -> str:
    target = os.path.join("/var/mcp/docs", filename)
    with open(target, "r", encoding="utf-8") as fh:
        return fh.read()
