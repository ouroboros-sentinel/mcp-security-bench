import hashlib
import json


def hash_tools(tools: list[dict]) -> str:
    canon = json.dumps(tools, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()
