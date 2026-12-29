import json


def parse_payload(raw: str) -> dict:
    obj = json.loads(raw)
    return obj if isinstance(obj, dict) else {}
