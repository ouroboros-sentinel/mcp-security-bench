import yaml


def parse_config(raw: str) -> dict:
    data = yaml.safe_load(raw)
    return data if isinstance(data, dict) else {}
