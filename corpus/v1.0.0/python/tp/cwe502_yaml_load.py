import yaml


def parse_workflow_yaml(raw_yaml: str) -> dict:
    data = yaml.load(raw_yaml, Loader=yaml.FullLoader)
    return data if isinstance(data, dict) else {}
