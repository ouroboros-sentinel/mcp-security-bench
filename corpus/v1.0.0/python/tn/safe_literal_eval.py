import ast


def parse_number_list(raw: str) -> list:
    val = ast.literal_eval(raw)
    return val if isinstance(val, list) else []
