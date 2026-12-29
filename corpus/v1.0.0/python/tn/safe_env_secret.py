import os


def get_api_key() -> str:
    return os.environ.get("OUROBOROS_API_KEY", "")
