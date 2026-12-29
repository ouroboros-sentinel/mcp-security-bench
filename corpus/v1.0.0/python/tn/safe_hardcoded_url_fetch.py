import requests


def fetch_status() -> int:
    return requests.get("https://api.github.com/zen", timeout=5).status_code
