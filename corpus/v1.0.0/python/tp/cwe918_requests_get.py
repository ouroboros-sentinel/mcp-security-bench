import requests


def fetch_page(url: str) -> str:
    resp = requests.get(url, timeout=10)
    return resp.text
