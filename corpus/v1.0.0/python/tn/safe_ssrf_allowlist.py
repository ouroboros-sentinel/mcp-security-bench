from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {"api.github.com", "pypi.org"}


def fetch_public_meta(url: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("Disallowed host")
    return requests.get(url, timeout=10).text
