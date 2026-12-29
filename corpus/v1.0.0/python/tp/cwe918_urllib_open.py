import urllib.request


def download_feed(target_url: str) -> str:
    with urllib.request.urlopen(target_url, timeout=10) as resp:
        return resp.read().decode("utf-8", errors="ignore")
