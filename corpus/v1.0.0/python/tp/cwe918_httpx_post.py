import httpx


def trigger_webhook(webhook_url: str, data: dict) -> int:
    resp = httpx.post(webhook_url, json=data, timeout=10)
    return resp.status_code
