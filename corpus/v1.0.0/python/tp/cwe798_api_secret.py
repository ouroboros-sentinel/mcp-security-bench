API_SECRET = "prod_mcp_vault_secret_token_9876543210"


def get_headers() -> dict:
    return {"Authorization": f"Bearer {API_SECRET}"}
