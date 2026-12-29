DB_PASSWORD = "ProdVaultSuperSecretPassword2026!"


def connect_dsn() -> str:
    return f"postgresql://admin:{DB_PASSWORD}@db.internal:5432/prod"
