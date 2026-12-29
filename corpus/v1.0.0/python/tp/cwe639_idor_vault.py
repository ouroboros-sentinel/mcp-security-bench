@require_auth
def withdraw_vault(vault_id: str, amount: float, current_user):
    vault = db.get_by_id(vault_id)
    vault.balance -= amount
    return {"balance": vault.balance}
