@require_auth
def get_vault(vault_id: str, current_user):
    vault = db.get_by_id(vault_id)
    assert vault.owner == current_user.id
    return vault
