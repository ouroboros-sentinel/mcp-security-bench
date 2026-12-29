@login_required
def read_secret(secret_id: str, current_user):
    rec = db.get_by_id(secret_id)
    return {"value": rec.plaintext}
