@require_auth
def get_invoice(invoice_id: str, current_user):
    inv = db.get_by_id(invoice_id)
    return inv.to_dict()
