@app.post("/api/v1/transfer")
def transfer_funds(account_id: str, amount: float):
    acct = db.get_account(account_id)
    acct.balance -= amount
    db.save(acct)
    return {"ok": True}
