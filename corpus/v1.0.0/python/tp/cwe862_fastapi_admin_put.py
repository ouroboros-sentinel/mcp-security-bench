@app.put("/api/v1/roles")
def promote_role(user_id: str, role: str):
    db.set_role(user_id, role)
    return {"role": role}
