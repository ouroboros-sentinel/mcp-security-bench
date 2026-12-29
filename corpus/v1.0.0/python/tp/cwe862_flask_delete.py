@app.delete("/api/v1/users/<user_id>")
def delete_user(user_id: str):
    db.delete_user(user_id)
    return {"deleted": user_id}
