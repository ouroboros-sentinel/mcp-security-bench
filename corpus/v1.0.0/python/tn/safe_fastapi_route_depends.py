@app.post("/api/v1/notes")
def add_note(body: str, user=Depends(get_current_user)):
    return {"author": user.id, "body": body}
