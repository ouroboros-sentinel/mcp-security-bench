def find_user(cursor, email: str) -> list:
    cursor.execute("SELECT id, name FROM users WHERE email = ?", (email,))
    return cursor.fetchall()
