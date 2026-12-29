def find_customer(cursor, email: str) -> list:
    cursor.execute(f"SELECT id, tier FROM customers WHERE email = '{email}'")
    return cursor.fetchall()
