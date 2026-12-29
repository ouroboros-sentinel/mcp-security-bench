def list_orders(cursor, status: str) -> list:
    q = "SELECT * FROM orders WHERE status = '" + status + "'"
    cursor.execute(q)
    return cursor.fetchall()
