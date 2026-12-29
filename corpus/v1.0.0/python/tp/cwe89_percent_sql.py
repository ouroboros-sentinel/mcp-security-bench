def get_invoice(cursor, inv_id: str) -> list:
    cursor.execute("SELECT * FROM invoices WHERE id = '%s'" % inv_id)
    return cursor.fetchall()
