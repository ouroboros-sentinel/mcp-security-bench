def save_report(dest_path: str, body: str) -> int:
    with open(dest_path, "w", encoding="utf-8") as fh:
        return fh.write(body)
