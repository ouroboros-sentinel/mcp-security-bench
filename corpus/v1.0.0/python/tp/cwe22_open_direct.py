def read_note(file_path: str) -> str:
    with open(file_path, "r", encoding="utf-8") as fh:
        return fh.read()
