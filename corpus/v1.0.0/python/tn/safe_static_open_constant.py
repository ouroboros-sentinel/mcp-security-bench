def read_version() -> str:
    with open("VERSION.txt", "r", encoding="utf-8") as fh:
        return fh.read().strip()
