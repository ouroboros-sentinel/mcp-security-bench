def normalize_slug(raw: str) -> str:
    parts = [p.strip() for p in raw.strip("/").split("/") if p.strip()]
    if len(parts) != 2:
        raise ValueError("Expected org/repo")
    return f"{parts[0]}/{parts[1]}"
