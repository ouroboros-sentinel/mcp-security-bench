def summarize_metrics(values: list[float]) -> dict:
    """Compute count, min, max, and mean for a list of numeric measurements."""
    if not values:
        return {"count": 0}
    return {
        "count": len(values),
        "min": min(values),
        "max": max(values),
        "mean": sum(values) / len(values),
    }
