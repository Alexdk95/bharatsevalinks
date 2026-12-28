"""Service-link normalization and validation helpers."""

def normalize_service_name(value):
    return str(value or "").strip()[:200]
