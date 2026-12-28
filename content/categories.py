"""Category helpers used by the portal and content admin."""

def normalize_category(value):
    return str(value or "").strip()[:80]
