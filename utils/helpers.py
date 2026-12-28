"""Small helpers used by templates and content modules."""
from datetime import datetime, timezone

def utc_iso():
    return datetime.now(timezone.utc).isoformat()
