"""SEO metadata helpers for public pages."""
import re

def slugify(value):
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").lower()).strip("-")[:100]
