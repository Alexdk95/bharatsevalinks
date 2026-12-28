"""Input validators shared by public forms and content management."""
import re

def is_valid_email(value):
    value = str(value or "").strip()
    return bool(re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", value))

def is_http_url(value):
    value = str(value or "")
    return value.startswith("https://") or value.startswith("http://")
