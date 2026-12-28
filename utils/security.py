"""Additional common security helpers."""
import secrets

def random_token(length=32):
    return secrets.token_urlsafe(max(16, int(length)))
