"""Reusable admin session and CSRF checks for admin APIs."""
from flask import request, session
import hmac

def is_admin():
    return bool(session.get("admin"))

def csrf_valid():
    token = request.headers.get("X-CSRF-Token", "")
    saved = str(session.get("csrf", ""))
    return bool(token and saved and hmac.compare_digest(token, saved))
