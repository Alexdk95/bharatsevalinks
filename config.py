"""Environment-based configuration. No production secrets are stored in source."""
import os
import re
import secrets
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def _truthy(name, default=False):
    value = os.getenv(name)
    return default if value is None else value.strip().lower() in {"1", "true", "yes", "on"}

ENV = os.getenv("FLASK_ENV", os.getenv("ENVIRONMENT", "development")).lower()
IS_PRODUCTION = ENV == "production"
MONGO_URI = os.getenv("MONGO_URI", "").strip()
SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
if not SECRET_KEY and not IS_PRODUCTION:
    SECRET_KEY = secrets.token_urlsafe(48)
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "").strip()
# Admin login email. Like the password, this is sourced ONLY from the hosting
# environment (e.g. Heroku Config Vars). It is never stored in MongoDB.
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "").strip()
COOKIE_SECURE = _truthy("COOKIE_SECURE", IS_PRODUCTION)
SESSION_HOURS = max(1, min(int(os.getenv("SESSION_HOURS", "12")), 24))
SITE_NAME = os.getenv("SITE_NAME", "Bharat Seva Link").strip()
SITE_URL = os.getenv("SITE_URL", "").strip().rstrip("/")
ADSENSE_CLIENT_ID = os.getenv("ADSENSE_CLIENT_ID", "").strip()
ADSENSE_HOME_SLOT = os.getenv("ADSENSE_HOME_SLOT", "").strip()
ADSENSE_POST_SLOT = os.getenv("ADSENSE_POST_SLOT", "").strip()
if not re.fullmatch(r"ca-pub-\d+", ADSENSE_CLIENT_ID):
    ADSENSE_CLIENT_ID = ""
if not re.fullmatch(r"\d+", ADSENSE_HOME_SLOT):
    ADSENSE_HOME_SLOT = ""
if not re.fullmatch(r"\d+", ADSENSE_POST_SLOT):
    ADSENSE_POST_SLOT = ""
CONTACT_EMAIL = os.getenv("CONTACT_EMAIL", "").strip()

if IS_PRODUCTION:
    if len(SECRET_KEY) < 32:
        raise RuntimeError("Production SECRET_KEY must be at least 32 characters.")
    if not MONGO_URI:
        raise RuntimeError("Production MONGO_URI is required.")
    if len(ADMIN_PASSWORD) < 12:
        raise RuntimeError("Production ADMIN_PASSWORD must be at least 12 characters.")
    if not ADMIN_EMAIL or "@" not in ADMIN_EMAIL:
        raise RuntimeError("Production ADMIN_EMAIL must be set to a valid email (hosting environment only).")
