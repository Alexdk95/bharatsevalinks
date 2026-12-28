"""
भारत सेवा पोर्टल (Bharat Seva Portal) — Complete Master
MongoDB + Enterprise Security (No IP Whitelist / No Bypass)
Environment configuration: MONGO_URI, SECRET_KEY, ADMIN_EMAIL, ADMIN_PASSWORD (admin credentials come ONLY from hosting env vars; never stored in MongoDB)
"""
from flask import Flask, render_template, jsonify, request, session, redirect, url_for, abort, make_response
from functools import wraps
import os, secrets, hashlib, hmac, re, ipaddress, time, json, copy, datetime as _dt
from datetime import datetime, timedelta
from urllib.parse import urlparse

from werkzeug.middleware.proxy_fix import ProxyFix

from pymongo import MongoClient
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError
from utils.database import ensure_public_indexes
from utils.logging_config import configure_logging
configure_logging()
from content.posts import posts_bp
from content.pages import pages_bp
from admin.routes import admin_bp

# ================================================================
# CONFIG
# ================================================================
from config import MONGO_URI, SECRET_KEY, ADMIN_PASSWORD, ADMIN_EMAIL, COOKIE_SECURE, SESSION_HOURS, SITE_URL, SITE_NAME, ADSENSE_CLIENT_ID, ADSENSE_HOME_SLOT, ADSENSE_POST_SLOT, CONTACT_EMAIL

PBKDF2_ITERATIONS = 600_000
MAX_ATTEMPTS = 10
LOCKOUT_MINUTES = 15

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is required. Set a long random value in your hosting environment.")

# ================================================================
# DB
# ================================================================
_client = None
_db = None
CATS_COL = None
STATS_COL = None
SETTINGS_COL = None
BLOCKED_COL = None
LOGIN_ATTEMPTS_COL = None
AUDIT_COL = None
_mongo_status = {"connected": False, "error": None, "last_check": None}


def get_db():
    global _client, _db, CATS_COL, STATS_COL, SETTINGS_COL, BLOCKED_COL, LOGIN_ATTEMPTS_COL, AUDIT_COL, _mongo_status
    if _db is not None:
        return _db
    try:
        if not MONGO_URI:
            _mongo_status = {"connected": False, "error": "MONGO_URI environment variable is not configured", "last_check": datetime.utcnow().isoformat()}
            return None
        # Avoid repeated slow connection attempts when MongoDB is temporarily offline.
        if _mongo_status.get("last_check") and not _mongo_status.get("connected"):
            try:
                checked = datetime.fromisoformat(_mongo_status["last_check"])
                if (datetime.utcnow() - checked).total_seconds() < 30:
                    return None
            except Exception:
                pass
        _client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2500, connectTimeoutMS=2500)
        _client.admin.command('ping')
        _db = _client.get_database("bharatseva")
        CATS_COL           = _db.categories
        STATS_COL          = _db.stats
        SETTINGS_COL       = _db.settings
        BLOCKED_COL        = _db.blocked_ips
        LOGIN_ATTEMPTS_COL = _db.login_attempts
        AUDIT_COL          = _db.audit_logs
        ensure_public_indexes(_db)
        _mongo_status = {"connected": True, "error": None, "last_check": datetime.utcnow().isoformat()}
        print("✅ MongoDB connected")
        return _db
    except Exception as e:
        _mongo_status = {"connected": False, "error": str(e), "last_check": datetime.utcnow().isoformat()}
        print(f"❌ MongoDB connection failed: {e}")
        _db = None
        try:
            if _client is not None:
                _client.close()
        except Exception:
            pass
        return None


def mongo_health():
    global _db, _mongo_status
    try:
        if _client is None:
            get_db()
        if _client is not None:
            _client.admin.command('ping')
            _mongo_status = {"connected": True, "error": None, "last_check": datetime.utcnow().isoformat()}
            return True
    except Exception as e:
        _mongo_status = {"connected": False, "error": str(e), "last_check": datetime.utcnow().isoformat()}
        _db = None
        return False
    return _mongo_status["connected"]


# ================================================================
# SECURITY HELPERS
# ================================================================
BAD_BOTS = [
    'sqlmap','nikto','nmap','masscan','acunetix','nessus','openvas',
    'w3af','hydra','dirbuster','gobuster','wfuzz','burpsuite','metasploit',
    'zgrab','nuclei','dirb','httrack','wpscan','joomscan'
]

SQLI_RE = re.compile(
    r"(\b(union|select|insert|update|delete|drop|create|alter|exec|execute|truncate|grant|revoke)\b\s+.*\b(from|into|where|table|database|user)\b)"
    r"|(--[^\r\n]*$)|(;\s*drop\s)|(/\*.*?\*/)|(\bxp_\w+)|(\bsp_\w+)",
    re.IGNORECASE | re.MULTILINE
)
XSS_RE = re.compile(
    r"(<\s*script|<\s*iframe|<\s*object|<\s*embed|<\s*svg|javascript\s*:|onerror\s*=|onload\s*=|onclick\s*=)",
    re.IGNORECASE
)

BLOCKED_NETS = [
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
    ipaddress.ip_network('0.0.0.0/8'),
    ipaddress.ip_network('100.64.0.0/10'),
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
]


def get_client_ip():
    xff = request.headers.get('X-Forwarded-For')
    if xff:
        return xff.split(',')[0].strip()
    xri = request.headers.get('X-Real-IP')
    if xri:
        return xri.strip()
    return request.remote_addr or '0.0.0.0'


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    salt_b = salt.encode() if isinstance(salt, str) else salt
    pw_b   = password.encode() if isinstance(password, str) else password
    dk = hashlib.pbkdf2_hmac('sha256', pw_b, salt_b, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt_b.decode()}${dk.hex()}"


def verify_password(password, stored):
    if not stored: return False
    if not stored.startswith('pbkdf2_sha256$'):
        try:
            return hmac.compare_digest(str(password), str(stored))
        except Exception:
            return False
    try:
        _, iters, salt, hash_hex = stored.split('$', 3)
        dk = hashlib.pbkdf2_hmac('sha256', password.encode(), salt.encode(), int(iters))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def sanitize_input(val, max_len=2000):
    if not isinstance(val, str): return val
    val = val[:max_len]
    val = re.sub(r'<[^>]*>', '', val)
    return val.strip()


def has_injection(val):
    if not isinstance(val, str): return False
    return bool(SQLI_RE.search(val) or XSS_RE.search(val))


def is_safe_url(url):
    if not url: return True
    if url.startswith('tel:') or url.startswith('mailto:'): return True
    try:
        p = urlparse(url)
        if p.scheme and p.scheme not in ('http','https'): return False
        host = (p.hostname or '').lower()
        if not host: return not p.scheme
        if host in ('localhost','metadata.google.internal','169.254.169.254'): return False
        try:
            ip = ipaddress.ip_address(host)
            for net in BLOCKED_NETS:
                if ip in net: return False
        except ValueError:
            pass
        return True
    except Exception:
        return False


def is_blocked(ip):
    if BLOCKED_COL is None: return False
    return BLOCKED_COL.find_one({"ip": ip}) is not None


def block_ip(ip, reason="Auto-blocked"):
    if BLOCKED_COL is None: return
    BLOCKED_COL.update_one(
        {"ip": ip},
        {"$set": {"ip": ip, "reason": reason, "blocked_at": datetime.utcnow().isoformat()}},
        upsert=True
    )


def is_locked_out(ip):
    if LOGIN_ATTEMPTS_COL is None: return False
    doc = LOGIN_ATTEMPTS_COL.find_one({"ip": ip})
    if not doc: return False
    lu = doc.get("locked_until")
    if not lu: return False
    try: return datetime.utcnow() < datetime.fromisoformat(lu)
    except Exception: return False


def lockout_remaining(ip):
    if LOGIN_ATTEMPTS_COL is None: return 0
    doc = LOGIN_ATTEMPTS_COL.find_one({"ip": ip})
    if not doc: return 0
    lu = doc.get("locked_until")
    if not lu: return 0
    try:
        d = datetime.fromisoformat(lu) - datetime.utcnow()
        return max(0, int(d.total_seconds()))
    except Exception:
        return 0


def record_failed_login(ip):
    if LOGIN_ATTEMPTS_COL is None: return
    now = datetime.utcnow()
    doc = LOGIN_ATTEMPTS_COL.find_one({"ip": ip})
    attempts = (doc.get("attempts", 0) if doc else 0) + 1
    upd = {"ip": ip, "attempts": attempts, "last_attempt": now.isoformat()}
    if attempts >= MAX_ATTEMPTS:
        upd["locked_until"] = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
    LOGIN_ATTEMPTS_COL.update_one({"ip": ip}, {"$set": upd}, upsert=True)


def clear_failed_login(ip):
    if LOGIN_ATTEMPTS_COL is None: return
    LOGIN_ATTEMPTS_COL.delete_one({"ip": ip})


def audit_log(action, target="", details="", ip=None):
    if AUDIT_COL is None: return
    if ip is None:
        try: ip = get_client_ip()
        except Exception: ip = "unknown"
    try:
        ua = (request.headers.get('User-Agent') or '')[:200]
    except Exception:
        ua = ''
    try:
        AUDIT_COL.insert_one({
            "ts": datetime.utcnow().isoformat(),
            "ip": ip, "action": action,
            "target": target[:200] if target else "",
            "details": details[:500] if details else "",
            "user_agent": ua
        })
    except Exception as e:
        print(f"❌ audit_log error: {e}")


def list_audit(limit=30):
    if AUDIT_COL is None: return []
    return list(AUDIT_COL.find({}, {"_id": 0}).sort("ts", -1).limit(limit))


def get_admin_password_hash():
    # 🔐 Admin password is sourced ONLY from the hosting environment variable
    # ADMIN_PASSWORD (e.g. Heroku Config Vars). It is NEVER read from or
    # written to MongoDB, so no admin credential is ever persisted in the DB.
    if ADMIN_PASSWORD:
        return hash_password(ADMIN_PASSWORD)
    return None


def get_admin_email():
    # 🔐 Admin email is sourced ONLY from the hosting environment variable
    # ADMIN_EMAIL (e.g. Heroku Config Vars). Not stored in MongoDB.
    return ADMIN_EMAIL


def set_admin_password(new_pw):
    # Admin credentials are managed exclusively via hosting environment variables
    # (ADMIN_EMAIL / ADMIN_PASSWORD). They are intentionally NOT written to
    # MongoDB. This helper is kept for API compatibility but no longer persists
    # anything to the database.
    return False


def get_csrf():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(32)
    return session['csrf']


# ================================================================
# FLASK APP
# ================================================================
app = Flask(__name__)
app.secret_key = SECRET_KEY
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024
app.config['SESSION_REFRESH_EACH_REQUEST'] = True
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=SESSION_HOURS)
app.config['SESSION_COOKIE_HTTPONLY']   = True
app.config['SESSION_COOKIE_SAMESITE']   = 'Lax'
app.config['SESSION_COOKIE_SECURE']     = COOKIE_SECURE
app.config['BSL_DB_GETTER'] = get_db
app.config['BSL_SITE_URL'] = SITE_URL
app.config['BSL_SITE_NAME'] = SITE_NAME
app.config['BSL_ADSENSE_CLIENT_ID'] = ADSENSE_CLIENT_ID
app.config['BSL_AUDIT_LOGGER'] = audit_log
app.register_blueprint(posts_bp)
app.register_blueprint(pages_bp)
app.register_blueprint(admin_bp)

@app.context_processor
def public_template_context():
    base = SITE_URL or request.url_root.rstrip('/')
    canonical = base + request.path
    if request.path == '/posts':
        try:
            page_number = int(request.args.get('page', '1'))
            if page_number > 1:
                canonical += '?page=' + str(page_number)
        except (ValueError, TypeError):
            pass
    return {'current_year': datetime.utcnow().year, 'site_url': SITE_URL, 'canonical_url': canonical, 'contact_email': CONTACT_EMAIL, 'adsense_client_id': ADSENSE_CLIENT_ID, 'adsense_home_slot': ADSENSE_HOME_SLOT, 'adsense_post_slot': ADSENSE_POST_SLOT}

@app.errorhandler(404)
def page_not_found(_error):
    return render_template('404.html'), 404

@app.errorhandler(500)
def internal_error(_error):
    app.logger.exception('Unhandled server error')
    return render_template('500.html'), 500

# ================================================================
# DEFAULT DATA
# ================================================================
DEFAULT_DATA = [
{"id":"sos","icon":"🚨","color":"red","title":"आपातकालीन हेल्पलाइन","sub":"Emergency Helpline","site":"tel:112","items":[
["📞 राष्ट्रीय आपातकाल (National Emergency) 112","tel:112"],
["👮 पुलिस (Police) 100","tel:100"],
["🚒 फायर ब्रिगेड (Fire Brigade) 101","tel:101"],
["🚑 एम्बुलेंस (Ambulance) 108","tel:108"],
["🤰 मातृत्व एम्बुलेंस (Maternity) 102","tel:102"],
["👩 महिला हेल्पलाइन (Women) 1091","tel:1091"],
["👶 चाइल्ड हेल्पलाइन (Child) 1098","tel:1098"],
["🧓 वरिष्ठ नागरिक (Senior Citizen) 1551","tel:18001801551"],
["💻 साइबर क्राइम (Cyber Crime) 1930","tel:1930"],
["🌾 किसान कॉल सेंटर (Farmer Call Center)","tel:18001803456"],
["🏥 स्वास्थ्य हेल्पलाइन (Health) 104","tel:104"],
["🏛️ बिहार हेल्पलाइन (Bihar Helpline)","tel:18003456789"],
["🚆 रेलवे हेल्पलाइन (Railway) 139","tel:139"],
["📞 वोटर हेल्पलाइन (Voter) 1950","tel:1950"]
]},
{"id":"national","icon":"🇮🇳","color":"blue","title":"अखिल भारतीय सेवाएँ","sub":"All India Services","site":"https://www.india.gov.in","items":[
["🇮🇳 राष्ट्रीय पोर्टल (National Portal)","https://www.india.gov.in"],
["🌐 राष्ट्रीय सेवा पोर्टल (NGSP)","https://services.india.gov.in"],
["📋 सरकारी वेबसाइट डायरेक्टरी (IGOD)","https://igod.gov.in"],
["🗳️ MyGov","https://www.mygov.in"],
["📢 CPGRAMS शिकायत (Grievance)","https://pgportal.gov.in"],
["📜 RTI पोर्टल (Right to Information)","https://rti.gov.in"],
["📰 PIB समाचार (News)","https://www.pib.gov.in"],
["🏛️ भारतीय संसद (Parliament)","https://sansad.in"],
["🗳️ मतदाता सेवा (NVSP Voter Services)","https://www.nvsp.in"],
["🆔 UIDAI आधार (Aadhaar)","https://uidai.gov.in"],
["💰 आयकर ई-फाइलिंग (Income Tax)","https://www.incometax.gov.in"],
["💳 GST पोर्टल","https://www.gst.gov.in"],
["🏦 EPFO (Provident Fund)","https://www.epfindia.gov.in"],
["💼 National Career Service","https://www.ncs.gov.in"],
["🎓 National Scholarship","https://scholarships.gov.in"],
["🌾 PM-Kisan","https://pmkisan.gov.in"],
["🏥 आयुष्मान भारत (Ayushman Bharat)","https://pmjay.gov.in"],
["📁 DigiLocker","https://www.digilocker.gov.in"],
["🏛️ e-District","https://edistrict.gov.in"],
["📄 eOffice","https://eoffice.gov.in"],
["🛒 GeM (सरकारी खरीद)","https://gem.gov.in"],
["💵 PFMS","https://pfms.nic.in"],
["💳 Bharat Kosh","https://bharatkosh.gov.in"]
]},
{"id":"serviceplus","icon":"⭐","color":"green","title":"ServicePlus बिहार","sub":"RTPS ऑनलाइन सेवाएँ","site":"https://serviceonline.bihar.gov.in","items":[
["📜 जाति प्रमाण पत्र (Caste Certificate)","https://serviceonline.bihar.gov.in"],
["💰 आय प्रमाण पत्र (Income Certificate)","https://serviceonline.bihar.gov.in"],
["🏠 निवास प्रमाण पत्र (Residence Certificate)","https://serviceonline.bihar.gov.in"],
["👶 जन्म प्रमाण पत्र (Birth Certificate)","https://serviceonline.bihar.gov.in"],
["⚰️ मृत्यु प्रमाण पत्र (Death Certificate)","https://serviceonline.bihar.gov.in"],
["💍 विवाह प्रमाण पत्र (Marriage Certificate)","https://serviceonline.bihar.gov.in"],
["📋 चरित्र प्रमाण पत्र (Character Certificate)","https://serviceonline.bihar.gov.in"],
["📄 EWS प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["📄 OBC NCL प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["♿ दिव्यांग प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["🍚 राशन कार्ड (Ration Card)","https://serviceonline.bihar.gov.in"],
["💰 eLabharthi पेंशन","https://serviceonline.bihar.gov.in"],
["👴 वृद्धावस्था पेंशन","https://serviceonline.bihar.gov.in"],
["👩 विधवा पेंशन","https://serviceonline.bihar.gov.in"],
["♿ दिव्यांग पेंशन","https://serviceonline.bihar.gov.in"],
["👮 पुलिस सत्यापन","https://serviceonline.bihar.gov.in"],
["⚒️ श्रम दुर्घटना मुआवजा","https://serviceonline.bihar.gov.in"],
["🔍 आवेदन ट्रैक","https://serviceonline.bihar.gov.in"]
]},
{"id":"google","icon":"🌐","color":"blue","title":"Google सेवाएँ","sub":"Google Services","site":"https://www.google.com","items":[
["🔍 Google Search","https://www.google.com"],
["🤖 Gemini AI","https://gemini.google.com"],
["📷 Google Lens","https://lens.google.com"],
["🎤 Google Assistant","https://assistant.google.com"],
["📧 Gmail","https://mail.google.com"],
["📹 Google Meet","https://meet.google.com"],
["💬 Google Chat","https://chat.google.com"],
["👥 Google Contacts","https://contacts.google.com"],
["📁 Google Drive","https://drive.google.com"],
["📄 Google Docs","https://docs.google.com"],
["📊 Google Sheets","https://sheets.google.com"],
["📽️ Google Slides","https://slides.google.com"],
["📅 Google Calendar","https://calendar.google.com"],
["📝 Google Keep","https://keep.google.com"],
["✅ Google Tasks","https://tasks.google.com"],
["🌐 Google Sites","https://sites.google.com"],
["📋 Google Forms","https://forms.google.com"],
["📸 Google Photos","https://photos.google.com"],
["🗺️ Google Maps","https://maps.google.com"],
["🌍 Google Earth","https://earth.google.com"],
["▶️ YouTube","https://www.youtube.com"],
["🎵 YouTube Music","https://music.youtube.com"],
["📰 Google News","https://news.google.com"],
["📚 Google Books","https://books.google.com"],
["🎓 Google Scholar","https://scholar.google.com"],
["🌐 Google Translate","https://translate.google.com"],
["📱 Google Play Store","https://play.google.com"],
["💳 Google Pay","https://pay.google.com"],
["☁️ Google One","https://one.google.com"],
["🛍️ Google Store","https://store.google.com"],
["☁️ Google Cloud","https://cloud.google.com"],
["💻 Google Colab","https://colab.research.google.com"],
["📢 Google Ads","https://ads.google.com"],
["📊 Google Analytics","https://analytics.google.com"],
["💰 Google AdSense","https://adsense.google.com"],
["✍️ Blogger","https://blogger.com"],
["🎓 Google Classroom","https://classroom.google.com"],
["📞 Google Voice","https://voice.google.com"],
["💼 Google Workspace","https://workspace.google.com"]
]},
{"id":"ai","icon":"🤖","color":"violet","title":"AI टूल्स","sub":"Artificial Intelligence Tools","site":"https://chat.openai.com","items":[
["💬 ChatGPT","https://chat.openai.com"],
["🧠 Claude AI","https://claude.ai"],
["✨ Google Gemini","https://gemini.google.com"],
["🔍 Perplexity AI","https://www.perplexity.ai"],
["🤖 Microsoft Copilot","https://copilot.microsoft.com"],
["👥 Meta AI","https://www.meta.ai"],
["🚀 Grok (xAI)","https://grok.com"],
["🐋 DeepSeek","https://chat.deepseek.com"],
["🎨 Midjourney","https://www.midjourney.com"],
["🎭 DALL·E","https://openai.com/dall-e-3"],
["🖼️ Stable Diffusion","https://stability.ai"],
["🖌️ Leonardo AI","https://leonardo.ai"],
["🎬 Runway ML","https://runwayml.com"],
["🎙️ ElevenLabs","https://elevenlabs.io"],
["🎵 Suno AI","https://suno.com"],
["🎥 Sora","https://openai.com/sora"],
["📝 Notion AI","https://www.notion.so/product/ai"],
["🤗 Hugging Face","https://huggingface.co"],
["📊 Kaggle","https://www.kaggle.com"],
["💻 GitHub Copilot","https://github.com/features/copilot"]
]},
{"id":"cyber","icon":"🛡️","color":"emerald","title":"साइबर सुरक्षा टूल्स","sub":"Cyber Security Tools","site":"https://www.cert-in.org.in","items":[
["🛡️ CERT-In","https://www.cert-in.org.in"],
["💻 साइबर क्राइम पोर्टल","https://cybercrime.gov.in"],
["🧹 साइबर स्वच्छता केंद्र","https://www.csk.gov.in"],
["🔒 Stay Safe Online","https://staysafeonline.in"],
["🏛️ I4C","https://i4c.mha.gov.in"],
["🦠 VirusTotal","https://www.virustotal.com"],
["🔓 Have I Been Pwned","https://haveibeenpwned.com"],
["🔐 SSL Labs Test","https://www.ssllabs.com/ssltest/"],
["🌐 Shodan","https://www.shodan.io"],
["📖 OWASP","https://owasp.org"],
["🎯 TryHackMe","https://tryhackme.com"],
["📦 Hack The Box","https://www.hackthebox.com"],
["🐉 Kali Linux","https://www.kali.org"],
["🦈 Wireshark","https://www.wireshark.org"],
["🔑 Bitwarden","https://bitwarden.com"],
["🔐 1Password","https://1password.com"],
["📱 Authy (2FA)","https://authy.com"],
["🔒 Google Authenticator","https://support.google.com/accounts/answer/1066447"],
["🛡️ Norton Antivirus","https://us.norton.com"],
["🛡️ Kaspersky","https://www.kaspersky.com"],
["🛡️ Quick Heal","https://www.quickheal.com"],
["🛡️ Avast","https://www.avast.com"]
]},
{"id":"shikayat","icon":"📢","color":"rose","title":"शिकायत पोर्टल","sub":"Complaint & Grievance","site":"https://pgportal.gov.in","items":[
["📢 CPGRAMS","https://pgportal.gov.in"],
["📢 बिहार शिकायत पोर्टल","https://connect.bihar.gov.in"],
["📜 RTI Online","https://rtionline.gov.in"],
["💻 साइबर क्राइम शिकायत","https://cybercrime.gov.in"],
["🛒 उपभोक्ता हेल्पलाइन","https://consumerhelpline.gov.in"],
["⚖️ e-Daakhil","https://edaakhil.nic.in"],
["🏦 RBI Ombudsman","https://cms.rbi.org.in"],
["🛡️ IRDAI","https://igms.irda.gov.in"],
["📈 SEBI SCORES","https://scores.sebi.gov.in"],
["💼 PFRDA","https://www.pfrda.org.in"],
["📡 TRAI","https://www.trai.gov.in"],
["⚡ बिजली Ombudsman","https://sbpdb.co.in"],
["👩 राष्ट्रीय महिला आयोग","https://ncwapps.nic.in"],
["⚖️ NHRC","https://nhrc.nic.in"],
["🕵️ बिहार ACB","https://acb.bihar.gov.in"],
["🏛️ CVC","https://cvc.gov.in"],
["📋 CIC","https://cic.gov.in"],
["🍽️ FSSAI","https://foscos.fssai.gov.in"],
["🚆 RailMadad","https://railmadad.indianrailways.gov.in"]
]},
{"id":"railway","icon":"🚂","color":"blue","title":"रेलवे सेवाएँ","sub":"Railway Services","site":"https://indianrailways.gov.in","items":[
["🚂 IRCTC","https://www.irctc.co.in"],
["📋 RailMadad","https://railmadad.indianrailways.gov.in"],
["🚆 भारतीय रेल","https://indianrailways.gov.in"],
["🎫 PNR स्टेटस","https://www.indianrail.gov.in/enquiry/PNR/PnrEnquiry.html"],
["📍 ट्रेन रनिंग स्टेटस","https://enquiry.indianrail.gov.in"],
["🕐 ट्रेन शेड्यूल","https://www.indianrail.gov.in/enquiry/SCHEDULE/TrainSchedule.html"],
["🎟️ किराया पूछताछ","https://www.indianrail.gov.in/enquiry/FARE/FareEnquiry.html"],
["🪑 सीट उपलब्धता","https://www.indianrail.gov.in/enquiry/SEAT/SeatAvailability.html"],
["🚉 स्टेशन जानकारी","https://enquiry.indianrail.gov.in"]
]},
{"id":"parivahan","icon":"🚗","color":"amber","title":"वाहन एवं परिवहन","sub":"Vehicle & Transport","site":"https://parivahan.gov.in","items":[
["🚗 Parivahan","https://parivahan.gov.in"],
["📝 Sarathi (DL)","https://sarathi.parivahan.gov.in"],
["🚙 Vahan (RC)","https://vahan.parivahan.gov.in"],
["⚠️ e-Challan","https://echallan.parivahan.gov.in"],
["🅿️ FASTag","https://www.npci.org.in"],
["⛽ PUC प्रमाण पत्र","https://parivahan.gov.in"],
["📱 mParivahan ऐप","https://play.google.com/store/apps/details?id=com.nic.mparivahan"],
["🚦 बिहार ट्रैफिक पुलिस","https://traffic.bihar.gov.in"]
]},
{"id":"voter","icon":"🗳️","color":"indigo","title":"मतदाता सेवाएँ","sub":"Voter Services","site":"https://www.nvsp.in","items":[
["🗳️ NVSP पोर्टल","https://www.nvsp.in"],
["🆕 नया वोटर कार्ड","https://voters.eci.gov.in"],
["📱 e-EPIC डाउनलोड","https://voters.eci.gov.in"],
["✏️ वोटर सुधार","https://www.nvsp.in"],
["📍 मतदाता खोजें","https://electoralsearch.eci.gov.in"],
["📋 ECI मुख्य पोर्टल","https://eci.gov.in"],
["📞 वोटर हेल्पलाइन 1950","tel:1950"]
]},
{"id":"courts","icon":"⚖️","color":"slate","title":"न्यायिक सेवाएँ","sub":"Judicial Services","site":"https://services.ecourts.gov.in","items":[
["⚖️ eCourts","https://services.ecourts.gov.in"],
["📋 केस स्टेटस","https://services.ecourts.gov.in/ecourtindia_v6/"],
["📅 कॉज़ लिस्ट","https://services.ecourts.gov.in"],
["🏛️ सुप्रीम कोर्ट","https://main.sci.gov.in"],
["🏛️ पटना हाई कोर्ट","https://patnahighcourt.gov.in"],
["🏛️ जिला कोर्ट","https://districts.ecourts.gov.in"],
["📜 NALSA","https://nalsa.gov.in"],
["🚔 लोक अदालत","https://nalsa.gov.in/lok-adalat"]
]},
{"id":"health","icon":"🏥","color":"red","title":"स्वास्थ्य सेवाएँ","sub":"Health Services","site":"https://mohfw.gov.in","items":[
["🏥 आयुष्मान कार्ड","https://pmjay.gov.in"],
["🆔 ABHA Health ID","https://abha.abdm.gov.in"],
["💻 eSanjeevani","https://esanjeevani.mohfw.gov.in"],
["💉 CoWIN","https://cowin.gov.in"],
["🏨 e-Hospital ORS","https://ors.gov.in"],
["📊 NHP","https://nhp.gov.in"],
["🧬 ABDM","https://abdm.gov.in"],
["📞 स्वास्थ्य हेल्पलाइन 104","tel:104"]
]},
{"id":"docs","icon":"🆔","color":"indigo","title":"दस्तावेज़ एवं पहचान","sub":"Documents & Identity","site":"https://uidai.gov.in","items":[
["🆔 आधार कार्ड","https://uidai.gov.in"],
["💳 पैन कार्ड (NSDL)","https://www.tin-nsdl.com"],
["💳 पैन कार्ड (UTIITSL)","https://www.utiitsl.com"],
["🗳️ वोटर आईडी","https://voters.eci.gov.in"],
["🍚 राशन कार्ड","https://nfsa.gov.in"],
["🏥 आयुष्मान कार्ड","https://pmjay.gov.in"],
["🆔 ABHA कार्ड","https://abha.abdm.gov.in"],
["👷 ई-श्रम कार्ड","https://eshram.gov.in"],
["🚗 ड्राइविंग लाइसेंस","https://parivahan.gov.in"],
["📘 पासपोर्ट","https://www.passportindia.gov.in"],
["🚙 वाहन RC","https://parivahan.gov.in"],
["🌫️ PUC प्रमाणपत्र","https://parivahan.gov.in"],
["🅿️ FASTag","https://www.npci.org.in"]
]},
{"id":"certs","icon":"📄","color":"teal","title":"प्रमाण पत्र सेवाएँ","sub":"Certificate Services","site":"https://crsorgi.gov.in","items":[
["👶 जन्म प्रमाण पत्र","https://crsorgi.gov.in"],
["⚰️ मृत्यु प्रमाण पत्र","https://crsorgi.gov.in"],
["📜 जाति प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["💰 आय प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["🏠 निवास प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["📋 चरित्र प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["💍 विवाह प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["♿ दिव्यांग प्रमाण पत्र","https://www.swavlambancard.gov.in"],
["📄 EWS प्रमाण पत्र","https://serviceonline.bihar.gov.in"],
["📄 OBC NCL प्रमाण पत्र","https://serviceonline.bihar.gov.in"]
]},
{"id":"schemes","icon":"🏛️","color":"orange","title":"सरकारी योजनाएँ","sub":"Government Schemes","site":"https://www.india.gov.in","items":[
["🌾 PM-Kisan","https://pmkisan.gov.in"],
["🏠 PMAY आवास योजना","https://pmaymis.gov.in"],
["⛽ उज्ज्वला योजना","https://www.pmuy.gov.in"],
["🏥 आयुष्मान भारत","https://pmjay.gov.in"],
["💰 पेंशन योजनाएँ","https://nsap.nic.in"],
["🎓 छात्रवृत्ति योजनाएँ","https://scholarships.gov.in"],
["👩 महिला योजनाएँ","https://wcd.gov.in"],
["🏛️ बिहार सरकार योजनाएँ","https://state.bihar.gov.in"],
["💼 Jan Samarth","https://jansamarth.in"],
["💵 मुद्रा लोन","https://www.mudra.org.in"],
["🚀 Startup India","https://www.startupindia.gov.in"],
["👩 Stand-Up India","https://www.standupmitra.in"]
]},
{"id":"jobs","icon":"💼","color":"violet","title":"नौकरी एवं रोजगार","sub":"Jobs & Employment","site":"https://www.ncs.gov.in","items":[
["💼 National Career Service","https://www.ncs.gov.in"],
["🔍 Naukri.com","https://www.naukri.com"],
["🚂 रेलवे भर्ती","https://indianrailways.gov.in"],
["📝 SSC","https://ssc.nic.in"],
["🏛️ UPSC","https://upsc.gov.in"],
["🏛️ BPSC","https://bpsc.bihar.gov.in"],
["🏛️ BTSC","https://btsc.bihar.gov.in"],
["👮 बिहार पुलिस","https://csbc.bihar.gov.in"],
["🏦 IBPS","https://www.ibps.in"],
["🎓 अप्रेंटिसशिप","https://www.apprenticeshipindia.gov.in"]
]},
{"id":"education","icon":"🎓","color":"sky","title":"शिक्षा","sub":"Education","site":"https://www.education.gov.in","items":[
["🏫 स्कूल प्रवेश","https://www.education.gov.in"],
["🎓 UGC","https://www.ugc.gov.in"],
["⚙️ AICTE","https://aicte-india.org"],
["⭐ NAAC","https://naac.gov.in"],
["🏅 NBA","https://nbaind.org"],
["💰 छात्रवृत्ति","https://scholarships.gov.in"],
["📚 OFSS","https://ofssbihar.in"],
["📖 BSEB","https://biharboardonline.bihar.gov.in"],
["🎓 NSP","https://scholarships.gov.in"],
["🔬 NTA","https://www.nta.ac.in"],
["📝 JEE Main","https://jeemain.nta.nic.in"],
["🩺 NEET","https://neet.nta.nic.in"]
]},
{"id":"exams","icon":"📝","color":"rose","title":"परीक्षा सेवाएँ","sub":"Examination Services","site":"https://ssc.nic.in","items":[
["📝 SSC परीक्षा","https://ssc.nic.in"],
["🏛️ UPSC परीक्षा","https://upsc.gov.in"],
["🏛️ BPSC परीक्षा","https://bpsc.bihar.gov.in"],
["🏛️ BTSC परीक्षा","https://btsc.bihar.gov.in"],
["📊 NTA परीक्षा","https://www.nta.ac.in"],
["🏦 IBPS परीक्षा","https://www.ibps.in"],
["🚂 रेलवे परीक्षा","https://indianrailways.gov.in"],
["📋 रिजल्ट","https://ssc.nic.in"]
]},
{"id":"farmers","icon":"🌾","color":"lime","title":"किसान सेवाएँ","sub":"Farmer Services","site":"https://pmkisan.gov.in","items":[
["🌾 PM-Kisan","https://pmkisan.gov.in"],
["💳 किसान क्रेडिट कार्ड","https://www.nabard.org"],
["📊 DBT Agriculture","https://dbtagriculture.bihar.gov.in"],
["🌱 फसल बीमा","https://pmfby.gov.in"],
["🌾 बीज अनुदान","https://agriculture.bihar.gov.in"],
["🚜 कृषि यंत्र अनुदान","https://agrimachinery.nic.in"],
["📈 eNAM","https://www.enam.gov.in"],
["🌱 मृदा स्वास्थ्य कार्ड","https://soilhealth.dac.gov.in"]
]},
{"id":"land","icon":"🏡","color":"amber","title":"भूमि एवं राजस्व","sub":"Land & Revenue","site":"https://biharbhumi.bihar.gov.in","items":[
["🏡 बिहार भूमि","https://biharbhumi.bihar.gov.in"],
["📋 जमाबंदी","https://biharbhumi.bihar.gov.in"],
["✏️ दाखिल-खारिज","https://biharbhumi.bihar.gov.in"],
["🗺️ भू-नक्शा","https://bhunaksha.bihar.gov.in"],
["📁 भूमि रिकॉर्ड","https://biharbhumi.bihar.gov.in"],
["📝 रजिस्ट्री","https://biharbhumi.bihar.gov.in"],
["📊 BHULEKH","https://bhulekh.gov.in"]
]},
{"id":"banking","icon":"🏦","color":"green","title":"बैंकिंग एवं वित्त","sub":"Banking & Finance","site":"https://pmjdy.gov.in","items":[
["🏦 जन धन योजना","https://pmjdy.gov.in"],
["💳 DBT स्टेटस","https://dbtbharat.gov.in"],
["💸 UPI","https://www.npci.org.in"],
["📱 BHIM","https://www.bhimupi.org.in"],
["🏛️ NPCI","https://www.npci.org.in"],
["💼 EPFO","https://www.epfindia.gov.in"],
["🆔 UAN","https://unifiedportal-mem.epfindia.gov.in"],
["💰 NPS","https://npscra.nsdl.co.in"],
["🛡️ PMJJBY","https://jansuraksha.gov.in"],
["🛡️ PMSBY","https://jansuraksha.gov.in"],
["💰 APY","https://npscra.nsdl.co.in"]
]},
{"id":"digital","icon":"💳","color":"blue","title":"डिजिटल सेवाएँ","sub":"Digital Services","site":"https://www.digilocker.gov.in","items":[
["📁 DigiLocker","https://www.digilocker.gov.in"],
["📱 UMANG ऐप","https://web.umang.gov.in"],
["✍️ eSign","https://esign.digilocker.gov.in"],
["🏢 CSC Services","https://csc.gov.in"],
["🇮🇳 Digital India","https://www.digitalindia.gov.in"]
]},
{"id":"post","icon":"📮","color":"red","title":"डाक सेवाएँ","sub":"India Post Services","site":"https://www.indiapost.gov.in","items":[
["📮 India Post","https://www.indiapost.gov.in"],
["📦 Track Consignment","https://www.indiapost.gov.in/_layouts/15/doiscorp/Track.aspx"],
["⚡ Speed Post","https://www.indiapost.gov.in"],
["💰 PLI","https://pli.indiapost.gov.in"],
["🛡️ RPLI","https://pli.indiapost.gov.in"],
["🏦 Post Office Savings","https://www.indiapost.gov.in"],
["💻 e-Banking","https://ebanking.indiapost.gov.in"],
["💳 IPPB","https://www.ippbonline.com"]
]},
{"id":"governance","icon":"🏛️","color":"indigo","title":"e-Governance सेवाएँ","sub":"Digital Governance","site":"https://eoffice.gov.in","items":[
["📄 eOffice","https://eoffice.gov.in"],
["🛒 GeM","https://gem.gov.in"],
["💼 e-Procurement","https://eprocure.gov.in"],
["💵 PFMS","https://pfms.nic.in"],
["💳 Bharat Kosh","https://bharatkosh.gov.in"],
["🏛️ e-District","https://edistrict.gov.in"],
["📋 MCA21","https://www.mca.gov.in"],
["📊 Udyam","https://udyamregistration.gov.in"]
]},
{"id":"rural","icon":"🌾","color":"lime","title":"ग्रामीण सेवाएँ","sub":"Rural Services","site":"https://nrega.nic.in","items":[
["💼 MGNREGA","https://nrega.nic.in"],
["🏠 AwaasSoft","https://awaassoft.nic.in"],
["🏛️ eGramSwaraj","https://egramswaraj.gov.in"],
["📊 पंचायत सर्वेक्षण","https://psmb.bihar.gov.in"],
["💧 जल जीवन मिशन","https://jaljeevanmission.gov.in"],
["🌾 DBT Agriculture","https://dbtagriculture.bihar.gov.in"]
]},
{"id":"social","icon":"📱","color":"pink","title":"सोशल मीडिया","sub":"Social Media","site":"https://web.whatsapp.com","items":[
["💬 WhatsApp","https://web.whatsapp.com"],
["📘 Facebook","https://www.facebook.com"],
["📷 Instagram","https://www.instagram.com"],
["✖️ X (Twitter)","https://x.com"],
["💼 LinkedIn","https://www.linkedin.com"],
["✈️ Telegram","https://web.telegram.org"],
["👻 Snapchat","https://web.snapchat.com"],
["🤖 Reddit","https://www.reddit.com"],
["📌 Pinterest","https://www.pinterest.com"],
["🧵 Threads","https://www.threads.net"],
["🎮 Discord","https://discord.com"],
["❓ Quora","https://www.quora.com"]
]},
{"id":"ott","icon":"🎬","color":"rose","title":"मनोरंजन एवं OTT","sub":"Entertainment & OTT","site":"https://www.youtube.com","items":[
["▶️ YouTube","https://www.youtube.com"],
["🎬 Netflix","https://www.netflix.com"],
["🎥 Amazon Prime Video","https://www.primevideo.com"],
["🌟 Disney+ Hotstar","https://www.hotstar.com"],
["🎞️ JioCinema","https://www.jiocinema.com"],
["📺 Zee5","https://www.zee5.com"],
["🎭 SonyLIV","https://www.sonyliv.com"],
["🎪 MX Player","https://www.mxplayer.in"],
["🎵 Spotify","https://open.spotify.com"],
["🎶 JioSaavn","https://www.jiosaavn.com"],
["🎼 Gaana","https://gaana.com"],
["🎟️ BookMyShow","https://in.bookmyshow.com"]
]},
{"id":"learn","icon":"📚","color":"cyan","title":"लर्निंग प्लेटफॉर्म","sub":"Learning Platforms","site":"https://swayam.gov.in","items":[
["🎓 Coursera","https://www.coursera.org"],
["📖 edX","https://www.edx.org"],
["🎯 Udemy","https://www.udemy.com"],
["🎓 Khan Academy","https://www.khanacademy.org"],
["🇮🇳 SWAYAM","https://swayam.gov.in"],
["🔬 NPTEL","https://nptel.ac.in"],
["📚 DIKSHA","https://diksha.gov.in"],
["🎓 Unacademy","https://unacademy.com"],
["⚡ Physics Wallah","https://www.pw.live"],
["📘 BYJU'S","https://byjus.com"],
["💻 Codecademy","https://www.codecademy.com"],
["👨‍💻 freeCodeCamp","https://www.freecodecamp.org"],
["🌐 W3Schools","https://www.w3schools.com"],
["💡 GeeksforGeeks","https://www.geeksforgeeks.org"],
["🧩 LeetCode","https://leetcode.com"],
["🏆 HackerRank","https://www.hackerrank.com"]
]},
{"id":"shopping","icon":"🛒","color":"orange","title":"शॉपिंग","sub":"E-Commerce","site":"https://www.amazon.in","items":[
["📦 Amazon India","https://www.amazon.in"],
["🛍️ Flipkart","https://www.flipkart.com"],
["👗 Myntra","https://www.myntra.com"],
["👔 Ajio","https://www.ajio.com"],
["🏷️ Meesho","https://www.meesho.com"],
["🛒 Snapdeal","https://www.snapdeal.com"],
["🛍️ Tata CLiQ","https://www.tatacliq.com"],
["💄 Nykaa","https://www.nykaa.com"],
["🥬 BigBasket","https://www.bigbasket.com"],
["⚡ Blinkit","https://blinkit.com"],
["🚀 Zepto","https://www.zeptonow.com"],
["🍔 Zomato","https://www.zomato.com"],
["🍕 Swiggy","https://www.swiggy.com"]
]},
{"id":"travel","icon":"✈️","color":"sky","title":"ट्रैवल एवं बुकिंग","sub":"Travel & Booking","site":"https://www.makemytrip.com","items":[
["🚆 IRCTC","https://www.irctc.co.in"],
["✈️ MakeMyTrip","https://www.makemytrip.com"],
["🏨 Goibibo","https://www.goibibo.com"],
["🌍 Yatra","https://www.yatra.com"],
["🎫 Cleartrip","https://www.cleartrip.com"],
["🚌 RedBus","https://www.redbus.in"],
["🚌 AbhiBus","https://www.abhibus.com"],
["✈️ IndiGo","https://www.goindigo.in"],
["✈️ Air India","https://www.airindia.com"],
["🚕 Ola Cabs","https://www.olacabs.com"],
["🚗 Uber India","https://www.uber.com/in"],
["🛵 Rapido","https://rapido.bike"],
["🏨 Booking.com","https://www.booking.com"],
["🏠 Airbnb","https://www.airbnb.co.in"]
]},
{"id":"international","icon":"🌍","color":"indigo","title":"अंतर्राष्ट्रीय सेवाएँ","sub":"International Services","site":"https://www.mea.gov.in","items":[
["🌍 MEA","https://www.mea.gov.in"],
["📘 Passport Seva","https://www.passportindia.gov.in"],
["✈️ eMigrate","https://emigrate.gov.in"],
["🛂 Visa on Arrival","https://indianvisaonline.gov.in"],
["🆔 OCI Card","https://ociservices.gov.in"],
["📞 MEA Madad Portal","https://madad.gov.in"],
["🎓 GRE","https://www.ets.org/gre"],
["📖 IELTS","https://www.ielts.org"],
["📖 TOEFL","https://www.ets.org/toefl"]
]},
{"id":"center","icon":"🖨️","color":"slate","title":"ऑनलाइन सेंटर टूल्स","sub":"Online Center Tools","site":"https://www.ilovepdf.com","items":[
["📄 PDF Tools","https://www.ilovepdf.com"],
["🖼️ Photo Resize","https://www.iloveimg.com/resize-image"],
["📝 Resume Builder","https://www.canva.com/resumes/templates/"],
["📧 Email बनाना","https://accounts.google.com/signup"],
["🚆 Train Ticket","https://www.irctc.co.in"],
["🚌 Bus Ticket","https://www.redbus.in"],
["✈️ Flight Ticket","https://www.makemytrip.com/flights/"],
["🏨 Hotel Booking","https://www.makemytrip.com/hotels/"]
]},
{"id":"bills","icon":"🏠","color":"amber","title":"बिल भुगतान एवं रिचार्ज","sub":"Bills & Recharge","site":"https://billpayment.bihar.gov.in","items":[
["⚡ बिजली बिल","https://billpayment.bihar.gov.in"],
["💧 पानी बिल","https://www.payumoney.com"],
["🔥 गैस बुकिंग","https://www.mylpg.in"],
["📱 मोबाइल रिचार्ज","https://paytm.com/recharge"],
["📡 DTH रिचार्ज","https://paytm.com/dth-recharge"],
["🅿️ FASTag Recharge","https://www.npci.org.in"]
]},
{"id":"news","icon":"📰","color":"slate","title":"समाचार एवं अपडेट","sub":"News & Updates","site":"https://www.pib.gov.in","items":[
["📰 PIB","https://www.pib.gov.in"],
["🌐 India.gov.in","https://www.india.gov.in"],
["💼 Employment News","https://www.employmentnews.gov.in"],
["📋 Exam Update","https://ssc.nic.in"],
["🌤️ मौसम","https://mausam.imd.gov.in"],
["⚠️ आपदा अलर्ट","https://ndma.gov.in"]
]},
{"id":"uni","icon":"🏫","color":"orange","title":"बिहार के विश्वविद्यालय","sub":"Bihar Universities","site":"https://www.patnauniversity.ac.in","items":[
["🎓 पटना विश्वविद्यालय","https://www.patnauniversity.ac.in"],
["🎓 BRABU","https://www.brabu.ac.in"],
["🎓 मगध विश्वविद्यालय","https://www.magadhuniversity.org"],
["🎓 LNMU","https://www.lnmu.ac.in"],
["🎓 TMBU","https://www.tmbu.org"],
["🎓 JPU","http://jpv.bih.nic.in"],
["🎓 VKSU","http://www.vksu-ara.net"],
["🎓 BNMU","http://www.bnmuniversity.com"],
["🎓 CNLU","https://www.cnlu.ac.in"],
["🎓 नालंदा विश्वविद्यालय","https://www.nalandauniv.edu.in"],
["🎓 IIT Patna","https://www.iitp.ac.in"],
["🎓 NIT Patna","https://www.nitp.ac.in"],
["🎓 Central University of Bihar","https://www.cub.ac.in"]
]}
]


# Curated additions for the first-time seed and safe migration of existing databases.
# URLs point to public landing pages; government links should still be rechecked periodically.
EXTRA_DATA = [
 {"id":"ai-tools","icon":"🤖","color":"purple","title":"AI Tools","sub":"Popular AI assistants & research","site":"https://chatgpt.com","items":[
  ["ChatGPT","https://chatgpt.com"],["Claude AI","https://claude.ai"],["Google Gemini","https://gemini.google.com"],["Perplexity AI","https://www.perplexity.ai"],["Microsoft Copilot","https://copilot.microsoft.com"],["DeepSeek","https://www.deepseek.com"],["Poe AI","https://poe.com"],["NotebookLM","https://notebooklm.google.com"],["Hugging Face","https://huggingface.co"],["Gamma AI","https://gamma.app"],["Character.AI","https://character.ai"]]},
 {"id":"jobs-career","icon":"💼","color":"blue","title":"Jobs & Career","sub":"Government jobs, private jobs & internships","site":"https://www.ncs.gov.in","items":[
  ["National Career Service","https://www.ncs.gov.in"],["Sarkari Result","https://www.sarkariresult.com"],["Free Job Alert","https://www.freejobalert.com"],["Indeed India","https://in.indeed.com"],["Apna Jobs","https://apna.co"],["Foundit","https://www.foundit.in"],["WorkIndia","https://www.workindia.in"],["Internshala","https://internshala.com"],["LinkedIn Jobs","https://www.linkedin.com/jobs"]]},
 {"id":"exam-learning","icon":"📚","color":"orange","title":"Learning & Mock Tests","sub":"Study, practice and exam preparation","site":"https://testbook.com","items":[
  ["Testbook","https://testbook.com"],["Adda247","https://www.adda247.com"],["Oliveboard","https://www.oliveboard.in"],["Khan Academy","https://www.khanacademy.org"],["DIKSHA","https://diksha.gov.in"],["SWAYAM","https://swayam.gov.in"],["ePathshala","https://epathshala.nic.in"],["NTA","https://nta.ac.in"]]},
 {"id":"daily-tools","icon":"🧰","color":"green","title":"Daily Online Tools","sub":"PDF, image, design and internet utilities","site":"https://www.ilovepdf.com","items":[
  ["iLovePDF","https://www.ilovepdf.com"],["Smallpdf","https://smallpdf.com"],["PDF24 Tools","https://tools.pdf24.org"],["Photopea","https://www.photopea.com"],["Remove.bg","https://www.remove.bg"],["TinyPNG","https://tinypng.com"],["iLoveIMG","https://www.iloveimg.com"],["Canva","https://www.canva.com"],["Speedtest","https://www.speedtest.net"],["Fast.com","https://fast.com"],["Grammarly","https://www.grammarly.com"],["Google Fonts","https://fonts.google.com"]]},
 {"id":"bihar-extra","icon":"🏛️","color":"teal","title":"Bihar Important Portals","sub":"State services, exams and public utilities","site":"https://state.bihar.gov.in","items":[
  ["Bihar Government","https://state.bihar.gov.in"],["BPSC","https://bpsc.bihar.gov.in"],["Bihar Technical Service Commission","https://btsc.bihar.gov.in"],["BCECE Board","https://bceceboard.bihar.gov.in"],["CSBC Bihar Police","https://csbc.bihar.gov.in"],["OFSS Bihar","https://ofssbihar.in"],["Bihar Board","https://biharboardonline.bihar.gov.in"],["Bihar Police","https://police.bihar.gov.in"],["Bihar Lok Shikayat","https://lokshikayat.bihar.gov.in"],["South Bihar Electricity","https://sbpdcl.co.in"],["North Bihar Electricity","https://nbpdcl.co.in"]]},
 {"id":"news-sports","icon":"📰","color":"rose","title":"News & Sports","sub":"News, cricket scores and entertainment","site":"https://www.aajtak.in","items":[
  ["Aaj Tak","https://www.aajtak.in"],["ABP News","https://www.abplive.com"],["NDTV","https://www.ndtv.com"],["India Today","https://www.indiatoday.in"],["Dainik Jagran","https://www.jagran.com"],["Live Hindustan","https://www.livehindustan.com"],["Cricbuzz","https://www.cricbuzz.com"],["ESPNcricinfo","https://www.espncricinfo.com"],["IMDb","https://www.imdb.com"]]},
 {"id":"google-productivity","icon":"📧","color":"cyan","title":"Google & Productivity","sub":"Maps, mail, documents and cloud storage","site":"https://www.google.com","items":[
  ["Google Maps","https://maps.google.com"],["Google Translate","https://translate.google.com"],["Gmail","https://mail.google.com"],["Google Drive","https://drive.google.com"],["Google Docs","https://docs.google.com"],["Google Sheets","https://sheets.google.com"],["Google Photos","https://photos.google.com"],["Microsoft 365","https://www.microsoft365.com"],["OneDrive","https://onedrive.live.com"],["Wikipedia","https://www.wikipedia.org"]]}
]

# ================================================================
# DB HELPERS
# ================================================================
def _ensure_orders():
    try:
        for i, d in enumerate(CATS_COL.find({}).sort("_id", 1)):
            if "order" not in d:
                CATS_COL.update_one({"_id": d["_id"]}, {"$set": {"order": i}})
    except Exception as e:
        print(f"❌ _ensure_orders error: {e}")


def db_load_categories():
    db = get_db()
    # Keep the public directory usable during a temporary database outage.
    # This is a read-only fallback; admin edits resume once MongoDB reconnects.
    if db is None:
        return copy.deepcopy(DEFAULT_DATA + EXTRA_DATA)
    try:
        docs = list(CATS_COL.find({}, {"_id": 0}))
        if not docs:
            seeded = []
            for i, d in enumerate(DEFAULT_DATA + EXTRA_DATA):
                nd = dict(d); nd["order"] = i; seeded.append(nd)
            CATS_COL.insert_many(seeded)
            docs = list(CATS_COL.find({}, {"_id": 0}))
        else:
            # Add new curated categories without overwriting existing admin-managed data.
            existing_ids = {d.get("id") for d in docs}
            next_order = max([int(d.get("order", 0)) for d in docs] + [-1]) + 1
            for item in EXTRA_DATA:
                if item["id"] not in existing_ids:
                    fresh = dict(item); fresh["order"] = next_order; next_order += 1
                    CATS_COL.insert_one(fresh)
            if any("order" not in d for d in docs):
                _ensure_orders()
            docs = list(CATS_COL.find({}, {"_id": 0}))
        docs.sort(key=lambda x: x.get("order", 999999))
        return docs
    except Exception as e:
        print(f"❌ db_load_categories error: {e}")
        return copy.deepcopy(DEFAULT_DATA + EXTRA_DATA)


def db_save_category(cat):
    db = get_db()
    if db is None: return False
    try:
        existing = CATS_COL.find_one({"id": cat["id"]})
        if not existing:
            last = CATS_COL.find_one(sort=[("order", -1)])
            cat["order"] = (last.get("order", -1) + 1) if last else 0
        else:
            if "order" not in cat: cat["order"] = existing.get("order", 0)
        CATS_COL.update_one({"id": cat["id"]}, {"$set": cat}, upsert=True)
        return True
    except Exception as e:
        print(f"❌ db_save_category error: {e}"); return False


def db_update_field(cid, field, value):
    db = get_db()
    if db is None: return False
    try:
        CATS_COL.update_one({"id": cid}, {"$set": {field: value}}); return True
    except Exception as e:
        print(f"❌ db_update_field error: {e}"); return False


def db_delete_category(cid):
    db = get_db()
    if db is None: return False
    try:
        CATS_COL.delete_one({"id": cid}); return True
    except Exception as e:
        print(f"❌ db_delete_category error: {e}"); return False


def db_reorder_category(cid, direction, position=None):
    db = get_db()
    if db is None: return False
    try:
        all_cats = list(CATS_COL.find({}).sort("order", 1))
        ids = [c["id"] for c in all_cats]
        if cid not in ids: return False
        idx = ids.index(cid)
        if direction == 'up' and idx > 0: ids[idx], ids[idx-1] = ids[idx-1], ids[idx]
        elif direction == 'down' and idx < len(ids) - 1: ids[idx], ids[idx+1] = ids[idx+1], ids[idx]
        elif direction == 'top': ids.pop(idx); ids.insert(0, cid)
        elif direction == 'bottom': ids.pop(idx); ids.append(cid)
        elif direction == 'position' and position is not None:
            pos = max(0, min(int(position), len(ids) - 1))
            ids.pop(idx); ids.insert(pos, cid)
        for i, cid_ in enumerate(ids):
            CATS_COL.update_one({"id": cid_}, {"$set": {"order": i}})
        return True
    except Exception as e:
        print(f"❌ db_reorder_category error: {e}"); return False


def db_reorder_service(cid, index, direction, position=None):
    db = get_db()
    if db is None: return False
    try:
        cat = CATS_COL.find_one({"id": cid})
        if not cat: return False
        items = cat.get("items", [])
        if index < 0 or index >= len(items): return False
        if direction == 'up' and index > 0: items[index], items[index-1] = items[index-1], items[index]
        elif direction == 'down' and index < len(items) - 1: items[index], items[index+1] = items[index+1], items[index]
        elif direction == 'top': it = items.pop(index); items.insert(0, it)
        elif direction == 'bottom': it = items.pop(index); items.append(it)
        elif direction == 'position' and position is not None:
            pos = max(0, min(int(position), len(items) - 1))
            it = items.pop(index); items.insert(pos, it)
        CATS_COL.update_one({"id": cid}, {"$set": {"items": items}})
        return True
    except Exception as e:
        print(f"❌ db_reorder_service error: {e}"); return False


def db_update_service(cid, si, name, url):
    db = get_db()
    if db is None: return False
    try:
        cat = CATS_COL.find_one({"id": cid})
        if not cat: return False
        items = cat.get("items", [])
        if si < 0 or si >= len(items): return False
        items[si] = [name, url]
        CATS_COL.update_one({"id": cid}, {"$set": {"items": items}}); return True
    except Exception as e:
        print(f"❌ db_update_service error: {e}"); return False


def db_delete_service(cid, si):
    db = get_db()
    if db is None: return False
    try:
        cat = CATS_COL.find_one({"id": cid})
        if not cat: return False
        items = cat.get("items", [])
        if si < 0 or si >= len(items): return False
        items.pop(si)
        CATS_COL.update_one({"id": cid}, {"$set": {"items": items}}); return True
    except Exception as e:
        print(f"❌ db_delete_service error: {e}"); return False


def db_add_service(cid, name, url):
    db = get_db()
    if db is None: return False
    try:
        cat = CATS_COL.find_one({"id": cid})
        if not cat: return False
        items = cat.get("items", []); items.append([name, url])
        CATS_COL.update_one({"id": cid}, {"$set": {"items": items}}); return True
    except Exception as e:
        print(f"❌ db_add_service error: {e}"); return False


def stats_visit():
    db = get_db()
    if db is None: return
    try:
        STATS_COL.update_one({"key": "visits"}, {"$inc": {"count": 1}}, upsert=True)
        sid = session.get("sid") or secrets.token_hex(12)
        session["sid"] = sid
        today = _dt.datetime.now(_dt.timezone(_dt.timedelta(hours=5, minutes=30))).strftime("%Y-%m-%d")
        STATS_COL.update_one({"key": "daily_visits", "date": today}, {"$addToSet": {"visitors": sid}, "$inc": {"page_views": 1}}, upsert=True)
    except Exception as e: print(f"❌ stats_visit error: {e}")


def stats_get():
    db = get_db()
    if db is None: return {"visits": 0, "today_visits": 0, "today_page_views": 0, "online": 0, "mongo": False}
    try:
        doc = STATS_COL.find_one({"key": "visits"})
        visits = doc["count"] if doc else 0
        cutoff = datetime.utcnow().timestamp() - 120
        od = STATS_COL.find_one({"key": "online_users"})
        om = od.get("map", {}) if od else {}
        active = {k: v for k, v in om.items() if v > cutoff}
        today = _dt.datetime.now(_dt.timezone(_dt.timedelta(hours=5, minutes=30))).strftime("%Y-%m-%d")
        daily = STATS_COL.find_one({"key": "daily_visits", "date": today}) or {}
        today_visits = len(daily.get("visitors", []))
        today_page_views = int(daily.get("page_views", 0))
        return {"visits": visits, "today_visits": today_visits, "today_page_views": today_page_views, "online": len(active), "mongo": True}
    except Exception as e:
        print(f"❌ stats_get error: {e}"); return {"visits": 0, "today_visits": 0, "today_page_views": 0, "online": 0, "mongo": False}


def stats_ping(sid):
    db = get_db()
    if db is None: return
    try: STATS_COL.update_one({"key": "online_users"}, {"$set": {f"map.{sid}": datetime.utcnow().timestamp()}}, upsert=True)
    except Exception as e: print(f"❌ stats_ping error: {e}")


def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if not session.get("admin"):
            return redirect(url_for("admin_home"))
        session.permanent = True
        current_ip = get_client_ip()
        if session.get("admin_ip") != current_ip:
            session["admin_ip"] = current_ip
        return f(*args, **kwargs)
    return wrap


def csrf_protect(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        tok = request.headers.get('X-CSRF-Token', '')
        if not tok or not hmac.compare_digest(tok, str(session.get('csrf', ''))):
            return jsonify({"ok": False, "error": "CSRF validation failed"}), 403
        return f(*args, **kwargs)
    return wrap


# ================================================================
# SECURITY MIDDLEWARE
# ================================================================
@app.before_request
def security_gate():
    path = request.path
    ua = (request.headers.get('User-Agent') or '').lower()

    for bot in BAD_BOTS:
        if bot in ua:
            try:
                ip = get_client_ip()
                get_db()
                block_ip(ip, f"Bad bot detected: {bot}")
                audit_log('bot_blocked', target=ip, details=bot, ip=ip)
            except Exception: pass
            abort(403)

    if not (path.startswith('/admin') or path.startswith('/api/admin')):
        return

    db = get_db()
    if db is None:
        return "<h1 style='color:#f87171;font-family:sans-serif;text-align:center;padding:40px'>Database unavailable.</h1>", 503

    ip = get_client_ip()
    if is_blocked(ip):
        return ("<!doctype html><html lang='en'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Access blocked</title><body style='font:16px system-ui;background:#0b1220;color:#fff;display:grid;place-items:center;min-height:100vh'><main style='text-align:center;padding:32px'><h1>Access temporarily blocked</h1><p>Contact the website administrator if you believe this is an error.</p></main></body></html>"), 403


@app.after_request
def add_security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['X-XSS-Protection'] = '1; mode=block'
    resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    resp.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
    resp.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://pagead2.googlesyndication.com https://googleads.g.doubleclick.net https://tpc.googlesyndication.com https://www.googletagservices.com https://www.googleadservices.com https://www.google.com https://www.gstatic.com; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data: https:; "
        "connect-src 'self' https://pagead2.googlesyndication.com https://googleads.g.doubleclick.net https://tpc.googlesyndication.com https://www.googleadservices.com https://www.google.com; "
        "frame-src https://googleads.g.doubleclick.net https://tpc.googlesyndication.com https://www.google.com; "
        "frame-ancestors 'none'; base-uri 'self'"
    )
    if request.is_secure:
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    if request.path.startswith('/static/'):
        resp.headers['Cache-Control'] = 'public, max-age=86400'
    if request.path == '/static/sw.js':
        resp.headers['Cache-Control'] = 'no-cache'
        resp.headers['Service-Worker-Allowed'] = '/'
    if request.path.startswith('/admin') or request.path.startswith('/api/admin'):
        resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        resp.headers['Pragma'] = 'no-cache'
    return resp


# ================================================================
# ROUTES
# ================================================================
@app.route('/healthz')
def healthz():
    # Liveness check: the web process is responding.
    return jsonify({"ok": True, "service": "bharat-seva"})


@app.route('/readyz')
def readyz():
    # Readiness check: unlike liveness, this also verifies the primary datastore.
    if not mongo_health():
        return jsonify({"ok": False, "service": "bharat-seva", "database": "unavailable"}), 503
    return jsonify({"ok": True, "service": "bharat-seva", "database": "connected"})


@app.route('/')
def home():
    stats_visit()
    session.permanent = True
    try:
        latest_posts = []
        db = get_db()
        if db is not None:
            try:
                latest_posts = list(db.posts.find({'status': 'published'}, {'_id': 0}).sort('published_at', -1).limit(5))
            except Exception:
                latest_posts = []
        return render_template("index.html", latest_posts=latest_posts)
    except Exception:
        app.logger.exception("Homepage rendering failed")
        return "Website temporarily unavailable. Please try again.", 500


@app.route('/api/categories')
def api_categories():
    response = jsonify(db_load_categories())
    response.headers['Cache-Control'] = 'public, max-age=30, stale-if-error=86400'
    response.add_etag()
    return response.make_conditional(request)


@app.route('/api/ping', methods=['POST'])
def api_ping():
    sid = session.get('sid') or secrets.token_hex(8)
    session['sid'] = sid
    stats_ping(sid)
    return jsonify({"ok": True})


@app.route('/api/stats')
def api_stats():
    return jsonify(stats_get())


@app.route('/api/mongo-status')
def api_mongo_status():
    connected = mongo_health()
    return jsonify({"connected": connected, "error": _mongo_status.get("error"), "last_check": _mongo_status.get("last_check")})


@app.route('/api/track-link', methods=['POST'])
def api_track_link():
    data = request.get_json(silent=True) or {}
    name = sanitize_input(data.get('name', ''), 120)
    url = sanitize_input(data.get('url', ''), 500)
    category = sanitize_input(data.get('category', ''), 80)
    if not name or not url or not is_safe_url(url) or not url.startswith(('https://','http://')):
        return jsonify({"ok": False}), 400
    db = get_db()
    if db is not None:
        try:
            key = hashlib.sha256(url.lower().encode()).hexdigest()
            STATS_COL.update_one({"key":"link_popularity", "link_key":key}, {"$set":{"name":name,"url":url,"category":category,"updated_at":datetime.utcnow().isoformat()}, "$inc":{"clicks":1}}, upsert=True)
        except Exception as e:
            app.logger.warning('link tracking failed: %s', e)
    return jsonify({"ok": True})

@app.route('/api/trending')
def api_trending():
    db = get_db()
    if db is None: return jsonify([])
    try:
        docs = list(STATS_COL.find({"key":"link_popularity"}, {"_id":0,"name":1,"url":1,"category":1,"clicks":1}).sort("clicks", -1).limit(8))
        return jsonify(docs)
    except Exception:
        return jsonify([])

@app.route('/api/admin/popular')
@login_required
def api_admin_popular():
    db = get_db()
    if db is None: return jsonify([])
    try:
        return jsonify(list(STATS_COL.find({"key":"link_popularity"},{"_id":0,"name":1,"url":1,"category":1,"clicks":1}).sort("clicks",-1).limit(20)))
    except Exception: return jsonify([])

# ================================================================
# ADMIN LOGIN / DASHBOARD
# ================================================================
@app.route('/admin', methods=['GET', 'POST'])
@app.route('/admin/', methods=['GET', 'POST'])
def admin_home():
    ip = get_client_ip()
    get_db()

    if request.method == 'POST':
        if is_locked_out(ip):
            rem = lockout_remaining(ip)
            mins = max(1, rem // 60)
            audit_log('login_locked', target=ip, details=f"remaining={rem}s")
            return render_template("login.html", error=f"🔒 IP locked for {mins} min. Try later.", csrf=get_csrf())

        tok = request.form.get('csrf_token', '')
        if not tok or not hmac.compare_digest(tok, str(session.get('csrf', ''))):
            audit_log('login_csrf_fail', target=ip)
            return render_template("login.html", error="Security token invalid, please retry.", csrf=get_csrf())

        email = (request.form.get('email', '') or '').strip().lower()
        pw = (request.form.get('password', '') or '')

        if has_injection(email) or has_injection(pw):
            audit_log('login_injection_attempt', target=ip)
            record_failed_login(ip)
            return render_template("login.html", error="Invalid input detected.", csrf=get_csrf())

        # 🔐 Both credentials come ONLY from hosting environment variables
        # (Heroku Config Vars: ADMIN_EMAIL / ADMIN_PASSWORD). Nothing is read
        # from or written to MongoDB for authentication.
        stored_admin_email = get_admin_email()
        stored_admin_hash = get_admin_password_hash()
        if not stored_admin_email or not stored_admin_hash:
            return render_template("login.html", error="Admin credentials are not configured. Set ADMIN_EMAIL and ADMIN_PASSWORD in your hosting environment (Heroku Config Vars).", csrf=get_csrf()), 503
        email_ok = hmac.compare_digest(email, stored_admin_email.lower())
        if email_ok and verify_password(pw, stored_admin_hash):
            clear_failed_login(ip)
            session.permanent = True
            session['admin'] = True
            session['admin_ip'] = ip
            session['csrf'] = secrets.token_hex(32)
            audit_log('login_success', target=ip)
            # 🔧 FIX: Directly go to Dashboard, avoiding auto-opening New Category
            return redirect('/admin')
        else:
            record_failed_login(ip)
            doc = LOGIN_ATTEMPTS_COL.find_one({"ip": ip}) if LOGIN_ATTEMPTS_COL else {}
            left = MAX_ATTEMPTS - (doc.get("attempts", 0) if doc else 0)
            audit_log('login_failed', target=ip, details=f"attempts_left={left}")
            if left <= 0:
                return render_template("login.html", error=f"🔒 Too many attempts. Locked for {LOCKOUT_MINUTES} minutes.", csrf=get_csrf())
            return render_template("login.html", error=f"Wrong email or password. {left} attempts left.", csrf=get_csrf())

    if not session.get('admin'):
        return render_template("login.html", error=None, csrf=get_csrf())

    if session.get('admin_ip') != ip:
        session['admin_ip'] = ip
        audit_log('session_ip_update', target=ip)

    session.permanent = True
    return render_template("admin.html", csrf=get_csrf())


@app.route('/admin/logout')
def admin_logout():
    audit_log('logout', target=get_client_ip())
    session.pop('admin', None)
    session.pop('admin_ip', None)
    return redirect(url_for('admin_home'))


@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login_compat():
    return redirect(url_for('admin_home'), code=307 if request.method == 'POST' else 302)


@app.route('/admin/categories')
@app.route('/admin/categories/new')
@app.route('/admin/new')
@app.route('/admin/edit/<cid>')
@login_required
def admin_dashboard(cid=None):
    session.permanent = True
    return render_template("admin.html", csrf=get_csrf())


# ================================================================
# ADMIN APIs
# ================================================================
@app.route('/api/admin/category', methods=['POST'])
@login_required
@csrf_protect
def api_admin_save_category():
    data = request.get_json(force=True) or {}
    if not data.get('id'):
        return jsonify({"ok": False, "error": "Missing id"}), 400
    for k in ('id','icon','color','title','sub','site'):
        if isinstance(data.get(k), str): data[k] = sanitize_input(data[k], 500)
    if has_injection(data.get('title','')) or has_injection(data.get('sub','')):
        audit_log('injection_blocked', target='category')
        return jsonify({"ok": False, "error": "Injection detected"}), 400
    if data.get('site') and not is_safe_url(data.get('site','')):
        return jsonify({"ok": False, "error": "Unsafe URL (SSRF blocked)"}), 400
    ok = db_save_category(data)
    audit_log('category_update', target=data.get('id',''))
    return jsonify({"ok": ok})


@app.route('/api/admin/update-field', methods=['POST'])
@login_required
@csrf_protect
def api_admin_update_field():
    data = request.get_json(force=True) or {}
    cid, field, value = data.get('id'), data.get('field'), data.get('value')
    if not cid or not field: return jsonify({"ok": False, "error": "Missing id or field"}), 400
    if field not in ('icon','color','title','sub','site'): return jsonify({"ok": False, "error": "Invalid field"}), 400
    if isinstance(value, str): value = sanitize_input(value, 500)
    if isinstance(value, str) and has_injection(value):
        audit_log('injection_blocked', target=cid, details=field)
        return jsonify({"ok": False, "error": "Injection detected"}), 400
    if field == 'site' and value and not is_safe_url(value):
        return jsonify({"ok": False, "error": "Unsafe URL"}), 400
    ok = db_update_field(cid, field, value)
    audit_log('category_update', target=cid, details=field)
    return jsonify({"ok": ok})


@app.route('/api/admin/update-service', methods=['POST'])
@login_required
@csrf_protect
def api_admin_update_service():
    data = request.get_json(force=True) or {}
    cid, si = data.get('id'), data.get('index')
    name, url = data.get('name',''), data.get('url','')
    if cid is None or si is None or not name or not url:
        return jsonify({"ok": False, "error": "Missing fields"}), 400
    name = sanitize_input(name, 500); url = sanitize_input(url, 1000)
    if has_injection(name):
        audit_log('injection_blocked', target=cid, details='service name')
        return jsonify({"ok": False, "error": "Injection detected"}), 400
    if not is_safe_url(url):
        return jsonify({"ok": False, "error": "Unsafe URL (SSRF blocked)"}), 400
    ok = db_update_service(cid, si, name, url)
    audit_log('service_update', target=cid, details=f"idx={si}")
    return jsonify({"ok": ok})


@app.route('/api/admin/delete-service', methods=['POST'])
@login_required
@csrf_protect
def api_admin_delete_service():
    data = request.get_json(force=True) or {}
    cid, si = data.get('id'), data.get('index')
    if cid is None or si is None: return jsonify({"ok": False, "error": "Missing fields"}), 400
    ok = db_delete_service(cid, si)
    audit_log('service_delete', target=cid, details=f"idx={si}")
    return jsonify({"ok": ok})


@app.route('/api/admin/add-service', methods=['POST'])
@login_required
@csrf_protect
def api_admin_add_service():
    data = request.get_json(force=True) or {}
    cid, name, url = data.get('id'), data.get('name',''), data.get('url','')
    if not cid or not name or not url: return jsonify({"ok": False, "error": "Missing fields"}), 400
    name = sanitize_input(name, 500); url = sanitize_input(url, 1000)
    if has_injection(name): return jsonify({"ok": False, "error": "Injection detected"}), 400
    if not is_safe_url(url): return jsonify({"ok": False, "error": "Unsafe URL"}), 400
    ok = db_add_service(cid, name, url)
    audit_log('service_add', target=cid, details=name[:50])
    return jsonify({"ok": ok})


@app.route('/api/admin/category/<cid>', methods=['DELETE'])
@login_required
@csrf_protect
def api_admin_delete_category(cid):
    ok = db_delete_category(cid)
    audit_log('category_delete', target=cid)
    return jsonify({"ok": ok})


@app.route('/api/admin/reorder-category', methods=['POST'])
@login_required
@csrf_protect
def api_admin_reorder_category():
    data = request.get_json(force=True) or {}
    cid, direction, position = data.get('id'), data.get('direction'), data.get('position')
    if not cid or not direction: return jsonify({"ok": False, "error": "Missing id or direction"}), 400
    if direction not in ('up','down','top','bottom','position'):
        return jsonify({"ok": False, "error": "Invalid direction"}), 400
    ok = db_reorder_category(cid, direction, position)
    audit_log('category_reorder', target=cid, details=f"{direction}" + (f"→{position}" if position is not None else ""))
    return jsonify({"ok": ok})


@app.route('/api/admin/reorder-service', methods=['POST'])
@login_required
@csrf_protect
def api_admin_reorder_service():
    data = request.get_json(force=True) or {}
    cid, idx, direction = data.get('id'), data.get('index'), data.get('direction')
    position = data.get('position')
    if cid is None or idx is None or not direction:
        return jsonify({"ok": False, "error": "Missing fields"}), 400
    if direction not in ('up','down','top','bottom','position'):
        return jsonify({"ok": False, "error": "Invalid direction"}), 400
    ok = db_reorder_service(cid, idx, direction, position)
    audit_log('service_reorder', target=cid, details=f"idx={idx} {direction}")
    return jsonify({"ok": ok})


# ================================================================
# AUDIT LOG API
# ================================================================
@app.route('/api/admin/audit')
@login_required
def api_admin_audit():
    try: limit = int(request.args.get('limit', 30))
    except Exception: limit = 30
    limit = max(1, min(limit, 200))
    return jsonify({"ok": True, "logs": list_audit(limit)})


# ================================================================
# PASSWORD CHANGE
# ================================================================
@app.route('/api/admin/change-password', methods=['POST'])
@login_required
@csrf_protect
def api_admin_change_password():
    # 🔐 Admin credentials are managed exclusively via hosting environment
    # variables (Heroku Config Vars: ADMIN_EMAIL / ADMIN_PASSWORD). For security
    # they are never stored in MongoDB, so in-app password changes are disabled.
    return jsonify({
        "ok": False,
        "error": "Admin email/password केवल hosting environment (Heroku Config Vars: ADMIN_EMAIL / ADMIN_PASSWORD) से manage होते हैं। Mongo DB में save नहीं होते — इसलिए यहाँ बदलना बंद है।"
    }), 403


# ================================================================
# RUN
# ================================================================
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
