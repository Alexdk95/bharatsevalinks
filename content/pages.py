"""Public information, contact, link-report, robots and sitemap routes."""
from datetime import datetime, timezone, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, session, current_app, make_response
import re, secrets, hmac, hashlib
from xml.sax.saxutils import escape

pages_bp = Blueprint("public_pages", __name__)


def _db():
    getter = current_app.config.get("BSL_DB_GETTER")
    return getter() if getter else None


def _csrf_token():
    if not session.get("public_csrf"):
        session["public_csrf"] = secrets.token_hex(32)
    return session["public_csrf"]

def _csrf_valid():
    saved = str(session.get("public_csrf", ""))
    submitted = str(request.form.get("csrf", ""))
    return bool(saved and submitted and hmac.compare_digest(saved, submitted))

def _rate_ok(db):
    if db is None: return False
    try:
        ip = request.remote_addr or "unknown"
        key = hashlib.sha256(ip.encode()).hexdigest()
        now = datetime.now(timezone.utc)
        doc = db.form_limits.find_one({"key": key})
        if doc and doc.get("window"):
            try:
                start = datetime.fromisoformat(doc["window"])
                if (now - start).total_seconds() < 3600 and int(doc.get("count", 0)) >= 5: return False
                if (now - start).total_seconds() >= 3600: doc = None
            except Exception: doc = None
        if doc:
            db.form_limits.update_one({"key": key}, {"$inc": {"count": 1}})
        else:
            db.form_limits.update_one({"key": key}, {"$set": {"key": key, "window": now.isoformat(), "expires_at": now + timedelta(hours=2), "count": 1}}, upsert=True)
        return True
    except Exception: return True

def _clean(text, limit):
    text = str(text or "").strip()
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)[:limit]


@pages_bp.route("/about")
def about():
    return render_template("about.html", title="About Us | Bharat Seva Link")


@pages_bp.route("/editorial-policy")
def editorial_policy():
    return render_template("editorial_policy.html", title="Editorial Policy | Bharat Seva Link")


@pages_bp.route("/contact", methods=["GET", "POST"])
def contact():
    error = None
    success = request.args.get("sent") == "1"
    if request.method == "POST":
        if not _csrf_valid():
            error = "Form expired. Please refresh the page and try again."
        elif request.form.get("website", "").strip():  # honeypot field
            return redirect(url_for("public_pages.contact"))
        name = _clean(request.form.get("name"), 80)
        email = _clean(request.form.get("email"), 160)
        subject = _clean(request.form.get("subject"), 160)
        message = _clean(request.form.get("message"), 3000)
        if error:
            pass
        elif not name or not message or (email and not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email)):
            error = "Name, valid email (if supplied), and message are required."
        else:
            db = _db()
            if db is None:
                error = "Contact form is temporarily unavailable. Please try again later."
            elif not _rate_ok(db):
                error = "Too many submissions. Please try again later."
            else:
                try:
                    db.contact_messages.insert_one({"name": name, "email": email, "subject": subject,
                        "message": message, "created_at": datetime.now(timezone.utc).isoformat(), "status": "new"})
                    return redirect(url_for("public_pages.contact", sent=1))
                except Exception:
                    error = "Message could not be saved. Please try again later."
    return render_template("contact.html", title="Contact Us | Bharat Seva Link", error=error, success=success, csrf=_csrf_token())


@pages_bp.route("/privacy")
def privacy():
    return render_template("privacy.html", title="Privacy Policy | Bharat Seva Link")


@pages_bp.route("/disclaimer")
def disclaimer():
    return render_template("disclaimer.html", title="Disclaimer | Bharat Seva Link")


@pages_bp.route("/terms")
def terms():
    return render_template("terms.html", title="Terms & Conditions | Bharat Seva Link")


@pages_bp.route("/report-link", methods=["GET", "POST"])
def report_link():
    error = None
    success = request.args.get("sent") == "1"
    if request.method == "POST":
        if not _csrf_valid():
            error = "Form expired. Please refresh the page and try again."
        elif request.form.get("website", "").strip():
            return redirect(url_for("public_pages.report_link"))
        link = _clean(request.form.get("link"), 1000)
        details = _clean(request.form.get("details"), 1500)
        email = _clean(request.form.get("email"), 160)
        if error:
            pass
        elif not link or not details:
            error = "Link and report details are required."
        elif not link.startswith(("http://", "https://")):
            error = "Please enter a valid http/https link."
        elif email and not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email):
            error = "Please enter a valid email address."
        else:
            db = _db()
            if db is None:
                error = "Report service is temporarily unavailable."
            elif not _rate_ok(db):
                error = "Too many submissions. Please try again later."
            else:
                try:
                    db.link_reports.insert_one({"link": link, "details": details, "email": email,
                        "created_at": datetime.now(timezone.utc).isoformat(), "status": "new"})
                    return redirect(url_for("public_pages.report_link", sent=1))
                except Exception:
                    error = "Report could not be saved. Please try again later."
    return render_template("report_link.html", title="Report a Link | Bharat Seva Link", error=error, success=success, csrf=_csrf_token())


@pages_bp.route("/ads.txt")
def ads_txt():
    client_id = current_app.config.get("BSL_ADSENSE_CLIENT_ID", "")
    if client_id.startswith("ca-pub-"):
        publisher = client_id.replace("ca-pub-", "", 1)
        body = f"google.com, pub-{publisher}, DIRECT, f08c47fec0942fa0\n"
    else:
        body = "# Advertising is not configured on this site yet.\n"
    return make_response(body, 200, {"Content-Type": "text/plain; charset=utf-8"})


@pages_bp.route("/robots.txt")
def robots():
    site = current_app.config.get("BSL_SITE_URL", "") or request.url_root.rstrip("/")
    body = "User-agent: *\nAllow: /\nDisallow: /admin\nDisallow: /api/admin\n"
    if site:
        body += f"Sitemap: {site}/sitemap.xml\n"
    return make_response(body, 200, {"Content-Type": "text/plain; charset=utf-8"})


@pages_bp.route("/sitemap.xml")
def sitemap():
    site = current_app.config.get("BSL_SITE_URL", "") or request.url_root.rstrip("/")
    urls = [(path, None) for path in ["/", "/about", "/editorial-policy", "/contact", "/privacy", "/disclaimer", "/terms", "/posts", "/report-link"]]
    db = _db()
    if db is not None:
        try:
            published = db.posts.find({"status": "published"}, {"slug": 1, "updated_at": 1}).limit(5000)
            for post in published:
                urls.append(("/posts/" + post.get("slug", ""), post.get("updated_at")))
        except Exception:
            pass
    # Build valid XML safely. escape() is imported explicitly so this route
    # never fails with a NameError when crawlers request the sitemap.
    items = []
    seen = set()
    for path, lastmod in urls:
        if not path or path in seen:
            continue
        seen.add(path)
        lastmod_xml = f"<lastmod>{escape(str(lastmod)[:10])}</lastmod>" if lastmod else ""
        items.append(f"<url><loc>{escape(site + path)}</loc>{lastmod_xml}</url>")
    xml = "<?xml version='1.0' encoding='UTF-8'?>" + "<urlset xmlns='http://www.sitemaps.org/schemas/sitemap/0.9'>" + "".join(items) + "</urlset>"
    response = make_response(xml, 200, {"Content-Type": "application/xml; charset=utf-8"})
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response
