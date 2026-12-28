"""Public post pages and protected admin APIs for posts."""
from datetime import datetime, timezone
import re
from pymongo.errors import DuplicateKeyError
from flask import Blueprint, render_template, request, jsonify, session, current_app, abort


posts_bp = Blueprint("posts", __name__)
SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")


def _collection():
    getter = current_app.config.get("BSL_DB_GETTER")
    db = getter() if getter else None
    return db.posts if db is not None else None


def _slug(value):
    value = (value or "").lower().strip()
    value = re.sub(r"[^a-z0-9]+", "-", value).strip("-")
    return value[:100]


def _clean(value, limit):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(value or "")).strip()[:limit]


def _public(post):
    return bool(post and post.get("status") == "published")

def _audit(action, slug, details=""):
    logger = current_app.config.get("BSL_AUDIT_LOGGER")
    if logger:
        try: logger(action, target=slug, details=details[:300])
        except Exception: pass


@posts_bp.route("/posts")
def posts_index():
    col = _collection()
    posts = []
    try:
        page = max(1, int(request.args.get("page", "1")))
    except (ValueError, TypeError):
        page = 1
    per_page = 20
    total = 0
    if col is not None:
        try:
            total = col.count_documents({"status": "published"})
        except Exception:
            total = 0
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    if col is not None and total:
        try:
            posts = list(col.find({"status": "published"}, {"_id": 0}).sort("published_at", -1).skip((page - 1) * per_page).limit(per_page))
        except Exception:
            posts = []
    base = current_app.config.get("BSL_SITE_URL", "") or request.url_root.rstrip("/")
    canonical = base + "/posts" + ("?page=" + str(page) if page > 1 else "")
    return render_template("posts.html", posts=posts, page=page, pages=pages, total=total, canonical_url=canonical, title="Latest Updates | Bharat Seva Link")


@posts_bp.route("/posts/<slug>")
def post_detail(slug):
    col = _collection()
    post = col.find_one({"slug": slug, "status": "published"}, {"_id": 0}) if col is not None else None
    if not post:
        abort(404)
    return render_template("post_detail.html", post=post, title=post.get("seo_title") or post.get("title"), description=post.get("seo_description") or post.get("summary", ""))


@posts_bp.route("/api/admin/posts", methods=["GET", "POST"])
def admin_posts_api():
    if not session.get("admin"):
        return jsonify({"ok": False, "error": "Authentication required"}), 401
    col = _collection()
    if col is None:
        return jsonify({"ok": False, "error": "Database unavailable"}), 503
    if request.method == "GET":
        return jsonify({"ok": True, "posts": list(col.find({}, {"_id": 0}).sort("updated_at", -1).limit(100))})
    if not _csrf_ok():
        return jsonify({"ok": False, "error": "CSRF validation failed"}), 403
    data = request.get_json(silent=True) or {}
    title = _clean(data.get("title"), 180)
    slug = _slug(data.get("slug") or title)
    summary = _clean(data.get("summary"), 500)
    content = _clean(data.get("content"), 30000)
    category = _clean(data.get("category"), 60)
    source_url = _clean(data.get("source_url"), 1000)
    status = "published" if data.get("status") == "published" else "draft"
    seo_title = _clean(data.get("seo_title"), 180)
    seo_description = _clean(data.get("seo_description"), 300)
    if not title or not slug or not SLUG_RE.match(slug) or not content:
        return jsonify({"ok": False, "error": "Title, valid slug and content are required."}), 400
    if source_url and not source_url.startswith("https://"):
        return jsonify({"ok": False, "error": "Source URL must start with https://"}), 400
    now = datetime.now(timezone.utc).isoformat()
    existing = col.find_one({"slug": slug})
    if existing:
        return jsonify({"ok": False, "error": "This slug already exists. Edit that post or choose another slug."}), 409
    doc = {"title": title, "slug": slug, "summary": summary, "content": content, "category": category,
           "source_url": source_url, "status": status, "seo_title": seo_title, "seo_description": seo_description,
           "author": _clean(data.get("author") or "Bharat Seva Link Editorial", 80), "created_at": now, "updated_at": now,
           "published_at": now if status == "published" else None}
    try:
        col.insert_one(doc)
    except DuplicateKeyError:
        return jsonify({"ok": False, "error": "Slug already exists"}), 409
    doc.pop("_id", None)
    _audit("post_create", slug, status)
    return jsonify({"ok": True, "post": doc}), 201


@posts_bp.route("/api/admin/posts/<slug>", methods=["PUT", "DELETE"])
def admin_post_item(slug):
    if not session.get("admin"):
        return jsonify({"ok": False, "error": "Authentication required"}), 401
    col = _collection()
    if col is None:
        return jsonify({"ok": False, "error": "Database unavailable"}), 503
    if not _csrf_ok():
        return jsonify({"ok": False, "error": "CSRF validation failed"}), 403
    existing = col.find_one({"slug": slug})
    if not existing:
        return jsonify({"ok": False, "error": "Post not found"}), 404
    if request.method == "DELETE":
        now = datetime.now(timezone.utc).isoformat()
        col.update_one({"slug": slug}, {"$set": {"status": "archived", "updated_at": now}})
        _audit("post_archive", slug)
        return jsonify({"ok": True, "archived": True})
    data = request.get_json(silent=True) or {}
    title = _clean(data.get("title"), 180)
    new_slug = _slug(data.get("slug") or title)
    content = _clean(data.get("content"), 30000)
    if not title or not content or not SLUG_RE.match(new_slug):
        return jsonify({"ok": False, "error": "Title, valid slug and content are required."}), 400
    if new_slug != slug and col.find_one({"slug": new_slug}):
        return jsonify({"ok": False, "error": "Slug already in use"}), 409
    status = data.get("status") if data.get("status") in ("draft", "published", "archived") else "draft"
    source_url = _clean(data.get("source_url"), 1000)
    if source_url and not source_url.startswith("https://"):
        return jsonify({"ok": False, "error": "Source URL must start with https://"}), 400
    now = datetime.now(timezone.utc).isoformat()
    update = {"title": title, "slug": new_slug, "summary": _clean(data.get("summary"), 500),
              "content": content, "category": _clean(data.get("category"), 60),
              "source_url": source_url, "status": status,
              "seo_title": _clean(data.get("seo_title"), 180), "seo_description": _clean(data.get("seo_description"), 300),
              "author": _clean(data.get("author") or existing.get("author") or "Bharat Seva Link Editorial", 80),
              "updated_at": now, "published_at": existing.get("published_at") or (now if status == "published" else None)}
    col.update_one({"slug": slug}, {"$set": update})
    _audit("post_update", new_slug, status)
    return jsonify({"ok": True, "post": update})


def _csrf_ok():
    token = request.headers.get("X-CSRF-Token", "")
    saved = str(session.get("csrf", ""))
    return bool(token and saved and token == saved)
