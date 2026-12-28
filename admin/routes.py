"""Protected admin API blueprint for contact inbox and link reports."""
from flask import Blueprint, current_app, jsonify, request
from .auth import is_admin, csrf_valid
admin_bp = Blueprint("admin_extra", __name__)

def _db():
    getter = current_app.config.get("BSL_DB_GETTER")
    return getter() if getter else None

@admin_bp.route("/api/admin/inbox")
def inbox():
    if not is_admin(): return jsonify({"ok": False, "error": "Authentication required"}), 401
    db = _db()
    if db is None: return jsonify({"ok": False, "error": "Database unavailable"}), 503
    try:
        messages = list(db.contact_messages.find({}).sort("created_at", -1).limit(100))
        reports = list(db.link_reports.find({}).sort("created_at", -1).limit(100))
        for item in messages + reports:
            item["id"] = str(item.pop("_id", ""))
        return jsonify({"ok": True, "messages": messages, "reports": reports})
    except Exception: return jsonify({"ok": False, "error": "Could not load inbox"}), 500

@admin_bp.route("/api/admin/inbox/status", methods=["POST"])
def inbox_status():
    if not is_admin(): return jsonify({"ok": False, "error": "Authentication required"}), 401
    if not csrf_valid(): return jsonify({"ok": False, "error": "CSRF validation failed"}), 403
    data = request.get_json(silent=True) or {}
    collection_name = data.get("type")
    item_id = data.get("id")
    status = data.get("status")
    if collection_name not in ("contact_messages", "link_reports") or not item_id or status not in ("new", "reviewed", "resolved"):
        return jsonify({"ok": False, "error": "Invalid update"}), 400
    db = _db()
    if db is None: return jsonify({"ok": False, "error": "Database unavailable"}), 503
    try:
        from bson import ObjectId
        result = getattr(db, collection_name).update_one({"_id": ObjectId(item_id)}, {"$set": {"status": status}})
        logger = current_app.config.get("BSL_AUDIT_LOGGER")
        if logger and (result.modified_count or result.matched_count):
            logger("inbox_status_update", target=collection_name, details=status)
        return jsonify({"ok": bool(result.modified_count or result.matched_count)})
    except Exception: return jsonify({"ok": False, "error": "Unable to update item"}), 400
