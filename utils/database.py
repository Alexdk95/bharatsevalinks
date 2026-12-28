"""Database utilities for index creation and safe collection access."""

def ensure_public_indexes(db):
    if db is None:
        return False
    operations = [
        lambda: db.posts.create_index("slug", unique=True, sparse=True),
        lambda: db.posts.create_index([("status", 1), ("published_at", -1)]),
        lambda: db.contact_messages.create_index("created_at"),
        lambda: db.link_reports.create_index("created_at"),
        lambda: db.form_limits.create_index("key", unique=True),
        lambda: db.form_limits.create_index("expires_at", expireAfterSeconds=0),
        lambda: db.audit_logs.create_index("ts"),
    ]
    success = True
    for operation in operations:
        try:
            operation()
        except Exception:
            success = False
    return success
