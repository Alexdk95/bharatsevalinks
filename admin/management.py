"""Admin management helpers; public routes are registered in admin/routes.py."""

def valid_status(value):
    return value in {"new", "reviewed", "resolved"}
