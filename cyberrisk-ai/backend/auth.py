"""Authentication and password management for CyberRisk AI."""
from __future__ import annotations

from functools import wraps
from typing import Any, Callable

from flask import jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from backend.config import Config
from backend.database import Database
from backend.logger import get_logger

logger = get_logger("auth")


def ensure_default_admin(db: Database) -> None:
    """Create the initial local analyst account if no users exist yet."""
    existing = db.get_user_by_username(Config.DEFAULT_ADMIN_USER)
    if existing is None:
        password_hash = generate_password_hash(Config.DEFAULT_ADMIN_PASSWORD, method="pbkdf2:sha256")
        db.create_user(
            username=Config.DEFAULT_ADMIN_USER,
            password_hash=password_hash,
            full_name="Security Analyst",
            role="Lead SOC Analyst",
        )
        logger.info("Initialized default admin user '%s'", Config.DEFAULT_ADMIN_USER)


def authenticate_user(db: Database, username: str, password: str) -> dict[str, Any] | None:
    user = db.get_user_by_username(username.strip())
    if not user:
        return None
    if not check_password_hash(user["password_hash"], password):
        return None
    db.update_last_login(user["id"])
    return {
        "id": user["id"],
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
    }


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if "user_id" not in session:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required", "code": "UNAUTHORIZED"}), 401
            return redirect(url_for("login_page", next=request.path))
        return view(*args, **kwargs)

    return wrapped
