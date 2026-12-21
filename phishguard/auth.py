"""Authentication, password hashing, CSRF protection, Host header validation, and CSP."""

from __future__ import annotations

import hmac
import secrets
from functools import wraps
from typing import Callable

from flask import Response, abort, g, jsonify, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD_LENGTH = 10

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "object-src 'none'"
)


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, candidate: str) -> bool:
    if not password_hash or not candidate:
        return False
    try:
        return check_password_hash(password_hash, candidate)
    except Exception:
        return False


def get_csrf_token() -> str:
    token = session.get("csrf_token")
    if not token or not isinstance(token, str):
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def validate_csrf() -> bool:
    expected = session.get("csrf_token")
    if not expected or not isinstance(expected, str):
        return False
    provided = (
        request.headers.get("X-CSRF-Token")
        or request.form.get("csrf_token")
        or ""
    )
    if not provided:
        return False
    return hmac.compare_digest(expected, provided)


def is_allowed_host(host_header: str, allowed_hosts: set[str]) -> bool:
    if not host_header:
        return False
    return host_header.strip().lower() in {h.lower() for h in allowed_hosts}


def apply_security_headers(response: Response) -> Response:
    response.headers["Content-Security-Policy"] = STRICT_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if not request.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return response


def login_required(view: Callable) -> Callable:
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not g.db.has_app_user():
            if request.path.startswith("/api/"):
                return jsonify({"error": "Initial app password setup required."}), 401
            return redirect(url_for("setup_password"))
        if not session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped
