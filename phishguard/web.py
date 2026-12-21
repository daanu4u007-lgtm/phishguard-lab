"""Flask application factory, routes, API endpoints, and security middleware."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from .auth import (
    MIN_PASSWORD_LENGTH,
    apply_security_headers,
    get_csrf_token,
    hash_password,
    is_allowed_host,
    login_required,
    validate_csrf,
    verify_password,
)
from .config import (
    AppConfig,
    ConfigValidationError,
    DEFAULT_ENV_PATH,
    RULE_LABELS,
    RULE_WEIGHTS,
    VT_RATE_PER_DAY,
    VT_RATE_PER_MINUTE,
    configure_logging,
    load_config,
    validate_and_apply_settings,
    write_env_file,
)
from .database import Database
from .imap_client import test_imap_connection
from .notifications import send_desktop_alert
from .scanner import ProtectionScanner
from .virustotal import VirusTotalClient

logger = logging.getLogger("phishguard.web")


def create_app(
    env_path: Optional[Path] = None,
    config_override: Optional[AppConfig] = None,
    imap_factory: Optional[Callable[..., object]] = None,
    vt_http_session: Optional[Any] = None,
    notify_fn: Optional[Callable[[str, str], bool]] = None,
) -> Flask:
    """Create and configure the PhishGuard Lab Flask app."""
    target_env = env_path or DEFAULT_ENV_PATH
    config_lock = threading.RLock()
    state: Dict[str, Any] = {
        "config": config_override if config_override is not None else load_config(target_env)
    }

    def get_config() -> AppConfig:
        with config_lock:
            return state["config"]

    def set_config(new_cfg: AppConfig) -> None:
        with config_lock:
            state["config"] = new_cfg

    def get_secrets() -> list[str]:
        cfg = get_config()
        return [cfg.secret_key, cfg.imap_password, cfg.vt_api_key]

    initial_cfg = get_config()
    configure_logging(initial_cfg.resolved_log_path, get_secrets_fn=get_secrets)

    db = Database(initial_cfg.resolved_db_path)
    vt_client = VirusTotalClient(db=db, get_config_fn=get_config, http_session=vt_http_session)
    scanner = ProtectionScanner(
        db=db,
        get_config_fn=get_config,
        vt_client=vt_client,
        imap_factory=imap_factory,
        notify_fn=notify_fn,
    )

    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.config.update(
        SECRET_KEY=initial_cfg.secret_key,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=False,  # localhost HTTP only
        SESSION_COOKIE_NAME="phishguard_session",
        MAX_CONTENT_LENGTH=1 * 1024 * 1024,  # 1 MB max web request body
        DEBUG=False,
        TESTING=False,
    )

    app.extensions["phishguard_db"] = db
    app.extensions["phishguard_scanner"] = scanner
    app.extensions["phishguard_vt"] = vt_client
    app.extensions["phishguard_get_config"] = get_config
    app.extensions["phishguard_set_config"] = set_config

    # -------------------------------------------------------------------------
    # Security middleware: Host header check, CSRF check, strict CSP
    # -------------------------------------------------------------------------
    @app.before_request
    def security_before_request():
        cfg = get_config()
        g.db = db
        g.config = cfg
        g.scanner = scanner

        if not is_allowed_host(request.host, cfg.allowed_hosts()):
            abort(400, description="Invalid Host header.")

        # Enforce CSRF on every state-changing request
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            if not validate_csrf():
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Invalid or missing CSRF token."}), 403
                abort(403, description="Invalid or missing CSRF token.")

    @app.after_request
    def security_after_request(response):
        return apply_security_headers(response)

    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": get_csrf_token(),
            "vt_rate_minute": VT_RATE_PER_MINUTE,
            "vt_rate_day": VT_RATE_PER_DAY,
            "scanner_running": scanner.is_running(),
        }

    # -------------------------------------------------------------------------
    # Error handlers (friendly, no stack traces or secrets)
    # -------------------------------------------------------------------------
    @app.errorhandler(400)
    def handle_400(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": getattr(err, "description", "Bad request.")}), 400
        return render_template("error.html", code=400, message=getattr(err, "description", "Bad request.")), 400

    @app.errorhandler(403)
    def handle_403(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": getattr(err, "description", "Forbidden.")}), 403
        return render_template("error.html", code=403, message=getattr(err, "description", "Request forbidden.")), 403

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Resource not found."}), 404
        return render_template("error.html", code=404, message="The requested page was not found."), 404

    @app.errorhandler(500)
    def handle_500(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error."}), 500
        return render_template("error.html", code=500, message="An unexpected internal error occurred."), 500

    # -------------------------------------------------------------------------
    # First-run password setup & login/logout
    # -------------------------------------------------------------------------
    @app.route("/setup", methods=["GET", "POST"])
    def setup_password():
        if db.has_app_user():
            return redirect(url_for("login"))

        error = ""
        if request.method == "POST":
            pw = request.form.get("password", "")
            pw_confirm = request.form.get("confirm_password", "")
            if len(pw) < MIN_PASSWORD_LENGTH:
                error = f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
            elif pw != pw_confirm:
                error = "Passwords do not match."
            elif "\x00" in pw:
                error = "Password contains invalid characters."
            else:
                db.set_app_user_password(hash_password(pw))
                session.clear()
                session["authenticated"] = True
                session["username"] = "admin"
                get_csrf_token()
                flash("App password created and stored securely.", "success")
                return redirect(url_for("dashboard"))

        return render_template("setup.html", error=error, min_len=MIN_PASSWORD_LENGTH)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if not db.has_app_user():
            return redirect(url_for("setup_password"))
        if session.get("authenticated"):
            return redirect(url_for("dashboard"))

        error = ""
        if request.method == "POST":
            pw = request.form.get("password", "")
            user = db.get_app_user()
            if user and verify_password(user["password_hash"], pw):
                session.clear()
                session["authenticated"] = True
                session["username"] = user["username"]
                get_csrf_token()
                return redirect(url_for("dashboard"))
            error = "Incorrect password."

        return render_template("login.html", error=error)

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        session.clear()
        return redirect(url_for("login"))

    # -------------------------------------------------------------------------
    # Main UI Pages
    # -------------------------------------------------------------------------
    @app.route("/")
    @login_required
    def dashboard():
        cfg = get_config()
        summary = db.get_summary_counts()
        status = scanner.get_status()
        return render_template(
            "dashboard.html",
            summary=summary,
            status=status,
            has_imap=cfg.has_imap_config(),
            has_vt_key=cfg.has_vt_key(),
            imap_security=cfg.imap_security,
        )

    @app.route("/email/<int:email_id>")
    @login_required
    def email_detail(email_id: int):
        email_obj = db.get_email(email_id)
        if not email_obj:
            abort(404)
        cfg = get_config()
        return render_template(
            "email_detail.html",
            email=email_obj,
            has_vt_key=cfg.has_vt_key(),
            trusted_server_id=cfg.trusted_auth_server_id,
        )

    @app.route("/history")
    @login_required
    def history():
        runs = db.list_scan_history(limit=100)
        return render_template("history.html", runs=runs)

    @app.route("/settings", methods=["GET"])
    @login_required
    def settings_page():
        cfg = get_config()
        rule_info = [
            {"id": rid, "label": RULE_LABELS[rid], "weight": weight}
            for rid, weight in RULE_WEIGHTS.items()
        ]
        return render_template(
            "settings.html",
            settings=cfg.public_dict(),
            rules=rule_info,
            min_len=MIN_PASSWORD_LENGTH,
        )

    # -------------------------------------------------------------------------
    # JSON APIs (all login + CSRF protected)
    # -------------------------------------------------------------------------
    @app.route("/api/status", methods=["GET"])
    @login_required
    def api_status():
        cfg = get_config()
        return jsonify(
            {
                "scanner": scanner.get_status(),
                "summary": db.get_summary_counts(),
                "has_imap": cfg.has_imap_config(),
                "has_vt_key": cfg.has_vt_key(),
                "vt_rate_minute": VT_RATE_PER_MINUTE,
                "vt_rate_day": VT_RATE_PER_DAY,
            }
        )

    @app.route("/api/emails", methods=["GET"])
    @login_required
    def api_emails():
        verdict = request.args.get("verdict", "all").strip()
        search = request.args.get("search", "").strip()[:120]
        sort = request.args.get("sort", "newest").strip()
        items = db.list_emails(verdict=verdict, search=search, sort=sort, limit=200)
        return jsonify({"emails": items})

    @app.route("/api/protection/start", methods=["POST"])
    @login_required
    def api_start():
        res = scanner.start()
        return jsonify(res), (200 if res["ok"] else 400)

    @app.route("/api/protection/stop", methods=["POST"])
    @login_required
    def api_stop():
        res = scanner.stop()
        return jsonify(res), 200

    @app.route("/api/protection/scan-now", methods=["POST"])
    @login_required
    def api_scan_now():
        res = scanner.scan_now()
        return jsonify(res), (200 if res["ok"] else 400)

    @app.route("/api/email/<int:email_id>/recheck", methods=["POST"])
    @login_required
    def api_recheck_email(email_id: int):
        email_obj = db.get_email(email_id)
        if not email_obj:
            return jsonify({"ok": False, "message": "Email not found."}), 404
        cfg = get_config()
        if cfg.has_vt_key():
            # Re-queue failed/halted items for this email
            for item in email_obj.get("vt_lookups", []):
                if item["status"] in ("failed", "halted"):
                    db.update_vt_item(item["id"], status="pending", next_attempt_at=0, error_message="")
            if scanner.is_running():
                scanner._ensure_vt_worker_started()
        info = scanner.recompute_email_verdict(email_id)
        return jsonify({"ok": True, "result": info})

    @app.route("/api/settings", methods=["POST"])
    @login_required
    def api_save_settings():
        payload = request.get_json(silent=True) or {}
        current = get_config()
        old_has_vt = current.has_vt_key()
        old_vt_key = current.vt_api_key
        try:
            updated = validate_and_apply_settings(current, payload)
            write_env_file(updated.to_env_dict(), updated.env_path)
            set_config(updated)
            g.config = updated
        except ConfigValidationError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 400
        except OSError:
            return jsonify({"ok": False, "message": "Failed to write .env configuration file."}), 500

        # Apply VirusTotal key changes live without restart
        if updated.vt_api_key != old_vt_key or updated.has_vt_key() != old_has_vt:
            scanner.on_vt_key_changed(updated.has_vt_key())

        return jsonify(
            {
                "ok": True,
                "message": "Settings saved securely to .env (permissions 600).",
                "settings": updated.public_dict(),
            }
        )

    @app.route("/api/settings/test-imap", methods=["POST"])
    @login_required
    def api_test_imap():
        payload = request.get_json(silent=True) or {}
        current = get_config()
        try:
            candidate = validate_and_apply_settings(current, payload)
        except ConfigValidationError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 400
        ok, message, meta = test_imap_connection(candidate, imap_factory=imap_factory)
        return jsonify({"ok": ok, "message": message, "meta": meta}), (200 if ok else 400)

    @app.route("/api/settings/test-vt", methods=["POST"])
    @login_required
    def api_test_vt():
        payload = request.get_json(silent=True) or {}
        current = get_config()
        candidate_key = str(payload.get("vt_api_key", "") or "").strip()
        if "\n" in candidate_key or "\r" in candidate_key or "\x00" in candidate_key:
            return jsonify({"ok": False, "message": "API key cannot contain newline characters."}), 400
        key_to_test = candidate_key or current.vt_api_key
        ok, message = vt_client.test_api_key(key_to_test)
        return jsonify({"ok": ok, "message": message}), (200 if ok else 400)

    @app.route("/api/settings/vt-key/remove", methods=["POST"])
    @login_required
    def api_remove_vt_key():
        current = get_config()
        payload = current.public_dict()
        payload["remove_vt_key"] = True
        updated = validate_and_apply_settings(current, payload)
        write_env_file(updated.to_env_dict(), updated.env_path)
        set_config(updated)
        scanner.on_vt_key_changed(False)
        return jsonify(
            {
                "ok": True,
                "message": "VirusTotal API key removed. Live protection switched to local-only checks.",
                "settings": updated.public_dict(),
            }
        )

    @app.route("/api/settings/password", methods=["POST"])
    @login_required
    def api_change_password():
        payload = request.get_json(silent=True) or {}
        current_pw = str(payload.get("current_password", "") or "")
        new_pw = str(payload.get("new_password", "") or "")
        confirm_pw = str(payload.get("confirm_password", "") or "")

        user = db.get_app_user()
        if not user or not verify_password(user["password_hash"], current_pw):
            return jsonify({"ok": False, "message": "Current password is incorrect."}), 400
        if len(new_pw) < MIN_PASSWORD_LENGTH:
            return jsonify(
                {"ok": False, "message": f"New password must be at least {MIN_PASSWORD_LENGTH} characters."}
            ), 400
        if new_pw != confirm_pw:
            return jsonify({"ok": False, "message": "New passwords do not match."}), 400
        if "\x00" in new_pw:
            return jsonify({"ok": False, "message": "Password contains invalid characters."}), 400

        db.set_app_user_password(hash_password(new_pw), username=user["username"])
        return jsonify({"ok": True, "message": "App password updated successfully."})

    @app.route("/api/notifications/test", methods=["POST"])
    @login_required
    def api_test_notification():
        sent = send_desktop_alert(
            "PhishGuard Lab Test Alert",
            "Desktop alerts are working on this computer.",
            urgency="normal",
        )
        return jsonify(
            {
                "ok": True,
                "desktop_sent": sent,
                "message": (
                    "Sent Ubuntu desktop notification (notify-send)."
                    if sent
                    else "notify-send is unavailable here; browser alerts can still notify when enabled."
                ),
            }
        )

    return app
