"""Central configuration, detection rule weights, parser limits, and safe .env I/O."""

from __future__ import annotations

import logging
import os
import re
import secrets
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Mapping, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_PATH = PROJECT_ROOT / ".env"

# =============================================================================
# Local detection rule weights (0-100, summed and capped at 100).
# Each rule is counted at most once per email.
# =============================================================================
RULE_WEIGHTS: Dict[str, int] = {
    "ip_url": 35,
    "mismatched_link_text": 30,
    "lookalike_or_punycode": 30,
    "risky_or_double_extension": 40,
    "urgent_or_password_language": 20,
    "reply_to_mismatch": 15,
    "url_shortener": 15,
}

RULE_LABELS: Dict[str, str] = {
    "ip_url": "Link points directly to an IP address",
    "mismatched_link_text": "Visible link text shows a different domain than the actual link",
    "lookalike_or_punycode": "Link or sender uses a lookalike or punycode domain",
    "risky_or_double_extension": "Attachment has a risky or double file extension",
    "urgent_or_password_language": "Message uses urgent or password-requesting language",
    "reply_to_mismatch": "Reply-To address uses a different domain than the sender",
    "url_shortener": "Link uses a URL shortener that hides the destination",
}

MAX_LOCAL_SCORE = 100
DANGEROUS_SCORE_THRESHOLD = 70
SUSPICIOUS_SCORE_THRESHOLD = 35
DANGEROUS_VT_MALICIOUS_THRESHOLD = 3

# =============================================================================
# Scanning & parsing safety limits
# =============================================================================
SCAN_BATCH_LIMIT = 50
MAX_EMAIL_BYTES = 15 * 1024 * 1024       # 15 MB raw email limit
MAX_MIME_PARTS = 50                      # Max MIME parts per email (including nested)
MAX_ATTACHMENTS = 20                     # Max attachments inspected per email
MAX_ATTACHMENT_HASH_BYTES = 10 * 1024 * 1024  # 10 MB max attachment read for hashing
MAX_NESTING_DEPTH = 3                    # Max .eml / message/rfc822 nesting depth
MAX_HTML_PARSE_BYTES = 2 * 1024 * 1024   # 2 MB HTML body/attachment parse cap
MAX_TEXT_EXTRACT_CHARS = 200_000         # 200k characters extracted text cap
MAX_URLS_EXTRACTED = 100                 # Max unique URLs extracted per email
MAX_PREVIEW_CHARS = 10_000               # Max plain-text preview stored in DB

# =============================================================================
# VirusTotal API v3 rate limits & cache TTLs
# =============================================================================
VT_BASE_URL = "https://www.virustotal.com/api/v3"
VT_RATE_PER_MINUTE = 4
VT_RATE_PER_DAY = 500
VT_REQUEST_TIMEOUT_SECONDS = 20
VT_CACHE_TTL_KNOWN_SECONDS = 24 * 3600      # 24 hours for known indicators
VT_CACHE_TTL_UNKNOWN_SECONDS = 6 * 3600     # 6 hours for 404/unknown indicators
VT_MAX_RETRIES = 3

# Internal / private domain suffixes that must NEVER be sent to VirusTotal
DEFAULT_INTERNAL_SUFFIXES: Tuple[str, ...] = (
    ".local",
    ".lan",
    ".lab",
    ".internal",
    ".home",
    ".home.arpa",
    ".arpa",
    ".corp",
    ".localdomain",
    ".test",
    ".invalid",
    ".example",
)

DEFAULT_INTERNAL_DOMAINS: Tuple[str, ...] = (
    "lab.local",
    "corp.lab",
    "home.arpa",
)

# Valid hostnames allowed in the HTTP Host header (DNS rebinding protection)
DEFAULT_APP_HOST = "127.0.0.1"
DEFAULT_APP_PORT = 5000

VALID_IMAP_SECURITY = ("ssl", "starttls", "none")

# Keys managed by PhishGuard in .env
ENV_KEYS: Tuple[str, ...] = (
    "APP_HOST",
    "APP_PORT",
    "SECRET_KEY",
    "DB_PATH",
    "LOG_PATH",
    "IMAP_HOST",
    "IMAP_PORT",
    "IMAP_SECURITY",
    "IMAP_ALLOW_PLAIN",
    "IMAP_CA_CERT",
    "IMAP_USERNAME",
    "IMAP_PASSWORD",
    "IMAP_FOLDER",
    "IMAP_POLL_INTERVAL",
    "TRUSTED_AUTH_SERVER_ID",
    "INTERNAL_DOMAINS",
    "VT_API_KEY",
    "VT_SUBMIT_UNKNOWN_URLS",
    "DESKTOP_NOTIFICATIONS",
)

SECRET_ENV_KEYS = frozenset({"SECRET_KEY", "IMAP_PASSWORD", "VT_API_KEY"})


class ConfigValidationError(ValueError):
    """Raised when a configuration value fails validation."""


def reject_control_chars(value: str, field_name: str) -> str:
    """Reject CR, LF, and NUL characters to prevent .env / header injection."""
    if not isinstance(value, str):
        raise ConfigValidationError(f"{field_name} must be text.")
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ConfigValidationError(
            f"{field_name} cannot contain newline or null characters."
        )
    return value


def _parse_bool(value: Optional[str], default: bool = False) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _parse_int(value: Optional[str], default: int, min_val: int, max_val: int, name: str) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        num = int(str(value).strip())
    except ValueError as exc:
        raise ConfigValidationError(f"{name} must be a whole number.") from exc
    if not (min_val <= num <= max_val):
        raise ConfigValidationError(f"{name} must be between {min_val} and {max_val}.")
    return num


def _decode_env_value(raw: str) -> str:
    """Decode a single .env value supporting single quotes, double quotes, and escapes."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
        # Inside single quotes, we support '\'' escaping generated by _encode_env_value
        inner = raw[1:-1]
        return inner.replace("'\\''", "'")
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        out: List[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in ('\\', '"', "$", "`"):
                    out.append(nxt)
                    i += 2
                    continue
            out.append(ch)
            i += 1
        return "".join(out)
    # Unquoted: strip trailing inline comment preceded by whitespace
    comment_match = re.search(r"\s+#.*$", raw)
    if comment_match:
        raw = raw[: comment_match.start()].rstrip()
    return raw


def _encode_env_value(value: str, field_name: str) -> str:
    """Safely encode a value for .env so special characters never break parsing or shell use."""
    reject_control_chars(value, field_name)
    if value == "":
        return ""
    # Always single-quote values containing whitespace, shell metacharacters, or quotes
    if re.search(r"[^A-Za-z0-9._:/@\-+]", value):
        escaped = value.replace("'", "'\\''")
        return f"'{escaped}'"
    return value


def read_env_file(env_path: Path = DEFAULT_ENV_PATH) -> Dict[str, str]:
    """Read key=value pairs from a .env file without executing it."""
    data: Dict[str, str] = {}
    if not env_path.exists():
        return data
    content = env_path.read_text(encoding="utf-8", errors="replace")
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].strip()
        if "=" not in stripped:
            continue
        key, raw_val = stripped.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            continue
        val = _decode_env_value(raw_val)
        data[key] = val.replace("\r", "").replace("\n", "").replace("\x00", "")
    return data


def write_env_file(values: Mapping[str, str], env_path: Path = DEFAULT_ENV_PATH) -> None:
    """Atomically write .env with mode 0600, preserving safe escaping and rejecting newlines."""
    validated: Dict[str, str] = {}
    for key, val in values.items():
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ConfigValidationError(f"Invalid configuration key: {key}")
        str_val = "" if val is None else str(val)
        reject_control_chars(str_val, key)
        validated[key] = str_val

    lines = [
        "# PhishGuard Lab configuration (managed securely - mode 600).",
        "# Do not commit this file to version control.",
        "",
    ]
    seen = set()
    for key in ENV_KEYS:
        if key in validated:
            lines.append(f"{key}={_encode_env_value(validated[key], key)}")
            seen.add(key)
    for key in sorted(validated.keys()):
        if key not in seen:
            lines.append(f"{key}={_encode_env_value(validated[key], key)}")
    lines.append("")
    payload = "\n".join(lines).encode("utf-8")

    env_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".env.tmp.", dir=str(env_path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except AttributeError:
            pass
        os.write(fd, payload)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(str(tmp_path), str(env_path))
        try:
            os.chmod(str(env_path), 0o600)
        except OSError:
            pass
    except Exception:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def parse_internal_domains(raw: str) -> List[str]:
    """Parse a comma-separated list of internal domains into normalized lowercase values."""
    result: List[str] = []
    for part in (raw or "").split(","):
        d = part.strip().lower().lstrip("*.").rstrip(".")
        if d and d not in result:
            result.append(d)
    return result


def resolve_path(path_value: str, base_dir: Path = PROJECT_ROOT) -> Path:
    p = Path(path_value)
    return p if p.is_absolute() else (base_dir / p)


@dataclass
class AppConfig:
    """Runtime configuration snapshot loaded from .env."""

    env_path: Path = DEFAULT_ENV_PATH
    app_host: str = DEFAULT_APP_HOST
    app_port: int = DEFAULT_APP_PORT
    secret_key: str = ""
    db_path: str = "data/phishguard.db"
    log_path: str = "logs/phishguard.log"

    imap_host: str = ""
    imap_port: int = 993
    imap_security: str = "ssl"
    imap_allow_plain: bool = False
    imap_ca_cert: str = ""
    imap_username: str = ""
    imap_password: str = ""
    imap_folder: str = "INBOX"
    imap_poll_interval: int = 5

    trusted_auth_server_id: str = ""
    internal_domains: List[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL_DOMAINS))

    vt_api_key: str = ""
    vt_submit_unknown_urls: bool = False
    desktop_notifications: bool = True

    @property
    def resolved_db_path(self) -> Path:
        return resolve_path(self.db_path)

    @property
    def resolved_log_path(self) -> Path:
        return resolve_path(self.log_path)

    @property
    def resolved_ca_cert(self) -> Optional[Path]:
        if not self.imap_ca_cert.strip():
            return None
        return resolve_path(self.imap_ca_cert.strip())

    def has_imap_config(self) -> bool:
        return bool(self.imap_host and self.imap_username and self.imap_password)

    def has_vt_key(self) -> bool:
        return bool(self.vt_api_key.strip())

    def allowed_hosts(self) -> set[str]:
        return {
            f"127.0.0.1:{self.app_port}",
            f"localhost:{self.app_port}",
            "127.0.0.1",
            "localhost",
        }

    def to_env_dict(self) -> Dict[str, str]:
        return {
            "APP_HOST": self.app_host,
            "APP_PORT": str(self.app_port),
            "SECRET_KEY": self.secret_key,
            "DB_PATH": self.db_path,
            "LOG_PATH": self.log_path,
            "IMAP_HOST": self.imap_host,
            "IMAP_PORT": str(self.imap_port),
            "IMAP_SECURITY": self.imap_security,
            "IMAP_ALLOW_PLAIN": "true" if self.imap_allow_plain else "false",
            "IMAP_CA_CERT": self.imap_ca_cert,
            "IMAP_USERNAME": self.imap_username,
            "IMAP_PASSWORD": self.imap_password,
            "IMAP_FOLDER": self.imap_folder,
            "IMAP_POLL_INTERVAL": str(self.imap_poll_interval),
            "TRUSTED_AUTH_SERVER_ID": self.trusted_auth_server_id,
            "INTERNAL_DOMAINS": ",".join(self.internal_domains),
            "VT_API_KEY": self.vt_api_key,
            "VT_SUBMIT_UNKNOWN_URLS": "true" if self.vt_submit_unknown_urls else "false",
            "DESKTOP_NOTIFICATIONS": "true" if self.desktop_notifications else "false",
        }

    def public_dict(self) -> Dict[str, object]:
        """Return safe settings for UI/API responses with zero secrets."""
        return {
            "app_host": self.app_host,
            "app_port": self.app_port,
            "imap_host": self.imap_host,
            "imap_port": self.imap_port,
            "imap_security": self.imap_security,
            "imap_allow_plain": self.imap_allow_plain,
            "imap_ca_cert": self.imap_ca_cert,
            "imap_username": self.imap_username,
            "imap_password_set": bool(self.imap_password),
            "imap_folder": self.imap_folder,
            "imap_poll_interval": self.imap_poll_interval,
            "trusted_auth_server_id": self.trusted_auth_server_id,
            "internal_domains": ", ".join(self.internal_domains),
            "vt_api_key_set": bool(self.vt_api_key),
            "vt_submit_unknown_urls": self.vt_submit_unknown_urls,
            "desktop_notifications": self.desktop_notifications,
        }


def load_config(env_path: Path = DEFAULT_ENV_PATH, ensure_secret: bool = True) -> AppConfig:
    """Load configuration from .env (with optional env var overrides for non-file tests)."""
    file_vals = read_env_file(env_path)
    merged: Dict[str, str] = {}
    for key in ENV_KEYS:
        if key in file_vals:
            merged[key] = file_vals[key]
        elif key in os.environ:
            merged[key] = os.environ[key]

    secret_key = merged.get("SECRET_KEY", "").strip()
    if ensure_secret and not secret_key:
        secret_key = secrets.token_hex(32)
        merged["SECRET_KEY"] = secret_key
        # Persist generated SECRET_KEY safely if .env exists or on first boot
        save_vals = dict(file_vals)
        save_vals["SECRET_KEY"] = secret_key
        save_vals.setdefault("APP_HOST", DEFAULT_APP_HOST)
        save_vals.setdefault("APP_PORT", str(DEFAULT_APP_PORT))
        try:
            write_env_file(save_vals, env_path)
        except OSError:
            pass

    app_port = _parse_int(merged.get("APP_PORT"), DEFAULT_APP_PORT, 1, 65535, "APP_PORT")
    imap_port = _parse_int(merged.get("IMAP_PORT"), 993, 1, 65535, "IMAP_PORT")
    imap_poll_interval = _parse_int(
        merged.get("IMAP_POLL_INTERVAL"), 5, 2, 300, "IMAP_POLL_INTERVAL"
    )
    imap_security = (merged.get("IMAP_SECURITY") or "ssl").strip().lower()
    if imap_security not in VALID_IMAP_SECURITY:
        imap_security = "ssl"

    raw_domains = merged.get("INTERNAL_DOMAINS")
    if raw_domains is None:
        internal_domains = list(DEFAULT_INTERNAL_DOMAINS)
    else:
        internal_domains = parse_internal_domains(raw_domains)

    # Always force listening on 127.0.0.1 for security
    return AppConfig(
        env_path=env_path,
        app_host=DEFAULT_APP_HOST,
        app_port=app_port,
        secret_key=secret_key,
        db_path=merged.get("DB_PATH") or "data/phishguard.db",
        log_path=merged.get("LOG_PATH") or "logs/phishguard.log",
        imap_host=merged.get("IMAP_HOST", "").strip(),
        imap_port=imap_port,
        imap_security=imap_security,
        imap_allow_plain=_parse_bool(merged.get("IMAP_ALLOW_PLAIN"), False),
        imap_ca_cert=merged.get("IMAP_CA_CERT", "").strip(),
        imap_username=merged.get("IMAP_USERNAME", "").strip(),
        imap_password=merged.get("IMAP_PASSWORD", ""),
        imap_folder=merged.get("IMAP_FOLDER", "INBOX").strip() or "INBOX",
        imap_poll_interval=imap_poll_interval,
        trusted_auth_server_id=merged.get("TRUSTED_AUTH_SERVER_ID", "").strip(),
        internal_domains=internal_domains,
        vt_api_key=merged.get("VT_API_KEY", "").strip(),
        vt_submit_unknown_urls=_parse_bool(merged.get("VT_SUBMIT_UNKNOWN_URLS"), False),
        desktop_notifications=_parse_bool(merged.get("DESKTOP_NOTIFICATIONS"), True),
    )


def validate_and_apply_settings(
    current: AppConfig,
    payload: Mapping[str, object],
) -> AppConfig:
    """Validate user-submitted settings, enforce security rules, and return updated config."""

    def _str(name: str, default: str = "") -> str:
        val = payload.get(name, default)
        if val is None:
            return ""
        return reject_control_chars(str(val), name)

    imap_host = _str("imap_host", current.imap_host).strip()
    if imap_host and not re.fullmatch(r"[A-Za-z0-9._:\-\[\]]+", imap_host):
        raise ConfigValidationError("IMAP host contains invalid characters.")

    imap_port = _parse_int(
        str(payload.get("imap_port", current.imap_port)),
        current.imap_port,
        1,
        65535,
        "IMAP port",
    )

    imap_security = _str("imap_security", current.imap_security).strip().lower()
    if imap_security not in VALID_IMAP_SECURITY:
        raise ConfigValidationError("IMAP security must be 'ssl', 'starttls', or 'none'.")

    imap_allow_plain = _parse_bool(
        str(payload.get("imap_allow_plain", current.imap_allow_plain)), False
    )
    if imap_security == "none" and not imap_allow_plain:
        raise ConfigValidationError(
            "Plain unencrypted IMAP requires explicitly checking the warning opt-in box."
        )

    imap_ca_cert = _str("imap_ca_cert", current.imap_ca_cert).strip()
    if imap_ca_cert:
        cert_path = resolve_path(imap_ca_cert)
        if not cert_path.is_file():
            raise ConfigValidationError("Selected lab CA certificate file does not exist.")

    imap_username = _str("imap_username", current.imap_username).strip()
    imap_folder = _str("imap_folder", current.imap_folder).strip() or "INBOX"
    imap_poll_interval = _parse_int(
        str(payload.get("imap_poll_interval", current.imap_poll_interval)),
        current.imap_poll_interval,
        2,
        300,
        "Poll interval",
    )

    # Security rule: changing IMAP host or port requires re-entering the mail password
    host_changed = imap_host.lower() != current.imap_host.lower()
    port_changed = imap_port != current.imap_port
    new_imap_password = _str("imap_password", "")
    if (host_changed or port_changed) and (current.imap_host or current.imap_password):
        if not new_imap_password:
            raise ConfigValidationError(
                "Changing the IMAP host or port requires re-entering the mail password."
            )
    imap_password = new_imap_password if new_imap_password != "" else current.imap_password

    trusted_auth_server_id = _str(
        "trusted_auth_server_id", current.trusted_auth_server_id
    ).strip()
    if trusted_auth_server_id and not re.fullmatch(
        r"[A-Za-z0-9._\-]+", trusted_auth_server_id
    ):
        raise ConfigValidationError("Trusted server ID contains invalid characters.")

    raw_domains = _str("internal_domains", ",".join(current.internal_domains))
    internal_domains = parse_internal_domains(raw_domains)

    # VirusTotal API key management: keep, replace, or remove without restart
    remove_vt_key = _parse_bool(str(payload.get("remove_vt_key", False)), False)
    new_vt_key = _str("vt_api_key", "").strip()
    if remove_vt_key:
        vt_api_key = ""
    elif new_vt_key:
        if len(new_vt_key) < 16 or not re.fullmatch(r"[A-Za-z0-9_\-]+", new_vt_key):
            raise ConfigValidationError(
                "VirusTotal API key format looks invalid (expected alphanumeric string)."
            )
        vt_api_key = new_vt_key
    else:
        vt_api_key = current.vt_api_key

    vt_submit_unknown_urls = _parse_bool(
        str(payload.get("vt_submit_unknown_urls", current.vt_submit_unknown_urls)),
        False,
    )
    desktop_notifications = _parse_bool(
        str(payload.get("desktop_notifications", current.desktop_notifications)),
        True,
    )

    return AppConfig(
        env_path=current.env_path,
        app_host=DEFAULT_APP_HOST,
        app_port=current.app_port,
        secret_key=current.secret_key,
        db_path=current.db_path,
        log_path=current.log_path,
        imap_host=imap_host,
        imap_port=imap_port,
        imap_security=imap_security,
        imap_allow_plain=imap_allow_plain if imap_security == "none" else False,
        imap_ca_cert=imap_ca_cert,
        imap_username=imap_username,
        imap_password=imap_password,
        imap_folder=imap_folder,
        imap_poll_interval=imap_poll_interval,
        trusted_auth_server_id=trusted_auth_server_id,
        internal_domains=internal_domains,
        vt_api_key=vt_api_key,
        vt_submit_unknown_urls=vt_submit_unknown_urls,
        desktop_notifications=desktop_notifications,
    )


class SecretRedactingFilter(logging.Filter):
    """Ensure secrets are never written to application logs."""

    def __init__(self, get_secrets_fn=None) -> None:
        super().__init__()
        self._get_secrets_fn = get_secrets_fn

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            secrets_to_hide: List[str] = []
            if self._get_secrets_fn is not None:
                for val in self._get_secrets_fn():
                    if val and len(val) >= 4:
                        secrets_to_hide.append(val)
            if secrets_to_hide:
                msg = record.getMessage()
                for secret in secrets_to_hide:
                    if secret in msg:
                        msg = msg.replace(secret, "[REDACTED]")
                record.msg = msg
                record.args = ()
        except Exception:
            pass
        return True


def configure_logging(log_path: Path, get_secrets_fn=None) -> logging.Logger:
    """Configure a secret-redacting rotating file logger + console logger."""
    logger = logging.getLogger("phishguard")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    redactor = SecretRedactingFilter(get_secrets_fn=get_secrets_fn)

    try:
        from logging.handlers import RotatingFileHandler

        fh = RotatingFileHandler(
            str(log_path), maxBytes=2 * 1024 * 1024, backupCount=3, encoding="utf-8"
        )
        fh.setFormatter(formatter)
        fh.addFilter(redactor)
        logger.addHandler(fh)
        try:
            os.chmod(str(log_path), 0o600)
        except OSError:
            pass
    except OSError:
        pass

    sh = logging.StreamHandler()
    sh.setFormatter(formatter)
    sh.addFilter(redactor)
    logger.addHandler(sh)
    return logger
