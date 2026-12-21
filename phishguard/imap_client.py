"""Read-only IMAP client with TLS verification, BODY.PEEK, UIDVALIDITY tracking, and plain opt-in."""

from __future__ import annotations

import imaplib
import re
import ssl
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .config import AppConfig

UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY\s+(\d+)", re.IGNORECASE)
UID_RE = re.compile(rb"UID\s+(\d+)", re.IGNORECASE)

IMAP_SOCKET_TIMEOUT = 20


class IMAPConfigError(ValueError):
    """Raised for invalid/insecure IMAP configuration."""


def _build_ssl_context(config: AppConfig) -> ssl.SSLContext:
    """Create a strict TLS context verifying certificates and hostname."""
    ca_path = config.resolved_ca_cert
    if ca_path is not None:
        if not ca_path.is_file():
            raise IMAPConfigError("Configured lab CA certificate file was not found.")
        ctx = ssl.create_default_context(cafile=str(ca_path))
    else:
        ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _friendly_imap_error(exc: Exception) -> str:
    """Convert raw exceptions into clear, secret-free error messages."""
    if isinstance(exc, IMAPConfigError):
        return str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return (
            "TLS certificate verification failed. If PC1 uses a self-signed lab certificate, "
            "select its certificate PEM file in Settings (never disable verification)."
        )
    if isinstance(exc, ssl.SSLError):
        return f"TLS handshake failed: {exc.reason or 'SSL error'}."
    if isinstance(exc, imaplib.IMAP4.error):
        text = str(exc)
        low = text.lower()
        if "auth" in low or "login" in low or "credential" in low or "password" in low:
            return "IMAP login failed. Check the username and password in Settings."
        return "IMAP server returned an error. Check host, folder name, and server logs."
    if isinstance(exc, TimeoutError):
        return "IMAP connection timed out. Check PC1 power, IP address, firewall, and lab switch."
    if isinstance(exc, ConnectionRefusedError):
        return "IMAP connection refused. Confirm Dovecot is running on PC1 and listening on the configured port."
    if isinstance(exc, OSError):
        return "Network error reaching the IMAP server. Check the lab interface and static IP."
    return "Unexpected IMAP error occurred."


@dataclass
class IMAPMessageItem:
    uidvalidity: int
    uid: int
    raw_bytes: bytes


class ReadOnlyIMAPClient:
    """Read-only IMAP connection manager using BODY.PEEK[] exclusively."""

    def __init__(self, config: AppConfig, imap_factory: Optional[Callable[..., object]] = None) -> None:
        self.config = config
        self._imap_factory = imap_factory
        self._conn: Optional[object] = None
        self.uidvalidity: int = 0

    def connect(self) -> int:
        """Connect, verify TLS (unless plain explicitly opted in), authenticate, and select folder read-only."""
        if not self.config.imap_host:
            raise IMAPConfigError("IMAP host is not configured.")
        if not self.config.imap_username or not self.config.imap_password:
            raise IMAPConfigError("IMAP username and password are required.")

        security = self.config.imap_security.lower()
        if security == "none" and not self.config.imap_allow_plain:
            raise IMAPConfigError(
                "Plain IMAP is disabled unless explicitly enabled with the warning opt-in."
            )

        if self._imap_factory is not None:
            conn = self._imap_factory(self.config)
        elif security == "ssl":
            ssl_ctx = _build_ssl_context(self.config)
            conn = imaplib.IMAP4_SSL(
                self.config.imap_host,
                self.config.imap_port,
                ssl_context=ssl_ctx,
                timeout=IMAP_SOCKET_TIMEOUT,
            )
        elif security == "starttls":
            ssl_ctx = _build_ssl_context(self.config)
            conn = imaplib.IMAP4(
                self.config.imap_host,
                self.config.imap_port,
                timeout=IMAP_SOCKET_TIMEOUT,
            )
            conn.starttls(ssl_context=ssl_ctx)
        else:
            # Explicit opt-in plain IMAP only
            conn = imaplib.IMAP4(
                self.config.imap_host,
                self.config.imap_port,
                timeout=IMAP_SOCKET_TIMEOUT,
            )

        self._conn = conn
        typ, _ = conn.login(self.config.imap_username, self.config.imap_password)
        if typ != "OK":
            self.close()
            raise imaplib.IMAP4.error("Authentication failed.")

        self.uidvalidity = self._select_readonly(self.config.imap_folder)
        return self.uidvalidity

    def _select_readonly(self, folder: str) -> int:
        if self._conn is None:
            raise RuntimeError("IMAP client is not connected.")
        status, data = self._conn.select(folder, readonly=True)
        if status != "OK":
            raise imaplib.IMAP4.error(f"Could not open folder '{folder}' in read-only mode.")
        # Read UIDVALIDITY from untagged response
        uidvalidity = 0
        try:
            resp_typ, resp_data = self._conn.response("UIDVALIDITY")
            if resp_data and resp_data[0]:
                val = resp_data[0]
                if isinstance(val, bytes):
                    uidvalidity = int(val.decode("ascii", errors="ignore").strip() or "0")
                else:
                    uidvalidity = int(val)
        except Exception:
            uidvalidity = 0
        if uidvalidity == 0 and data:
            for item in data:
                if isinstance(item, bytes):
                    m = UIDVALIDITY_RE.search(item)
                    if m:
                        uidvalidity = int(m.group(1))
                        break
        return uidvalidity

    def list_latest_uids(self, limit: int = 50) -> List[int]:
        """Return up to `limit` newest UIDs (descending order: newest first), including read mail."""
        if self._conn is None:
            raise RuntimeError("IMAP client is not connected.")
        status, data = self._conn.uid("SEARCH", None, "ALL")
        if status != "OK":
            raise imaplib.IMAP4.error("UID SEARCH ALL failed.")
        if not data or not data[0]:
            return []
        raw_ids = data[0].split()
        uids: List[int] = []
        for token in raw_ids:
            try:
                uids.append(int(token))
            except ValueError:
                continue
        uids.sort(reverse=True)
        return uids[: max(1, limit)]

    def list_uids_since(self, last_uid: int) -> List[int]:
        """Return UIDs strictly greater than `last_uid`, sorted newest first."""
        if self._conn is None:
            raise RuntimeError("IMAP client is not connected.")
        start_uid = max(1, int(last_uid) + 1)
        status, data = self._conn.uid("SEARCH", None, f"UID {start_uid}:*")
        if status != "OK":
            raise imaplib.IMAP4.error("UID SEARCH incremental failed.")
        if not data or not data[0]:
            return []
        uids: List[int] = []
        for token in data[0].split():
            try:
                uid = int(token)
                if uid > last_uid:
                    uids.append(uid)
            except ValueError:
                continue
        uids.sort(reverse=True)
        return uids

    def fetch_message_peek(self, uid: int) -> Optional[IMAPMessageItem]:
        """Fetch raw message bytes using BODY.PEEK[] so Seen flag is never modified."""
        if self._conn is None:
            raise RuntimeError("IMAP client is not connected.")
        status, data = self._conn.uid("FETCH", str(int(uid)), "(UID BODY.PEEK[])")
        if status != "OK" or not data:
            return None
        for entry in data:
            if isinstance(entry, tuple) and len(entry) >= 2 and isinstance(entry[1], (bytes, bytearray)):
                meta = entry[0] if isinstance(entry[0], (bytes, bytearray)) else b""
                fetched_uid = int(uid)
                m = UID_RE.search(bytes(meta))
                if m:
                    fetched_uid = int(m.group(1))
                return IMAPMessageItem(
                    uidvalidity=self.uidvalidity,
                    uid=fetched_uid,
                    raw_bytes=bytes(entry[1]),
                )
        return None

    def noop(self) -> bool:
        """Keep connection alive and check for mailbox updates."""
        if self._conn is None:
            return False
        status, _ = self._conn.noop()
        return status == "OK"

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is None:
            return
        try:
            conn.close()
        except Exception:
            pass
        try:
            conn.logout()
        except Exception:
            pass


def test_imap_connection(
    config: AppConfig, imap_factory: Optional[Callable[..., object]] = None
) -> Tuple[bool, str, dict]:
    """Test IMAP login, TLS verification, and read-only folder access."""
    client = ReadOnlyIMAPClient(config, imap_factory=imap_factory)
    try:
        uidvalidity = client.connect()
        uids = client.list_latest_uids(limit=50)
        return (
            True,
            f"Connected (read-only) to {config.imap_host}:{config.imap_port} "
            f"using {config.imap_security.upper()}. Found {len(uids)} recent message(s) "
            f"(UIDVALIDITY {uidvalidity}).",
            {"uidvalidity": uidvalidity, "recent_count": len(uids)},
        )
    except Exception as exc:
        return False, _friendly_imap_error(exc), {}
    finally:
        client.close()
