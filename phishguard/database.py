"""Thread-safe SQLite persistence for PhishGuard Lab."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_day_str(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(ts if ts is not None else time.time(), tz=timezone.utc)
    return dt.strftime("%Y-%m-%d")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS auth_users (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    username TEXT NOT NULL DEFAULT 'admin',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS imap_state (
    folder TEXT PRIMARY KEY,
    uidvalidity INTEGER NOT NULL DEFAULT 0,
    last_uid INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder TEXT NOT NULL DEFAULT 'INBOX',
    uidvalidity INTEGER NOT NULL DEFAULT 0,
    uid INTEGER NOT NULL DEFAULT 0,
    message_id TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    from_raw TEXT NOT NULL DEFAULT '',
    from_email TEXT NOT NULL DEFAULT '',
    from_domain TEXT NOT NULL DEFAULT '',
    reply_to_raw TEXT NOT NULL DEFAULT '',
    reply_to_email TEXT NOT NULL DEFAULT '',
    reply_to_domain TEXT NOT NULL DEFAULT '',
    date_header TEXT NOT NULL DEFAULT '',
    scanned_at TEXT NOT NULL,
    raw_size INTEGER NOT NULL DEFAULT 0,
    parse_complete INTEGER NOT NULL DEFAULT 1,
    parse_warnings_json TEXT NOT NULL DEFAULT '[]',
    auth_spf TEXT NOT NULL DEFAULT 'unverified',
    auth_dkim TEXT NOT NULL DEFAULT 'unverified',
    auth_dmarc TEXT NOT NULL DEFAULT 'unverified',
    auth_server_id TEXT NOT NULL DEFAULT '',
    auth_note TEXT NOT NULL DEFAULT '',
    local_score INTEGER NOT NULL DEFAULT 0,
    triggered_rules_json TEXT NOT NULL DEFAULT '[]',
    links_json TEXT NOT NULL DEFAULT '[]',
    attachments_json TEXT NOT NULL DEFAULT '[]',
    body_preview TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL DEFAULT 'Not fully checked',
    verdict_reasons_json TEXT NOT NULL DEFAULT '[]',
    vt_malicious_max INTEGER NOT NULL DEFAULT 0,
    vt_suspicious_max INTEGER NOT NULL DEFAULT 0,
    vt_state TEXT NOT NULL DEFAULT 'no_key',
    notified INTEGER NOT NULL DEFAULT 0,
    UNIQUE(folder, uidvalidity, uid)
);

CREATE INDEX IF NOT EXISTS idx_emails_verdict ON emails(verdict);
CREATE INDEX IF NOT EXISTS idx_emails_scanned_at ON emails(scanned_at DESC);
CREATE INDEX IF NOT EXISTS idx_emails_uid ON emails(folder, uidvalidity, uid DESC);

CREATE TABLE IF NOT EXISTS vt_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email_id INTEGER NOT NULL,
    indicator_type TEXT NOT NULL,   -- url | domain | ip | sha256
    indicator_value TEXT NOT NULL,
    display_value TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',  -- pending | in_progress | done | unknown | failed | not_applicable | halted
    malicious INTEGER NOT NULL DEFAULT 0,
    suspicious INTEGER NOT NULL DEFAULT 0,
    harmless INTEGER NOT NULL DEFAULT 0,
    undetected INTEGER NOT NULL DEFAULT 0,
    flagged_engines_json TEXT NOT NULL DEFAULT '[]',
    error_message TEXT NOT NULL DEFAULT '',
    from_cache INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(email_id, indicator_type, indicator_value),
    FOREIGN KEY(email_id) REFERENCES emails(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_vt_queue_status ON vt_queue(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_vt_queue_email ON vt_queue(email_id);

CREATE TABLE IF NOT EXISTS vt_cache (
    indicator_type TEXT NOT NULL,
    indicator_value TEXT NOT NULL,
    status TEXT NOT NULL,   -- done | unknown
    malicious INTEGER NOT NULL DEFAULT 0,
    suspicious INTEGER NOT NULL DEFAULT 0,
    harmless INTEGER NOT NULL DEFAULT 0,
    undetected INTEGER NOT NULL DEFAULT 0,
    flagged_engines_json TEXT NOT NULL DEFAULT '[]',
    response_summary_json TEXT NOT NULL DEFAULT '{}',
    fetched_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    PRIMARY KEY(indicator_type, indicator_value)
);

CREATE TABLE IF NOT EXISTS vt_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    requested_at REAL NOT NULL,
    day_utc TEXT NOT NULL,
    endpoint_type TEXT NOT NULL,
    http_status INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_vt_requests_time ON vt_requests(requested_at);
CREATE INDEX IF NOT EXISTS idx_vt_requests_day ON vt_requests(day_utc);

CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger_type TEXT NOT NULL,   -- start | scan_now | watch | manual_recheck
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'running',  -- running | completed | stopped | error
    emails_found INTEGER NOT NULL DEFAULT 0,
    emails_scanned INTEGER NOT NULL DEFAULT 0,
    dangerous_count INTEGER NOT NULL DEFAULT 0,
    suspicious_count INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT ''
);
"""


class Database:
    """Thread-safe SQLite repository with WAL mode and strict permissions."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA busy_timeout = 10000")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                conn.commit()
            finally:
                conn.close()
        try:
            os.chmod(str(self.db_path), 0o600)
        except OSError:
            pass

    def _execute(self, sql: str, params: Tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(sql, params)
                conn.commit()
                return cur
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # Authentication user
    # -------------------------------------------------------------------------
    def has_app_user(self) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT id FROM auth_users WHERE id = 1").fetchone()
                return row is not None
            finally:
                conn.close()

    def get_app_user(self) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT id, username, password_hash, created_at, updated_at FROM auth_users WHERE id = 1").fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def set_app_user_password(self, password_hash: str, username: str = "admin") -> None:
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute("SELECT id FROM auth_users WHERE id = 1").fetchone()
                if existing:
                    conn.execute(
                        "UPDATE auth_users SET password_hash = ?, updated_at = ? WHERE id = 1",
                        (password_hash, now),
                    )
                else:
                    conn.execute(
                        "INSERT INTO auth_users (id, username, password_hash, created_at, updated_at) VALUES (1, ?, ?, ?, ?)",
                        (username, password_hash, now, now),
                    )
                conn.commit()
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # IMAP UIDVALIDITY / UID state
    # -------------------------------------------------------------------------
    def get_imap_state(self, folder: str) -> Tuple[int, int]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT uidvalidity, last_uid FROM imap_state WHERE folder = ?",
                    (folder,),
                ).fetchone()
                if row:
                    return int(row["uidvalidity"]), int(row["last_uid"])
                return 0, 0
            finally:
                conn.close()

    def update_imap_state(self, folder: str, uidvalidity: int, last_uid: int) -> None:
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO imap_state (folder, uidvalidity, last_uid, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(folder) DO UPDATE SET
                        uidvalidity = excluded.uidvalidity,
                        last_uid = excluded.last_uid,
                        updated_at = excluded.updated_at
                    """,
                    (folder, int(uidvalidity), int(last_uid), now),
                )
                conn.commit()
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # Emails
    # -------------------------------------------------------------------------
    def upsert_email(self, record: Dict[str, Any]) -> Tuple[int, bool]:
        """Insert or update an email record by (folder, uidvalidity, uid).

        Returns (email_id, is_new).
        """
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute(
                    "SELECT id, notified FROM emails WHERE folder = ? AND uidvalidity = ? AND uid = ?",
                    (record["folder"], record["uidvalidity"], record["uid"]),
                ).fetchone()
                params = (
                    record["folder"],
                    int(record["uidvalidity"]),
                    int(record["uid"]),
                    record.get("message_id", ""),
                    record.get("subject", ""),
                    record.get("from_raw", ""),
                    record.get("from_email", ""),
                    record.get("from_domain", ""),
                    record.get("reply_to_raw", ""),
                    record.get("reply_to_email", ""),
                    record.get("reply_to_domain", ""),
                    record.get("date_header", ""),
                    record.get("scanned_at", utc_now_iso()),
                    int(record.get("raw_size", 0)),
                    1 if record.get("parse_complete", True) else 0,
                    json.dumps(record.get("parse_warnings", [])),
                    record.get("auth_spf", "unverified"),
                    record.get("auth_dkim", "unverified"),
                    record.get("auth_dmarc", "unverified"),
                    record.get("auth_server_id", ""),
                    record.get("auth_note", ""),
                    int(record.get("local_score", 0)),
                    json.dumps(record.get("triggered_rules", [])),
                    json.dumps(record.get("links", [])),
                    json.dumps(record.get("attachments", [])),
                    record.get("body_preview", ""),
                    record.get("verdict", "Not fully checked"),
                    json.dumps(record.get("verdict_reasons", [])),
                    int(record.get("vt_malicious_max", 0)),
                    int(record.get("vt_suspicious_max", 0)),
                    record.get("vt_state", "no_key"),
                )
                if existing:
                    email_id = int(existing["id"])
                    conn.execute(
                        """
                        UPDATE emails SET
                            message_id = ?, subject = ?, from_raw = ?, from_email = ?,
                            from_domain = ?, reply_to_raw = ?, reply_to_email = ?,
                            reply_to_domain = ?, date_header = ?, scanned_at = ?,
                            raw_size = ?, parse_complete = ?, parse_warnings_json = ?,
                            auth_spf = ?, auth_dkim = ?, auth_dmarc = ?,
                            auth_server_id = ?, auth_note = ?, local_score = ?,
                            triggered_rules_json = ?, links_json = ?, attachments_json = ?,
                            body_preview = ?, verdict = ?, verdict_reasons_json = ?,
                            vt_malicious_max = ?, vt_suspicious_max = ?, vt_state = ?
                        WHERE id = ?
                        """,
                        params[3:] + (email_id,),
                    )
                    conn.commit()
                    return email_id, False

                cur = conn.execute(
                    """
                    INSERT INTO emails (
                        folder, uidvalidity, uid, message_id, subject, from_raw, from_email,
                        from_domain, reply_to_raw, reply_to_email, reply_to_domain,
                        date_header, scanned_at, raw_size, parse_complete, parse_warnings_json,
                        auth_spf, auth_dkim, auth_dmarc, auth_server_id, auth_note,
                        local_score, triggered_rules_json, links_json, attachments_json,
                        body_preview, verdict, verdict_reasons_json, vt_malicious_max,
                        vt_suspicious_max, vt_state, notified
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    params,
                )
                conn.commit()
                return int(cur.lastrowid), True
            finally:
                conn.close()

    def _row_to_email(self, row: sqlite3.Row, include_detail: bool = False) -> Dict[str, Any]:
        item: Dict[str, Any] = {
            "id": int(row["id"]),
            "folder": row["folder"],
            "uidvalidity": int(row["uidvalidity"]),
            "uid": int(row["uid"]),
            "message_id": row["message_id"],
            "subject": row["subject"],
            "from_raw": row["from_raw"],
            "from_email": row["from_email"],
            "from_domain": row["from_domain"],
            "reply_to_raw": row["reply_to_raw"],
            "reply_to_email": row["reply_to_email"],
            "reply_to_domain": row["reply_to_domain"],
            "date_header": row["date_header"],
            "scanned_at": row["scanned_at"],
            "raw_size": int(row["raw_size"]),
            "parse_complete": bool(row["parse_complete"]),
            "parse_warnings": json.loads(row["parse_warnings_json"] or "[]"),
            "auth_spf": row["auth_spf"],
            "auth_dkim": row["auth_dkim"],
            "auth_dmarc": row["auth_dmarc"],
            "auth_server_id": row["auth_server_id"],
            "auth_note": row["auth_note"],
            "local_score": int(row["local_score"]),
            "triggered_rules": json.loads(row["triggered_rules_json"] or "[]"),
            "verdict": row["verdict"],
            "verdict_reasons": json.loads(row["verdict_reasons_json"] or "[]"),
            "vt_malicious_max": int(row["vt_malicious_max"]),
            "vt_suspicious_max": int(row["vt_suspicious_max"]),
            "vt_state": row["vt_state"],
            "notified": bool(row["notified"]),
        }
        if include_detail:
            item["links"] = json.loads(row["links_json"] or "[]")
            item["attachments"] = json.loads(row["attachments_json"] or "[]")
            item["body_preview"] = row["body_preview"]
        else:
            item["link_count"] = len(json.loads(row["links_json"] or "[]"))
            item["attachment_count"] = len(json.loads(row["attachments_json"] or "[]"))
        return item

    def get_email(self, email_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM emails WHERE id = ?", (int(email_id),)).fetchone()
                if not row:
                    return None
                email_obj = self._row_to_email(row, include_detail=True)
                vt_rows = conn.execute(
                    "SELECT * FROM vt_queue WHERE email_id = ? ORDER BY id ASC",
                    (int(email_id),),
                ).fetchall()
                email_obj["vt_lookups"] = [self._row_to_vt(r) for r in vt_rows]
                return email_obj
            finally:
                conn.close()

    def list_emails(
        self,
        verdict: str = "",
        search: str = "",
        sort: str = "newest",
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if verdict and verdict != "all":
            clauses.append("verdict = ?")
            params.append(verdict)
        if search:
            like = f"%{search}%"
            clauses.append(
                "(subject LIKE ? OR from_raw LIKE ? OR from_email LIKE ? OR verdict_reasons_json LIKE ? OR triggered_rules_json LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_map = {
            "newest": "uid DESC, id DESC",
            "oldest": "uid ASC, id ASC",
            "score_desc": "local_score DESC, id DESC",
            "score_asc": "local_score ASC, id DESC",
        }
        order_sql = order_map.get(sort, "uid DESC, id DESC")
        params.append(max(1, min(limit, 500)))

        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"SELECT * FROM emails {where} ORDER BY {order_sql} LIMIT ?",
                    tuple(params),
                ).fetchall()
                return [self._row_to_email(r, include_detail=False) for r in rows]
            finally:
                conn.close()

    def update_email_verdict(
        self,
        email_id: int,
        verdict: str,
        verdict_reasons: List[str],
        vt_malicious_max: int,
        vt_suspicious_max: int,
        vt_state: str,
    ) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    UPDATE emails SET
                        verdict = ?,
                        verdict_reasons_json = ?,
                        vt_malicious_max = ?,
                        vt_suspicious_max = ?,
                        vt_state = ?
                    WHERE id = ?
                    """,
                    (
                        verdict,
                        json.dumps(verdict_reasons),
                        int(vt_malicious_max),
                        int(vt_suspicious_max),
                        vt_state,
                        int(email_id),
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def mark_email_notified(self, email_id: int) -> None:
        self._execute("UPDATE emails SET notified = 1 WHERE id = ?", (int(email_id),))

    def get_summary_counts(self) -> Dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT verdict, COUNT(*) AS cnt FROM emails GROUP BY verdict"
                ).fetchall()
                counts = {
                    "Dangerous": 0,
                    "Suspicious": 0,
                    "Not fully checked": 0,
                    "No threats found": 0,
                }
                total = 0
                for row in rows:
                    v = row["verdict"]
                    c = int(row["cnt"])
                    counts[v] = c
                    total += c
                max_row = conn.execute(
                    "SELECT COALESCE(MAX(local_score), 0) AS max_score, COALESCE(AVG(local_score), 0) AS avg_score FROM emails"
                ).fetchone()
                pending_vt = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM vt_queue WHERE status IN ('pending', 'in_progress', 'halted')"
                ).fetchone()
                return {
                    "total": total,
                    "dangerous": counts.get("Dangerous", 0),
                    "suspicious": counts.get("Suspicious", 0),
                    "not_fully_checked": counts.get("Not fully checked", 0),
                    "no_threats_found": counts.get("No threats found", 0),
                    "max_score": int(max_row["max_score"]) if max_row else 0,
                    "avg_score": round(float(max_row["avg_score"]), 1) if max_row else 0.0,
                    "vt_queue_pending": int(pending_vt["cnt"]) if pending_vt else 0,
                }
            finally:
                conn.close()

    def list_all_email_ids(self) -> List[int]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT id FROM emails ORDER BY id DESC").fetchall()
                return [int(r["id"]) for r in rows]
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # VirusTotal queue
    # -------------------------------------------------------------------------
    def _row_to_vt(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": int(row["id"]),
            "email_id": int(row["email_id"]),
            "indicator_type": row["indicator_type"],
            "indicator_value": row["indicator_value"],
            "display_value": row["display_value"],
            "status": row["status"],
            "malicious": int(row["malicious"]),
            "suspicious": int(row["suspicious"]),
            "harmless": int(row["harmless"]),
            "undetected": int(row["undetected"]),
            "flagged_engines": json.loads(row["flagged_engines_json"] or "[]"),
            "error_message": row["error_message"],
            "from_cache": bool(row["from_cache"]),
            "attempts": int(row["attempts"]),
            "updated_at": row["updated_at"],
        }

    def enqueue_vt_indicator(
        self,
        email_id: int,
        indicator_type: str,
        indicator_value: str,
        display_value: str,
        status: str = "pending",
        error_message: str = "",
    ) -> None:
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                existing = conn.execute(
                    "SELECT id, status FROM vt_queue WHERE email_id = ? AND indicator_type = ? AND indicator_value = ?",
                    (int(email_id), indicator_type, indicator_value),
                ).fetchone()
                if existing:
                    # Keep terminal cache/done results; refresh not_applicable or halted when re-queued
                    if existing["status"] in ("done", "unknown") and status == "pending":
                        return
                    if status == "not_applicable":
                        conn.execute(
                            "UPDATE vt_queue SET status = 'not_applicable', display_value = ?, error_message = ?, updated_at = ? WHERE id = ?",
                            (display_value, error_message, now, int(existing["id"])),
                        )
                    elif existing["status"] in ("halted", "failed") and status == "pending":
                        conn.execute(
                            "UPDATE vt_queue SET status = 'pending', next_attempt_at = 0, error_message = '', updated_at = ? WHERE id = ?",
                            (now, int(existing["id"])),
                        )
                else:
                    conn.execute(
                        """
                        INSERT INTO vt_queue (
                            email_id, indicator_type, indicator_value, display_value,
                            status, error_message, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            int(email_id),
                            indicator_type,
                            indicator_value,
                            display_value,
                            status,
                            error_message,
                            now,
                            now,
                        ),
                    )
                conn.commit()
            finally:
                conn.close()

    def get_email_vt_lookups(self, email_id: int) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM vt_queue WHERE email_id = ? ORDER BY id ASC",
                    (int(email_id),),
                ).fetchall()
                return [self._row_to_vt(r) for r in rows]
            finally:
                conn.close()

    def claim_next_vt_item(self) -> Optional[Dict[str, Any]]:
        now_ts = time.time()
        now_iso = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT * FROM vt_queue
                    WHERE status = 'pending' AND next_attempt_at <= ?
                    ORDER BY id ASC LIMIT 1
                    """,
                    (now_ts,),
                ).fetchone()
                if not row:
                    return None
                conn.execute(
                    "UPDATE vt_queue SET status = 'in_progress', attempts = attempts + 1, updated_at = ? WHERE id = ?",
                    (now_iso, int(row["id"])),
                )
                conn.commit()
                updated = conn.execute("SELECT * FROM vt_queue WHERE id = ?", (int(row["id"]),)).fetchone()
                return self._row_to_vt(updated) if updated else None
            finally:
                conn.close()

    def update_vt_item(
        self,
        item_id: int,
        status: str,
        malicious: int = 0,
        suspicious: int = 0,
        harmless: int = 0,
        undetected: int = 0,
        flagged_engines: Optional[List[str]] = None,
        error_message: str = "",
        from_cache: bool = False,
        next_attempt_at: float = 0.0,
    ) -> None:
        now = utc_now_iso()
        self._execute(
            """
            UPDATE vt_queue SET
                status = ?, malicious = ?, suspicious = ?, harmless = ?, undetected = ?,
                flagged_engines_json = ?, error_message = ?, from_cache = ?,
                next_attempt_at = ?, updated_at = ?
            WHERE id = ?
            """,
            (
                status,
                int(malicious),
                int(suspicious),
                int(harmless),
                int(undetected),
                json.dumps(flagged_engines or []),
                error_message,
                1 if from_cache else 0,
                float(next_attempt_at),
                now,
                int(item_id),
            ),
        )

    def halt_pending_vt_items(self) -> int:
        """Halt in-progress/pending queued VT lookups when protection stops."""
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    UPDATE vt_queue
                    SET status = 'halted', error_message = 'Stopped by user before lookup completed.', updated_at = ?
                    WHERE status IN ('pending', 'in_progress')
                    """,
                    (now,),
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def resume_halted_vt_items(self) -> int:
        """Move halted VT items back to pending when protection restarts with a key."""
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    UPDATE vt_queue
                    SET status = 'pending', next_attempt_at = 0, error_message = '', updated_at = ?
                    WHERE status = 'halted'
                    """,
                    (now,),
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def requeue_for_new_vt_key(self) -> int:
        """When a VT API key is added/replaced, requeue halted/failed items."""
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    UPDATE vt_queue
                    SET status = 'pending', attempts = 0, next_attempt_at = 0, error_message = '', updated_at = ?
                    WHERE status IN ('halted', 'failed')
                    """,
                    (now,),
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def get_vt_queue_stats(self) -> Dict[str, int]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM vt_queue GROUP BY status"
                ).fetchall()
                stats = {
                    "pending": 0,
                    "in_progress": 0,
                    "done": 0,
                    "unknown": 0,
                    "failed": 0,
                    "halted": 0,
                    "not_applicable": 0,
                    "cache_hits": 0,
                }
                for row in rows:
                    stats[row["status"]] = int(row["cnt"])
                ch = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM vt_queue WHERE from_cache = 1"
                ).fetchone()
                stats["cache_hits"] = int(ch["cnt"]) if ch else 0
                return stats
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # VirusTotal cache
    # -------------------------------------------------------------------------
    def get_vt_cache(self, indicator_type: str, indicator_value: str) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM vt_cache WHERE indicator_type = ? AND indicator_value = ?",
                    (indicator_type, indicator_value),
                ).fetchone()
                if not row:
                    return None
                if float(row["expires_at"]) <= now:
                    conn.execute(
                        "DELETE FROM vt_cache WHERE indicator_type = ? AND indicator_value = ?",
                        (indicator_type, indicator_value),
                    )
                    conn.commit()
                    return None
                return {
                    "status": row["status"],
                    "malicious": int(row["malicious"]),
                    "suspicious": int(row["suspicious"]),
                    "harmless": int(row["harmless"]),
                    "undetected": int(row["undetected"]),
                    "flagged_engines": json.loads(row["flagged_engines_json"] or "[]"),
                    "fetched_at": float(row["fetched_at"]),
                    "expires_at": float(row["expires_at"]),
                }
            finally:
                conn.close()

    def set_vt_cache(
        self,
        indicator_type: str,
        indicator_value: str,
        status: str,
        malicious: int,
        suspicious: int,
        harmless: int,
        undetected: int,
        flagged_engines: List[str],
        ttl_seconds: int,
    ) -> None:
        now = time.time()
        expires = now + max(60, int(ttl_seconds))
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO vt_cache (
                        indicator_type, indicator_value, status, malicious, suspicious,
                        harmless, undetected, flagged_engines_json, response_summary_json,
                        fetched_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)
                    ON CONFLICT(indicator_type, indicator_value) DO UPDATE SET
                        status = excluded.status,
                        malicious = excluded.malicious,
                        suspicious = excluded.suspicious,
                        harmless = excluded.harmless,
                        undetected = excluded.undetected,
                        flagged_engines_json = excluded.flagged_engines_json,
                        fetched_at = excluded.fetched_at,
                        expires_at = excluded.expires_at
                    """,
                    (
                        indicator_type,
                        indicator_value,
                        status,
                        int(malicious),
                        int(suspicious),
                        int(harmless),
                        int(undetected),
                        json.dumps(flagged_engines),
                        now,
                        expires,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # VirusTotal persistent rate-limit tracking
    # -------------------------------------------------------------------------
    def record_vt_request(self, endpoint_type: str, http_status: int) -> None:
        now = time.time()
        day = utc_day_str(now)
        self._execute(
            "INSERT INTO vt_requests (requested_at, day_utc, endpoint_type, http_status) VALUES (?, ?, ?, ?)",
            (now, day, endpoint_type, int(http_status)),
        )

    def get_vt_quota_usage(self) -> Dict[str, Any]:
        now = time.time()
        minute_ago = now - 60.0
        day = utc_day_str(now)
        with self._lock:
            conn = self._connect()
            try:
                min_rows = conn.execute(
                    "SELECT requested_at FROM vt_requests WHERE requested_at >= ? ORDER BY requested_at ASC",
                    (minute_ago,),
                ).fetchall()
                day_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM vt_requests WHERE day_utc = ?",
                    (day,),
                ).fetchone()
                oldest_in_min = float(min_rows[0]["requested_at"]) if min_rows else None
                return {
                    "last_minute": len(min_rows),
                    "today": int(day_row["cnt"]) if day_row else 0,
                    "day_utc": day,
                    "oldest_in_minute": oldest_in_min,
                }
            finally:
                conn.close()

    # -------------------------------------------------------------------------
    # Scan history
    # -------------------------------------------------------------------------
    def start_scan_run(self, trigger_type: str) -> int:
        now = utc_now_iso()
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "INSERT INTO scan_history (trigger_type, started_at, status) VALUES (?, ?, 'running')",
                    (trigger_type, now),
                )
                conn.commit()
                return int(cur.lastrowid)
            finally:
                conn.close()

    def finish_scan_run(
        self,
        run_id: int,
        status: str,
        emails_found: int,
        emails_scanned: int,
        dangerous_count: int,
        suspicious_count: int,
        message: str = "",
    ) -> None:
        now = utc_now_iso()
        self._execute(
            """
            UPDATE scan_history SET
                finished_at = ?, status = ?, emails_found = ?, emails_scanned = ?,
                dangerous_count = ?, suspicious_count = ?, message = ?
            WHERE id = ?
            """,
            (
                now,
                status,
                int(emails_found),
                int(emails_scanned),
                int(dangerous_count),
                int(suspicious_count),
                message,
                int(run_id),
            ),
        )

    def list_scan_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    "SELECT * FROM scan_history ORDER BY id DESC LIMIT ?",
                    (max(1, min(limit, 200)),),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()
