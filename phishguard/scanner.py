"""Background scanner orchestration: IMAP watcher, local detection, VirusTotal queue worker."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .config import AppConfig, SCAN_BATCH_LIMIT, VT_MAX_RETRIES
from .database import Database, utc_now_iso
from .detector import determine_verdict, run_local_detection
from .email_parser import parse_raw_email
from .imap_client import ReadOnlyIMAPClient, _friendly_imap_error
from .notifications import send_desktop_alert
from .virustotal import VirusTotalClient, extract_vt_indicators

logger = logging.getLogger("phishguard.scanner")


class ProtectionScanner:
    """Coordinates read-only IMAP scanning and VirusTotal lookup queue.

    Protection is ALWAYS OFF at launch until the user clicks Start Protection or Scan Now.
    Clicking Stop immediately halts IMAP watching AND queued VirusTotal lookups.
    """

    def __init__(
        self,
        db: Database,
        get_config_fn: Callable[[], AppConfig],
        vt_client: VirusTotalClient,
        imap_factory: Optional[Callable[..., object]] = None,
        notify_fn: Optional[Callable[[str, str], bool]] = None,
    ) -> None:
        self.db = db
        self._get_config = get_config_fn
        self.vt_client = vt_client
        self._imap_factory = imap_factory
        self._notify_fn = notify_fn or (lambda title, msg: send_desktop_alert(title, msg))

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._stop_event.set()  # OFF at launch
        self._scan_now_event = threading.Event()

        self._imap_thread: Optional[threading.Thread] = None
        self._vt_thread: Optional[threading.Thread] = None

        self._status: Dict[str, Any] = {
            "running": False,
            "state": "off",  # off | connecting | scanning | watching | reconnecting | stopped | error
            "message": "Protection is OFF. Click Start Protection to scan your inbox.",
            "progress_current": 0,
            "progress_total": 0,
            "last_scan_at": None,
            "last_error": "",
            "vt_worker_state": "off",
            "vt_worker_message": "",
            "recent_dangerous_alerts": [],
        }

    def is_running(self) -> bool:
        with self._lock:
            return bool(self._status["running"])

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            snap = dict(self._status)
            snap["recent_dangerous_alerts"] = list(self._status["recent_dangerous_alerts"])
        snap["vt_quota"] = self.db.get_vt_quota_usage()
        snap["vt_queue"] = self.db.get_vt_queue_stats()
        return snap

    def _set_status(self, **kwargs: Any) -> None:
        with self._lock:
            self._status.update(kwargs)

    def start(self) -> Dict[str, Any]:
        """Start continuous protection: scan latest 50 inbox emails, then watch for new mail."""
        config = self._get_config()
        if not config.has_imap_config():
            msg = "IMAP settings are incomplete. Configure host, username, and password in Settings first."
            self._set_status(state="error", message=msg, last_error=msg)
            return {"ok": False, "message": msg}

        with self._lock:
            if self._status["running"]:
                return {"ok": True, "message": "Protection is already running."}
            self._stop_event.clear()
            self._scan_now_event.clear()
            self._status.update(
                running=True,
                state="connecting",
                message="Connecting to mail server...",
                last_error="",
                progress_current=0,
                progress_total=0,
            )

        # Resume any previously halted VT items if a key is configured
        if config.has_vt_key():
            self.db.resume_halted_vt_items()
            self._ensure_vt_worker_started()

        t = threading.Thread(target=self._imap_loop, name="phishguard-imap", daemon=True)
        self._imap_thread = t
        t.start()
        return {"ok": True, "message": "Protection started."}

    def stop(self) -> Dict[str, Any]:
        """Stop protection and halt queued VirusTotal lookups immediately."""
        with self._lock:
            self._stop_event.set()
            self._scan_now_event.clear()
            self._status.update(
                running=False,
                state="stopped",
                message="Protection stopped. Queued VirusTotal lookups have been halted.",
                vt_worker_state="halted",
                vt_worker_message="Halted by Stop.",
            )

        halted = self.db.halt_pending_vt_items()
        # Re-evaluate emails with halted items so verdicts reflect halted state immediately
        for eid in self.db.list_all_email_ids():
            self.recompute_email_verdict(eid)
        return {
            "ok": True,
            "message": f"Protection stopped. Halted {halted} queued VirusTotal lookup(s).",
            "halted": halted,
        }

    def scan_now(self) -> Dict[str, Any]:
        """Trigger an immediate scan of the latest 50 inbox emails."""
        config = self._get_config()
        if not config.has_imap_config():
            msg = "IMAP settings are incomplete. Configure host, username, and password in Settings first."
            self._set_status(last_error=msg)
            return {"ok": False, "message": msg}

        if self.is_running():
            self._scan_now_event.set()
            return {"ok": True, "message": "Immediate scan requested."}

        # Perform a single one-shot scan batch in the background without leaving watch mode on
        with self._lock:
            if self._status["state"] == "scanning":
                return {"ok": True, "message": "A scan is already in progress."}
            self._stop_event.clear()
            self._status.update(
                running=True,
                state="scanning",
                message="Running one-time scan of latest 50 emails...",
                last_error="",
                progress_current=0,
                progress_total=0,
            )

        if config.has_vt_key():
            self.db.resume_halted_vt_items()
            self._ensure_vt_worker_started()

        def _one_shot() -> None:
            try:
                self._run_single_batch("scan_now")
            finally:
                with self._lock:
                    if not self._stop_event.is_set():
                        # Stay off after one-time Scan Now so watch mode only runs via Start Protection
                        self._stop_event.set()
                        self._status["running"] = False
                        if self._status["state"] != "error":
                            self._status["state"] = "off"
                            self._status["message"] = "One-time scan completed. Protection is OFF."

        t = threading.Thread(target=_one_shot, name="phishguard-scan-now", daemon=True)
        self._imap_thread = t
        t.start()
        return {"ok": True, "message": "One-time scan started."}

    def on_vt_key_changed(self, has_key: bool) -> None:
        """Apply VirusTotal API key add/replace/remove live without restarting the server."""
        self.vt_client.clear_invalid_key_flag()
        if not has_key:
            self.db.halt_pending_vt_items()
            self._set_status(vt_worker_state="no_key", vt_worker_message="No VirusTotal API key configured.")
        else:
            self.db.requeue_for_new_vt_key()
            if self.is_running():
                self._ensure_vt_worker_started()
            else:
                self._set_status(
                    vt_worker_state="ready",
                    vt_worker_message="API key saved. Start Protection or Scan Now to run lookups.",
                )

        # Immediately recompute all email verdicts against the new key state
        for eid in self.db.list_all_email_ids():
            self.recompute_email_verdict(eid)

    def _ensure_vt_worker_started(self) -> None:
        with self._lock:
            if self._vt_thread is not None and self._vt_thread.is_alive():
                return
            t = threading.Thread(target=self._vt_loop, name="phishguard-vt", daemon=True)
            self._vt_thread = t
            t.start()

    def process_raw_email(
        self,
        folder: str,
        uidvalidity: int,
        uid: int,
        raw_bytes: bytes,
        trigger_alert: bool = True,
    ) -> Dict[str, Any]:
        """Parse, locally detect, persist, queue VT indicators, and compute immediate verdict.

        Never crashes on a malformed email.
        """
        config = self._get_config()
        try:
            parsed = parse_raw_email(raw_bytes)
            local = run_local_detection(parsed, config.trusted_auth_server_id)
            vt_candidates = extract_vt_indicators(
                parsed.links, parsed.attachments, config.internal_domains
            )
            record: Dict[str, Any] = {
                "folder": folder,
                "uidvalidity": uidvalidity,
                "uid": uid,
                "message_id": parsed.message_id,
                "subject": parsed.subject or "(No subject)",
                "from_raw": parsed.from_raw,
                "from_email": parsed.from_email,
                "from_domain": parsed.from_domain,
                "reply_to_raw": parsed.reply_to_raw,
                "reply_to_email": parsed.reply_to_email,
                "reply_to_domain": parsed.reply_to_domain,
                "date_header": parsed.date_header,
                "scanned_at": utc_now_iso(),
                "raw_size": parsed.raw_size,
                "parse_complete": parsed.parse_complete,
                "parse_warnings": parsed.parse_warnings,
                "auth_spf": local.auth.spf,
                "auth_dkim": local.auth.dkim,
                "auth_dmarc": local.auth.dmarc,
                "auth_server_id": local.auth.trusted_server_id,
                "auth_note": local.auth.note,
                "local_score": local.score,
                "triggered_rules": [r.to_dict() for r in local.triggered_rules],
                "links": [l.to_dict() for l in parsed.links],
                "attachments": [a.to_dict() for a in parsed.attachments],
                "body_preview": parsed.body_preview,
                "verdict": "Not fully checked",
                "verdict_reasons": [],
                "vt_malicious_max": 0,
                "vt_suspicious_max": 0,
                "vt_state": "no_key" if not config.has_vt_key() else "pending",
            }
        except Exception as exc:
            logger.exception("Failed processing email UID %s: %s", uid, type(exc).__name__)
            record = {
                "folder": folder,
                "uidvalidity": uidvalidity,
                "uid": uid,
                "subject": "(Unreadable email)",
                "scanned_at": utc_now_iso(),
                "raw_size": len(raw_bytes) if raw_bytes else 0,
                "parse_complete": False,
                "parse_warnings": ["This email was malformed and could not be safely parsed."],
                "local_score": 0,
                "triggered_rules": [],
                "links": [],
                "attachments": [],
                "body_preview": "",
                "verdict": "Not fully checked",
                "verdict_reasons": ["This email was malformed and could not be safely parsed."],
                "vt_state": "no_key" if not config.has_vt_key() else "not_applicable",
            }
            vt_candidates = []

        email_id, is_new = self.db.upsert_email(record)

        # Enqueue VT indicators (private/internal marked not_applicable; never sent!)
        for itype, val, disp, init_status in vt_candidates:
            status_to_use = init_status
            err_msg = ""
            if init_status == "not_applicable":
                err_msg = "Private IP or internal lab host — never sent to VirusTotal."
            elif not config.has_vt_key():
                status_to_use = "halted"
                err_msg = "Waiting for VirusTotal API key."
            self.db.enqueue_vt_indicator(
                email_id=email_id,
                indicator_type=itype,
                indicator_value=val,
                display_value=disp,
                status=status_to_use,
                error_message=err_msg,
            )

        verdict_info = self.recompute_email_verdict(email_id)

        if trigger_alert and verdict_info["verdict"] == "Dangerous":
            self._maybe_alert_dangerous(email_id, record.get("subject", "(No subject)"), record.get("from_raw", ""), verdict_info["local_score"])

        return verdict_info

    def recompute_email_verdict(self, email_id: int) -> Dict[str, Any]:
        """Recalculate verdict from stored local detection + current VT queue results."""
        email_obj = self.db.get_email(email_id)
        if not email_obj:
            return {"verdict": "Not fully checked", "local_score": 0}
        config = self._get_config()
        vt_lookups = email_obj.get("vt_lookups", [])
        verdict, reasons, vt_mal, vt_susp, vt_state = determine_verdict(
            local_score=email_obj["local_score"],
            triggered_rules=email_obj["triggered_rules"],
            parse_complete=email_obj["parse_complete"],
            parse_warnings=email_obj["parse_warnings"],
            has_vt_key=config.has_vt_key(),
            vt_lookups=vt_lookups,
        )
        self.db.update_email_verdict(email_id, verdict, reasons, vt_mal, vt_susp, vt_state)
        return {
            "email_id": email_id,
            "verdict": verdict,
            "reasons": reasons,
            "local_score": email_obj["local_score"],
            "vt_malicious_max": vt_mal,
            "vt_suspicious_max": vt_susp,
            "vt_state": vt_state,
        }

    def _maybe_alert_dangerous(self, email_id: int, subject: str, sender: str, score: int) -> None:
        email_obj = self.db.get_email(email_id)
        if not email_obj or email_obj.get("notified"):
            return
        self.db.mark_email_notified(email_id)
        alert = {
            "email_id": email_id,
            "subject": subject[:120],
            "from_raw": sender[:120],
            "score": score,
            "detected_at": utc_now_iso(),
        }
        with self._lock:
            alerts = self._status["recent_dangerous_alerts"]
            alerts.insert(0, alert)
            del alerts[10:]
        config = self._get_config()
        if config.desktop_notifications:
            try:
                self._notify_fn(
                    "PhishGuard Lab: Dangerous Email",
                    f"Score {score}/100 — {subject[:100]}",
                )
            except Exception:
                pass

    def _run_single_batch(self, trigger_type: str) -> bool:
        config = self._get_config()
        client = ReadOnlyIMAPClient(config, imap_factory=self._imap_factory)
        run_id = self.db.start_scan_run(trigger_type)
        found = scanned = dangerous = suspicious = 0
        try:
            self._set_status(state="connecting", message="Connecting to IMAP server (read-only)...")
            uidvalidity = client.connect()
            saved_uv, saved_last_uid = self.db.get_imap_state(config.imap_folder)
            if saved_uv != uidvalidity:
                logger.info("IMAP UIDVALIDITY changed (%s -> %s); resetting watermark.", saved_uv, uidvalidity)
                saved_last_uid = 0

            uids = client.list_latest_uids(limit=SCAN_BATCH_LIMIT)
            found = len(uids)
            self._set_status(
                state="scanning",
                message=f"Scanning {found} recent email(s) newest first...",
                progress_current=0,
                progress_total=found,
            )

            max_uid = saved_last_uid
            for idx, uid in enumerate(uids, start=1):
                if self._stop_event.is_set():
                    self.db.finish_scan_run(run_id, "stopped", found, scanned, dangerous, suspicious, "Stopped by user.")
                    return False
                try:
                    msg_item = client.fetch_message_peek(uid)
                    if msg_item is not None:
                        res = self.process_raw_email(
                            config.imap_folder, msg_item.uidvalidity, msg_item.uid, msg_item.raw_bytes
                        )
                        scanned += 1
                        if res["verdict"] == "Dangerous":
                            dangerous += 1
                        elif res["verdict"] == "Suspicious":
                            suspicious += 1
                        if msg_item.uid > max_uid:
                            max_uid = msg_item.uid
                except Exception as exc:
                    logger.warning("Skipping email UID %s after error: %s", uid, type(exc).__name__)
                self._set_status(progress_current=idx, progress_total=found)

            self.db.update_imap_state(config.imap_folder, uidvalidity, max_uid)
            self.db.finish_scan_run(
                run_id,
                "completed",
                found,
                scanned,
                dangerous,
                suspicious,
                f"Checked {scanned} email(s). Dangerous: {dangerous}, Suspicious: {suspicious}.",
            )
            self._set_status(
                last_scan_at=utc_now_iso(),
                last_error="",
                message=f"Scanned {scanned} email(s). Dangerous: {dangerous}, Suspicious: {suspicious}.",
            )
            return True
        except Exception as exc:
            err_msg = _friendly_imap_error(exc)
            logger.warning("IMAP scan batch failed: %s", err_msg)
            self.db.finish_scan_run(run_id, "error", found, scanned, dangerous, suspicious, err_msg)
            self._set_status(state="error", last_error=err_msg, message=err_msg)
            return False
        finally:
            client.close()

    def _imap_loop(self) -> None:
        """Initial latest-50 scan followed by continuous watching with reconnect backoff."""
        backoff = 5
        initial_done = False
        client: Optional[ReadOnlyIMAPClient] = None
        current_uv = 0
        last_uid = 0

        try:
            while not self._stop_event.is_set():
                config = self._get_config()
                if client is None:
                    try:
                        client = ReadOnlyIMAPClient(config, imap_factory=self._imap_factory)
                        self._set_status(
                            state="connecting" if not initial_done else "reconnecting",
                            message="Connecting to mail server (read-only)...",
                        )
                        current_uv = client.connect()
                        saved_uv, saved_last_uid = self.db.get_imap_state(config.imap_folder)
                        if saved_uv != current_uv:
                            logger.info("UIDVALIDITY changed (%s -> %s).", saved_uv, current_uv)
                            last_uid = 0
                            initial_done = False
                        else:
                            last_uid = saved_last_uid
                        backoff = 5
                    except Exception as exc:
                        err_msg = _friendly_imap_error(exc)
                        logger.warning("IMAP connect failed (retry in %ss): %s", backoff, err_msg)
                        self._set_status(
                            state="reconnecting",
                            last_error=err_msg,
                            message=f"{err_msg} Retrying in {backoff}s...",
                        )
                        if client is not None:
                            client.close()
                            client = None
                        self._stop_event.wait(backoff)
                        backoff = min(60, backoff * 2)
                        continue

                try:
                    if not initial_done or self._scan_now_event.is_set():
                        trigger = "scan_now" if self._scan_now_event.is_set() else "start"
                        self._scan_now_event.clear()
                        run_id = self.db.start_scan_run(trigger)
                        uids = client.list_latest_uids(limit=SCAN_BATCH_LIMIT)
                        found = len(uids)
                        scanned = dangerous = suspicious = 0
                        self._set_status(
                            state="scanning",
                            message=f"Scanning {found} latest email(s) newest first...",
                            progress_current=0,
                            progress_total=found,
                            last_error="",
                        )
                        for idx, uid in enumerate(uids, start=1):
                            if self._stop_event.is_set():
                                self.db.finish_scan_run(run_id, "stopped", found, scanned, dangerous, suspicious, "Stopped by user.")
                                return
                            msg_item = client.fetch_message_peek(uid)
                            if msg_item is not None:
                                res = self.process_raw_email(
                                    config.imap_folder, msg_item.uidvalidity, msg_item.uid, msg_item.raw_bytes
                                )
                                scanned += 1
                                if res["verdict"] == "Dangerous":
                                    dangerous += 1
                                elif res["verdict"] == "Suspicious":
                                    suspicious += 1
                                if msg_item.uid > last_uid:
                                    last_uid = msg_item.uid
                            self._set_status(progress_current=idx, progress_total=found)

                        self.db.update_imap_state(config.imap_folder, current_uv, last_uid)
                        self.db.finish_scan_run(
                            run_id,
                            "completed",
                            found,
                            scanned,
                            dangerous,
                            suspicious,
                            f"Checked {scanned} email(s). Dangerous: {dangerous}, Suspicious: {suspicious}.",
                        )
                        initial_done = True
                        self._set_status(
                            state="watching",
                            last_scan_at=utc_now_iso(),
                            message=f"Protection active — watching {config.imap_folder} for new mail.",
                        )
                    else:
                        # Watch for new arrivals using NOOP + incremental UID search
                        if not client.noop():
                            raise OSError("IMAP NOOP failed; connection lost.")
                        new_uids = client.list_uids_since(last_uid)
                        if new_uids:
                            run_id = self.db.start_scan_run("watch")
                            scanned = dangerous = suspicious = 0
                            self._set_status(
                                state="scanning",
                                message=f"Scanning {len(new_uids)} new email(s)...",
                                progress_current=0,
                                progress_total=len(new_uids),
                            )
                            for idx, uid in enumerate(new_uids, start=1):
                                if self._stop_event.is_set():
                                    self.db.finish_scan_run(run_id, "stopped", len(new_uids), scanned, dangerous, suspicious, "Stopped by user.")
                                    return
                                msg_item = client.fetch_message_peek(uid)
                                if msg_item is not None:
                                    res = self.process_raw_email(
                                        config.imap_folder, msg_item.uidvalidity, msg_item.uid, msg_item.raw_bytes
                                    )
                                    scanned += 1
                                    if res["verdict"] == "Dangerous":
                                        dangerous += 1
                                    elif res["verdict"] == "Suspicious":
                                        suspicious += 1
                                    if msg_item.uid > last_uid:
                                        last_uid = msg_item.uid
                                self._set_status(progress_current=idx, progress_total=len(new_uids))
                            self.db.update_imap_state(config.imap_folder, current_uv, last_uid)
                            self.db.finish_scan_run(
                                run_id,
                                "completed",
                                len(new_uids),
                                scanned,
                                dangerous,
                                suspicious,
                                f"Detected {scanned} new email(s).",
                            )
                            self._set_status(
                                state="watching",
                                last_scan_at=utc_now_iso(),
                                message=f"Protection active — watching {config.imap_folder} for new mail.",
                            )

                    # Sleep until next poll, waking immediately on Stop or Scan Now
                    poll_wait = max(2, config.imap_poll_interval)
                    deadline = time.time() + poll_wait
                    while time.time() < deadline and not self._stop_event.is_set():
                        if self._scan_now_event.is_set():
                            break
                        self._stop_event.wait(0.5)

                except Exception as exc:
                    err_msg = _friendly_imap_error(exc)
                    logger.warning("IMAP connection dropped; will reconnect: %s", err_msg)
                    self._set_status(
                        state="reconnecting",
                        last_error=err_msg,
                        message=f"Connection lost. Reconnecting in {backoff}s...",
                    )
                    if client is not None:
                        client.close()
                        client = None
                    self._stop_event.wait(backoff)
                    backoff = min(60, backoff * 2)
        finally:
            if client is not None:
                client.close()

    def _vt_loop(self) -> None:
        """Process persistent VirusTotal lookup queue while protection is running."""
        while not self._stop_event.is_set():
            config = self._get_config()
            if not config.has_vt_key():
                self._set_status(vt_worker_state="no_key", vt_worker_message="No VirusTotal API key configured.")
                self._stop_event.wait(2.0)
                continue

            item = self.db.claim_next_vt_item()
            if item is None:
                self._set_status(vt_worker_state="idle", vt_worker_message="VirusTotal queue is empty.")
                self._stop_event.wait(1.5)
                continue

            self._set_status(
                vt_worker_state="checking",
                vt_worker_message=f"Checking {item['indicator_type']}: {item['display_value'][:60]}",
            )
            outcome = self.vt_client.lookup(
                indicator_type=item["indicator_type"],
                indicator_value=item["indicator_value"],
                api_key=config.vt_api_key,
                submit_unknown_urls=config.vt_submit_unknown_urls,
                internal_domains=config.internal_domains,
            )

            # If user stopped while request was in flight, halt instead of leaving in_progress
            if self._stop_event.is_set() and outcome.status == "rate_limited":
                self.db.update_vt_item(
                    item["id"],
                    status="halted",
                    error_message="Stopped by user before lookup completed.",
                )
                self.recompute_email_verdict(item["email_id"])
                break

            if outcome.status == "done":
                self.db.update_vt_item(
                    item["id"],
                    status="done",
                    malicious=outcome.malicious,
                    suspicious=outcome.suspicious,
                    harmless=outcome.harmless,
                    undetected=outcome.undetected,
                    flagged_engines=outcome.flagged_engines,
                    error_message=outcome.error_message,
                    from_cache=outcome.from_cache,
                )
            elif outcome.status == "unknown":
                self.db.update_vt_item(
                    item["id"],
                    status="unknown",
                    error_message=outcome.error_message,
                    from_cache=outcome.from_cache,
                )
            elif outcome.status == "rate_limited":
                wait_s = max(5, outcome.retry_after or 16)
                self.db.update_vt_item(
                    item["id"],
                    status="pending",
                    error_message=outcome.error_message,
                    next_attempt_at=time.time() + wait_s,
                )
                self._set_status(
                    vt_worker_state="rate_limited",
                    vt_worker_message=f"Rate limit active — pausing {wait_s}s...",
                )
                self._stop_event.wait(min(wait_s, 15))
                continue
            elif outcome.status == "auth_error":
                self.db.update_vt_item(
                    item["id"],
                    status="failed",
                    error_message=outcome.error_message,
                )
                self._set_status(
                    vt_worker_state="error",
                    vt_worker_message=outcome.error_message,
                )
                self.recompute_email_verdict(item["email_id"])
                self._stop_event.wait(5.0)
                continue
            else:
                if item["attempts"] < VT_MAX_RETRIES:
                    backoff = 15 * item["attempts"]
                    self.db.update_vt_item(
                        item["id"],
                        status="pending",
                        error_message=outcome.error_message,
                        next_attempt_at=time.time() + backoff,
                    )
                else:
                    self.db.update_vt_item(
                        item["id"],
                        status="failed",
                        error_message=outcome.error_message,
                    )

            res = self.recompute_email_verdict(item["email_id"])
            if res.get("verdict") == "Dangerous":
                email_obj = self.db.get_email(item["email_id"])
                if email_obj:
                    self._maybe_alert_dangerous(
                        item["email_id"],
                        email_obj.get("subject", "(No subject)"),
                        email_obj.get("from_raw", ""),
                        email_obj.get("local_score", 0),
                    )
