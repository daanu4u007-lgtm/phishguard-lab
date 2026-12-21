"""Unit tests for PhishGuard Lab using sample .eml files and mocked IMAP/VirusTotal."""

from __future__ import annotations

import email
import os
import tempfile
import time
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import MagicMock

from phishguard.config import (
    AppConfig,
    ConfigValidationError,
    MAX_EMAIL_BYTES,
    VT_RATE_PER_MINUTE,
    read_env_file,
    validate_and_apply_settings,
    write_env_file,
)
from phishguard.database import Database
from phishguard.detector import determine_verdict, run_local_detection
from phishguard.email_parser import defang_url, parse_raw_email
from phishguard.imap_client import ReadOnlyIMAPClient
from phishguard.scanner import ProtectionScanner
from phishguard.virustotal import VirusTotalClient, extract_vt_indicators, is_private_or_internal_host
from phishguard.web import create_app

SAMPLES_DIR = Path(__file__).parent / "sample_emails"


def read_sample(name: str) -> bytes:
    return (SAMPLES_DIR / name).read_bytes()


class MockIMAPConnection:
    """In-memory fake IMAP connection verifying read-only SELECT and BODY.PEEK."""

    def __init__(self, messages: dict[int, bytes], uidvalidity: int = 42, drop_on_noop: bool = False) -> None:
        self.messages = dict(messages)
        self.uidvalidity = uidvalidity
        self.drop_on_noop = drop_on_noop
        self.readonly_used = False
        self.fetch_commands: list[str] = []
        self.closed = False

    def login(self, _user: str, _pw: str):
        return "OK", [b"Logged in"]

    def select(self, _folder: str, readonly: bool = False):
        self.readonly_used = readonly
        return "OK", [f"{len(self.messages)}".encode("ascii")]

    def response(self, code: str):
        if code.upper() == "UIDVALIDITY":
            return "OK", [str(self.uidvalidity).encode("ascii")]
        return "OK", [None]

    def uid(self, command: str, *args):
        cmd = command.upper()
        if cmd == "SEARCH":
            query = args[-1] if args else "ALL"
            if query == "ALL":
                ids = " ".join(str(u) for u in sorted(self.messages.keys())).encode("ascii")
                return "OK", [ids]
            if query.startswith("UID "):
                start = int(query.split()[1].split(":")[0])
                ids = " ".join(str(u) for u in sorted(u for u in self.messages if u >= start)).encode("ascii")
                return "OK", [ids]
        if cmd == "FETCH":
            uid = int(args[0])
            spec = args[1]
            self.fetch_commands.append(spec)
            raw = self.messages.get(uid)
            if raw is None:
                return "OK", []
            meta = f"{uid} (UID {uid} BODY[] {{{len(raw)}}}".encode("ascii")
            return "OK", [(meta, raw), b")"]
        return "BAD", []

    def noop(self):
        if self.drop_on_noop:
            raise OSError("Simulated network loss")
        return "OK", [b"NOOP completed"]

    def close(self):
        self.closed = True

    def logout(self):
        self.closed = True


class MockHTTPResponse:
    def __init__(self, status_code: int, json_data: dict | None = None, headers: dict | None = None) -> None:
        self.status_code = status_code
        self._json = json_data or {}
        self.headers = headers or {}

    def json(self):
        return self._json


class PhishGuardUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.env_path = self.tmp_path / ".env"
        self.db_path = self.tmp_path / "test.db"
        self.log_path = self.tmp_path / "test.log"
        self.db = Database(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_config(self, **overrides) -> AppConfig:
        base = AppConfig(
            env_path=self.env_path,
            secret_key="test-secret-key-for-unit-tests-only",
            db_path=str(self.db_path),
            log_path=str(self.log_path),
            imap_host="192.168.50.10",
            imap_port=993,
            imap_security="ssl",
            imap_username="victim",
            imap_password="lab-password-123",
            trusted_auth_server_id="mail.lab.local",
            internal_domains=["lab.local", "corp.lab"],
            vt_api_key="",
        )
        for k, v in overrides.items():
            setattr(base, k, v)
        return base

    # -------------------------------------------------------------------------
    # 1. Demo emails & verdicts
    # -------------------------------------------------------------------------
    def test_demo_phishing_is_dangerous_without_virustotal(self) -> None:
        parsed = parse_raw_email(read_sample("demo_phishing.eml"))
        self.assertTrue(parsed.parse_complete)
        local = run_local_detection(parsed, "mail.lab.local")
        # Private IP (35) + mismatched text (30) + urgent/password (20) = 85
        self.assertEqual(local.score, 85)
        rule_ids = {r.rule_id for r in local.triggered_rules}
        self.assertEqual(rule_ids, {"ip_url", "mismatched_link_text", "urgent_or_password_language"})

        vt_items = extract_vt_indicators(parsed.links, parsed.attachments, ["lab.local"])
        self.assertTrue(all(status == "not_applicable" for _, _, _, status in vt_items))

        verdict, reasons, _mal, _susp, vt_state = determine_verdict(
            local.score,
            [r.to_dict() for r in local.triggered_rules],
            parsed.parse_complete,
            parsed.parse_warnings,
            has_vt_key=False,
            vt_lookups=[{"status": "not_applicable"}],
        )
        self.assertEqual(verdict, "Dangerous")
        self.assertEqual(vt_state, "no_key")
        self.assertTrue(any("85/100" in r for r in reasons))

    def test_demo_normal_email(self) -> None:
        parsed = parse_raw_email(read_sample("demo_normal.eml"))
        local = run_local_detection(parsed, "mail.lab.local")
        self.assertEqual(local.score, 0)
        # Without VT key -> Not fully checked
        v_no_key, *_ = determine_verdict(0, [], True, [], has_vt_key=False, vt_lookups=[])
        self.assertEqual(v_no_key, "Not fully checked")
        # With VT key and zero applicable indicators -> No threats found (never "guaranteed safe")
        v_with_key, reasons, *_ = determine_verdict(0, [], True, [], has_vt_key=True, vt_lookups=[])
        self.assertEqual(v_with_key, "No threats found")
        self.assertFalse(any("guaranteed safe" in r.lower() for r in reasons))

    def test_demo_public_link_email_verdict_transitions(self) -> None:
        parsed = parse_raw_email(read_sample("demo_public_link.eml"))
        local = run_local_detection(parsed, "mail.lab.local")
        self.assertEqual(local.score, 0)
        vt_items = extract_vt_indicators(parsed.links, parsed.attachments, ["lab.local"])
        self.assertTrue(any(it == "url" and st == "pending" for it, _, _, st in vt_items))
        self.assertTrue(any(it == "domain" and val == "example.com" and st == "pending" for it, val, _, st in vt_items))

        # No key -> Not fully checked
        v1, *_ = determine_verdict(0, [], True, [], False, [{"status": "halted"}])
        self.assertEqual(v1, "Not fully checked")
        # Clean VT -> No threats found
        v2, *_ = determine_verdict(0, [], True, [], True, [{"status": "done", "malicious": 0, "suspicious": 0}])
        self.assertEqual(v2, "No threats found")
        # 2 engines malicious -> Suspicious
        v3, *_ = determine_verdict(0, [], True, [], True, [{"status": "done", "malicious": 2, "suspicious": 0}])
        self.assertEqual(v3, "Suspicious")
        # 3 engines malicious -> Dangerous
        v4, *_ = determine_verdict(0, [], True, [], True, [{"status": "done", "malicious": 3, "suspicious": 0}])
        self.assertEqual(v4, "Dangerous")
        # Unknown -> Not fully checked
        v5, *_ = determine_verdict(0, [], True, [], True, [{"status": "unknown"}])
        self.assertEqual(v5, "Not fully checked")

    # -------------------------------------------------------------------------
    # 2. Forged headers, Reply-To mismatch, risky attachment, HTML injection
    # -------------------------------------------------------------------------
    def test_forged_headers_and_reply_to_mismatch(self) -> None:
        parsed = parse_raw_email(read_sample("forged_headers.eml"))
        local = run_local_detection(parsed, "mail.lab.local")
        self.assertEqual(local.auth.spf, "unverified")
        self.assertEqual(local.auth.dkim, "unverified")
        self.assertEqual(local.auth.dmarc, "unverified")
        self.assertIn("untrusted", local.auth.note.lower())
        rule_ids = {r.rule_id for r in local.triggered_rules}
        self.assertIn("reply_to_mismatch", rule_ids)
        self.assertEqual(local.score, 15)

    def test_risky_double_extension_and_html_attachment(self) -> None:
        parsed = parse_raw_email(read_sample("risky_attachment.eml"))
        self.assertEqual(len(parsed.attachments), 2)
        self.assertTrue(any(a.is_html for a in parsed.attachments))
        local = run_local_detection(parsed, "mail.lab.local")
        rule_ids = {r.rule_id for r in local.triggered_rules}
        self.assertIn("risky_or_double_extension", rule_ids)
        self.assertIn("url_shortener", rule_ids)
        # Counted once per rule: 40 + 15 = 55 (Suspicious)
        self.assertEqual(local.score, 55)

    def test_html_injection_escaped_and_links_defanged(self) -> None:
        parsed = parse_raw_email(read_sample("html_injection.eml"))
        self.assertNotIn("alert(\"xss-body\")", parsed.body_preview)
        self.assertEqual(defang_url("https://example.com/a"), "hxxps://example[.]com/a")

        cfg = self._make_config()
        app = create_app(config_override=cfg)
        client = app.test_client()
        # First-run setup
        resp = client.get("/setup", headers={"Host": "127.0.0.1:5000"})
        csrf = self._extract_csrf(resp.data.decode("utf-8"))
        client.post(
            "/setup",
            headers={"Host": "127.0.0.1:5000"},
            data={"csrf_token": csrf, "password": "strong-lab-password-1", "confirm_password": "strong-lab-password-1"},
        )
        scanner = app.extensions["phishguard_scanner"]
        res = scanner.process_raw_email("INBOX", 42, 1, read_sample("html_injection.eml"), trigger_alert=False)
        detail = client.get(f"/email/{res['email_id']}", headers={"Host": "127.0.0.1:5000"})
        html = detail.data.decode("utf-8")
        self.assertEqual(detail.status_code, 200)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn('href="https://example.com/safe-page"', html)
        self.assertIn("hxxps://example[.]com/safe-page", html)
        self.assertIn("default-src 'self'", detail.headers.get("Content-Security-Policy", ""))

    # -------------------------------------------------------------------------
    # 3. Oversized and deeply nested email
    # -------------------------------------------------------------------------
    def test_oversized_email_does_not_crash(self) -> None:
        huge = b"From: a@lab.local\r\nSubject: Big\r\n\r\n" + (b"A" * (MAX_EMAIL_BYTES + 1024))
        parsed = parse_raw_email(huge)
        self.assertFalse(parsed.parse_complete)
        self.assertTrue(len(parsed.parse_warnings) > 0)
        verdict, *_ = determine_verdict(0, [], parsed.parse_complete, parsed.parse_warnings, True, [])
        self.assertEqual(verdict, "Not fully checked")

    def test_deeply_nested_eml_limited(self) -> None:
        inner = EmailMessage()
        inner["Subject"] = "Deepest"
        inner.set_content("Hidden link https://example.com")
        current = inner
        for i in range(5):
            outer = EmailMessage()
            outer["Subject"] = f"Layer {i}"
            outer.set_content(f"Layer {i}")
            outer.add_attachment(current.as_bytes(), maintype="message", subtype="rfc822", filename=f"l{i}.eml")
            current = outer
        parsed = parse_raw_email(current.as_bytes())
        self.assertFalse(parsed.parse_complete)
        self.assertTrue(any("depth" in w.lower() for w in parsed.parse_warnings))

    # -------------------------------------------------------------------------
    # 4. VirusTotal privacy, cache, rate limits, 401, 429
    # -------------------------------------------------------------------------
    def test_virustotal_private_hosts_never_sent(self) -> None:
        for host in ("192.168.50.20", "10.0.0.5", "172.16.0.1", "127.0.0.1", "mail.lab.local", "pc1", "localhost"):
            self.assertTrue(is_private_or_internal_host(host, ["lab.local"]), f"Should be private: {host}")
        self.assertFalse(is_private_or_internal_host("example.com", ["lab.local"]))
        self.assertFalse(is_private_or_internal_host("93.184.216.34", ["lab.local"]))

    def test_virustotal_rate_limit_and_error_handling(self) -> None:
        session = MagicMock()
        session.get.return_value = MockHTTPResponse(
            200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 50}}}}
        )
        cfg = self._make_config(vt_api_key="a" * 32)
        vt = VirusTotalClient(self.db, lambda: cfg, http_session=session)

        # Fill the 4 requests/minute quota
        for i in range(VT_RATE_PER_MINUTE):
            out = vt.lookup("domain", f"site{i}.example.org", cfg.vt_api_key)
            self.assertEqual(out.status, "done")
        # 5th uncached domain must be rate limited locally
        out_rl = vt.lookup("domain", "site5.example.org", cfg.vt_api_key)
        self.assertEqual(out_rl.status, "rate_limited")
        # Cached domain still succeeds without consuming quota
        out_cached = vt.lookup("domain", "site0.example.org", cfg.vt_api_key)
        self.assertEqual(out_cached.status, "done")
        self.assertTrue(out_cached.from_cache)

        # Fresh DB for 401 and 429 tests
        db2 = Database(self.tmp_path / "vt2.db")
        session401 = MagicMock()
        session401.get.return_value = MockHTTPResponse(401)
        vt401 = VirusTotalClient(db2, lambda: cfg, http_session=session401)
        out401 = vt401.lookup("domain", "example.com", cfg.vt_api_key)
        self.assertEqual(out401.status, "auth_error")
        self.assertNotIn(cfg.vt_api_key, out401.error_message)

        db3 = Database(self.tmp_path / "vt3.db")
        session429 = MagicMock()
        session429.get.return_value = MockHTTPResponse(429, headers={"Retry-After": "45"})
        vt429 = VirusTotalClient(db3, lambda: cfg, http_session=session429)
        out429 = vt429.lookup("domain", "example.com", cfg.vt_api_key)
        self.assertEqual(out429.status, "rate_limited")
        self.assertEqual(out429.retry_after, 45)

    # -------------------------------------------------------------------------
    # 5. IMAP read-only BODY.PEEK & lost connection handling
    # -------------------------------------------------------------------------
    def test_imap_readonly_and_body_peek_and_lost_connection(self) -> None:
        fake = MockIMAPConnection({1: read_sample("demo_normal.eml"), 2: read_sample("demo_phishing.eml")}, drop_on_noop=True)
        cfg = self._make_config()
        client = ReadOnlyIMAPClient(cfg, imap_factory=lambda _c: fake)
        uv = client.connect()
        self.assertEqual(uv, 42)
        self.assertTrue(fake.readonly_used)
        uids = client.list_latest_uids(limit=50)
        self.assertEqual(uids, [2, 1])  # newest first
        item = client.fetch_message_peek(2)
        self.assertIsNotNone(item)
        self.assertIn("BODY.PEEK[]", fake.fetch_commands[0])
        with self.assertRaises(OSError):
            client.noop()
        client.close()

    def test_scanner_starts_off_and_stop_halts_vt_queue(self) -> None:
        fake = MockIMAPConnection({1: read_sample("demo_public_link.eml")})
        cfg = self._make_config(vt_api_key="b" * 32)
        vt = VirusTotalClient(self.db, lambda: cfg, http_session=MagicMock())
        scanner = ProtectionScanner(self.db, lambda: cfg, vt, imap_factory=lambda _c: fake)
        self.assertFalse(scanner.is_running())

        scanner.process_raw_email("INBOX", 42, 1, read_sample("demo_public_link.eml"), trigger_alert=False)
        self.assertGreater(self.db.get_vt_queue_stats()["pending"], 0)
        stop_res = scanner.stop()
        self.assertTrue(stop_res["ok"])
        self.assertEqual(self.db.get_vt_queue_stats()["pending"], 0)
        self.assertGreater(self.db.get_vt_queue_stats()["halted"], 0)

    # -------------------------------------------------------------------------
    # 6. Security: .env escaping/newlines, Host header, CSRF, password rule
    # -------------------------------------------------------------------------
    def test_env_special_chars_and_newline_rejection(self) -> None:
        special_pw = "p@ss'word $with #chars & spaces!"
        write_env_file({"IMAP_PASSWORD": special_pw, "IMAP_HOST": "192.168.50.10"}, self.env_path)
        loaded = read_env_file(self.env_path)
        self.assertEqual(loaded["IMAP_PASSWORD"], special_pw)

        with self.assertRaises(ConfigValidationError):
            write_env_file({"IMAP_PASSWORD": "bad\nINJECTED=1"}, self.env_path)

        cfg = self._make_config()
        with self.assertRaises(ConfigValidationError):
            validate_and_apply_settings(cfg, {"imap_host": "192.168.50.99", "imap_port": 993, "imap_password": ""})
        with self.assertRaises(ConfigValidationError):
            validate_and_apply_settings(cfg, {"imap_security": "none", "imap_allow_plain": False})

    def test_web_host_header_csrf_and_secret_redaction(self) -> None:
        cfg = self._make_config(vt_api_key="c" * 32)
        app = create_app(config_override=cfg)
        client = app.test_client()

        # Bad Host header rejected
        bad_host = client.get("/setup", headers={"Host": "evil.example:5000"})
        self.assertEqual(bad_host.status_code, 400)

        # Missing CSRF rejected
        no_csrf = client.post("/setup", headers={"Host": "127.0.0.1:5000"}, data={"password": "x" * 12})
        self.assertEqual(no_csrf.status_code, 403)

        # Valid setup & settings never leak secrets
        resp = client.get("/setup", headers={"Host": "127.0.0.1:5000"})
        csrf = self._extract_csrf(resp.data.decode("utf-8"))
        client.post(
            "/setup",
            headers={"Host": "127.0.0.1:5000"},
            data={"csrf_token": csrf, "password": "strong-lab-password-2", "confirm_password": "strong-lab-password-2"},
        )
        settings_html = client.get("/settings", headers={"Host": "127.0.0.1:5000"}).data.decode("utf-8")
        self.assertNotIn(cfg.imap_password, settings_html)
        self.assertNotIn(cfg.vt_api_key, settings_html)

    @staticmethod
    def _extract_csrf(html: str) -> str:
        import re
        m = re.search(r'name="csrf_token"\s+content="([^"]+)"', html)
        if not m:
            m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        return m.group(1) if m else ""


if __name__ == "__main__":
    unittest.main()
