# Changelog

All notable changes to PhishGuard Lab are documented in this file.

## [1.0.0] - 2026-12-21

### Added
- Read-only IMAP client (`BODY.PEEK[]`) with `UIDVALIDITY`/`UID` tracking, TLS certificate verification, custom lab CA/server certificate support, explicit opt-in plain IMAP warning, and automatic reconnect backoff.
- Safe bounded email parser for plain text, HTML, HTML attachments, and nested `.eml` messages with size, MIME part, attachment, URL, and nesting depth caps.
- Local 7-rule phishing detection engine with configurable weights in `phishguard/config.py`, deduplicated scoring capped at 100, and trusted `Authentication-Results` server ID checking (`unverified` otherwise).
- VirusTotal API v3 integration with persistent SQLite queue, expiring cache, 4/min & 500/day rate limiting, private/internal host filtering (`not applicable`), and HTTP `401`/`429`/timeout handling.
- Strict verdict engine ordered: `Dangerous` -> `Suspicious` -> `Not fully checked` -> `No threats found` (never claims "guaranteed safe").
- Local-only Flask dashboard (`127.0.0.1:5000`, `debug=False`, zero CDN) with first-run hashed password, login, CSRF, `Host` allowlist, strict CSP, defanged unclickable links, risk gauge, filters, scan history, desktop alerts, and live Settings `.env` management (`chmod 600`).
- Idempotent Ubuntu 24.04/26.04 `setup.sh` (with desktop launcher), `run.sh`, standalone IMAP/VT test scripts, harmless PC2 training simulation page (`demo_site/index.html`), mail server guide (`docs/MAILSERVER.md` covering Dovecot 2.3 and 2.4), demo guide (`docs/DEMO.md`), and unit test suite with sample `.eml` files.
