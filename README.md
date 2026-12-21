<div align="center">
  <img src="phishguard/static/img/icon.svg" alt="PhishGuard Lab Shield" width="76" height="76">
  <h1>PhishGuard Lab</h1>
  <p><strong>Local-first phishing detection &amp; triage dashboard for an isolated cybersecurity lab</strong></p>

  <p>
    <a href="https://github.com/daanu4u007-lgtm/phishguard-lab/actions/workflows/ci.yml">
      <img src="https://github.com/daanu4u007-lgtm/phishguard-lab/actions/workflows/ci.yml/badge.svg" alt="CI Status">
    </a>
    <img src="https://img.shields.io/badge/Python-3.12%20%7C%203.13-3776AB?logo=python&logoColor=white" alt="Python 3.12 | 3.13">
    <img src="https://img.shields.io/badge/Flask-3.1.0-000000?logo=flask&logoColor=white" alt="Flask 3.1.0">
    <img src="https://img.shields.io/badge/Ubuntu-24.04%20%7C%2026.04-E95420?logo=ubuntu&logoColor=white" alt="Ubuntu 24.04 | 26.04">
    <a href="LICENSE">
      <img src="https://img.shields.io/badge/License-MIT-22c55e" alt="MIT License">
    </a>
  </p>

  <p>
    <a href="#quick-start">Quick Start</a> &bull;
    <a href="#lab-architecture">Architecture</a> &bull;
    <a href="#detection-rules--verdicts">Detection</a> &bull;
    <a href="#security-by-design">Security</a> &bull;
    <a href="docs/MAILSERVER.md">Mail Server Guide</a> &bull;
    <a href="docs/DEMO.md">Demo Walkthrough</a>
  </p>
</div>

---

## Overview

**PhishGuard Lab** is a complete college cybersecurity project built with **Python 3, Flask, SQLite, and pure local HTML/CSS/JS** (zero CDNs, zero external fonts, zero third-party scripts). It monitors an isolated lab inbox in **read-only mode**, scores messages locally with explainable plain-English reasons, and optionally enriches **public-only** indicators with **VirusTotal API v3**.

- **Runs only on PC3** (the victim Ubuntu machine) and binds exclusively to **`127.0.0.1:5000`** with `debug=False`.
- **Offline-ready core:** IMAP scanning, bounded parsing, local phishing detection, verdicts, dashboard, login, and settings work end-to-end with **no internet and no API key**.
- **Safe by default:** Protection starts **OFF** at every launch, links are displayed **defanged and unclickable**, attachments are never opened or executed, and VirusTotal never receives files, email bodies, private IPs, or internal lab hostnames.

---

## Lab Architecture

```mermaid
flowchart LR
    PC1["PC1 (192.168.50.10)\nPostfix · Dovecot · Roundcube\n(Lab switch, no WAN)"]
    PC2["PC2 (192.168.50.20)\nAttacker / Sender +\nTraining Simulation Page"]
    PC3["PC3 (192.168.50.30)\nVictim (Ubuntu)\nPhishGuard Lab ONLY\n127.0.0.1:5000"]
    VT["VirusTotal API v3\n(Optional 2nd NIC\npublic indicators only)"]

    PC2 -- "SMTP / Lab Email" --> PC1
    PC3 -- "Read-Only IMAPS (BODY.PEEK)" --> PC1
    PC3 -. "Optional Lookup (4/min, 500/day)" .-> VT
```

---

## Quick Start

Tested setup targets: **Ubuntu 24.04 LTS (Dovecot 2.3)** and **Ubuntu 26.04 LTS (Dovecot 2.4)**.

```bash
git clone https://github.com/daanu4u007-lgtm/phishguard-lab.git
cd phishguard-lab
./setup.sh
./run.sh
```

Then open **`http://127.0.0.1:5000`** in your browser on PC3:

1. Create your dashboard password on the first-run setup screen (stored hashed with `scrypt`).
2. Open **Settings**, configure PC1's IMAP host, port, credentials, and optional lab certificate PEM, and click **Test IMAP**.
3. Return to the **Dashboard** and click **Start Protection** (protection is always **OFF** at every launch).

> **Note:** If you downloaded a ZIP instead of cloning via Git, run `chmod +x setup.sh run.sh` first.

---

## Key Features

- **Safe Read-Only Scanning:** Uses `SELECT readonly=True` and `BODY.PEEK[]` so unread messages stay unread. Tracks `UIDVALIDITY`/`UID`, reconnects automatically after network loss, and halts queued VirusTotal lookups immediately when **Stop** is clicked.
- **Bounded Email Parsing:** Safely inspects plain text, HTML, HTML attachments, and nested `.eml` messages with strict limits on email size (15 MB), MIME parts (50), attachments (20), hash size (10 MB), HTML size (2 MB), URLs (100), and nesting depth (3). Malformed emails never crash a scan.
- **Interactive Dashboard:** Large ON/OFF protection control, live progress bar, summary cards, SVG risk gauge, accessible color + text + icon badges, filters/search/sort, full email detail breakdown, scan history, VirusTotal quota meter, and desktop alerts (`notify-send` + Browser Notifications) for **Dangerous** mail.
- **Live Settings Management:** Add, replace, or remove the VirusTotal API key without restarting. Saves atomically to `.env` with mode `600`, safely encodes special characters, and rejects newline/null injection.
- **Connection Test Scripts:** Standalone CLI utilities in `scripts/test_imap_conn.py` and `scripts/test_vt_conn.py` for quick lab diagnostics (never print secrets).

---

## Detection Rules & Verdicts

All rule weights live in a single source of truth: [`phishguard/config.py`](phishguard/config.py). Each rule counts **at most once per email**, summed and capped at **100**.

| Rule | Weight | What It Detects |
| --- | ---: | --- |
| Risky or double file extension | `+40` | `.pdf.exe`, executables, scripts, macros, `.html`/`.htm` phishing pages, RTL override spoofing |
| Link uses an IP address | `+35` | Direct IPv4/IPv6 URLs (e.g., `hxxp://192[.]168[.]50[.]20:8080/...`) |
| Mismatched visible link text | `+30` | Anchor text shows one domain while `href` goes to a different base domain |
| Lookalike or punycode domain | `+30` | `xn--` punycode, non-ASCII homoglyphs, `@` authority tricks, brand typosquats |
| Urgent or password language | `+20` | Account suspension threats, deadline pressure, password/login verification requests |
| Reply-To domain mismatch | `+15` | `Reply-To` base domain differs from `From` base domain |
| URL shortener | `+15` | Shortening services hiding the real destination (`bit.ly`, `tinyurl.com`, etc.) |

### Verdict Priority Order

| Priority | Verdict | Badge | Criteria |
| :---: | --- | --- | --- |
| 1 | **Dangerous** | Red | `3+` VirusTotal engines flag malicious, **OR** local score `70–100` |
| 2 | **Suspicious** | Amber | `1–2` VirusTotal engines flag malicious or suspicious, **OR** local score `35–69` |
| 3 | **Not fully checked** | Grey | No API key, **OR** any applicable lookup is pending/unknown/failed/halted, **OR** email could not be fully parsed |
| 4 | **No threats found** | Green | Everything else. *(Never claims an email is "guaranteed safe".)* |

### Demo Email Expectations

| Sample File | Scenario | Score | Without VT Key | With VT Key |
| --- | --- | ---: | --- | --- |
| `tests/sample_emails/demo_phishing.eml` | Private IP on PC2 + mismatched text + urgent login | **85** | **Dangerous** (private IP skipped) | **Dangerous** (private IP skipped) |
| `tests/sample_emails/demo_normal.eml` | Clean internal meeting notes | **0** | **Not fully checked** | **No threats found** |
| `tests/sample_emails/demo_public_link.eml` | Normal note with `https://example.com/...` | **0** | **Not fully checked** | **No threats found** (if 0 flags) |

### SPF / DKIM / DMARC Trust

`Authentication-Results` headers are trusted **only** from the topmost header matching your configured `TRUSTED_AUTH_SERVER_ID`. Untrusted headers and lower duplicate headers are ignored and shown as `unverified`.

---

## Security by Design

- **Network isolation:** Listens strictly on `127.0.0.1:5000`, `debug=False`, with HTTP `Host` header allowlist against DNS rebinding.
- **Web hardening:** First-run password hashed with `scrypt`, session cookie (`HttpOnly`, `SameSite=Lax`), mandatory CSRF validation, strict Content Security Policy (zero `'unsafe-inline'`, zero external sources).
- **Safe email rendering:** Jinja2 autoescape + client-side `textContent` DOM updates. Every link is defanged and unclickable (`hxxp://`, `[.]`).
- **Transport security:** TLS certificate verification enabled by default with optional custom lab CA/server certificate PEM. Plain IMAP requires an explicit warning opt-in.
- **Zero secret leaks:** Passwords, `SECRET_KEY`, and VirusTotal API keys are redacted from logs, never returned by HTML/JSON endpoints, and stored in `.env` (`0600`).
- **VirusTotal privacy:** Never uploads files or email bodies; unknown URL submission (`POST /urls`) is **OFF** by default with a warning; private IPs and internal domains are marked `not applicable` and never leave PC3.

See [`SECURITY.md`](SECURITY.md) for the full security policy.

---

## Project Structure

```text
phishguard-lab/
├── app.py                      # Entrypoint (127.0.0.1:5000, debug=False)
├── requirements.txt            # Pinned deps for Ubuntu 24.04 & 26.04
├── setup.sh                    # Idempotent installer + desktop launcher
├── run.sh                      # Starts PhishGuard Lab from venv
├── .env.example                # Safe configuration template
├── .github/
│   ├── workflows/ci.yml        # Automated CI (Python 3.12 & 3.13)
│   └── ISSUE_TEMPLATE/         # Bug report & feature request templates
├── phishguard/
│   ├── config.py               # Rule weights, limits, safe .env I/O, log redaction
│   ├── database.py             # SQLite schema (emails, UIDVALIDITY, VT cache/queue/quota)
│   ├── auth.py                 # scrypt auth, CSRF, Host check, strict CSP
│   ├── imap_client.py          # Read-only IMAP (BODY.PEEK[], TLS verification)
│   ├── email_parser.py         # Safe bounded MIME/HTML/nested .eml parser
│   ├── detector.py             # 7-rule scoring, header trust, verdict logic
│   ├── virustotal.py           # VT API v3 client, private filtering, quota & cache
│   ├── scanner.py              # Background IMAP + VT workers (Start/Stop/Scan Now)
│   ├── notifications.py        # Safe Ubuntu notify-send alerts
│   ├── web.py                  # Flask routes and JSON APIs
│   ├── templates/              # Local Jinja2 templates (no CDN)
│   └── static/                 # Local CSS, JS, and SVG icon (no CDN)
├── scripts/
│   ├── test_imap_conn.py       # Standalone IMAP diagnostic
│   └── test_vt_conn.py         # Standalone VirusTotal diagnostic
├── demo_site/
│   └── index.html              # Harmless PC2 training simulation page
├── docs/
│   ├── MAILSERVER.md           # PC1 Postfix, Dovecot (2.3 & 2.4), Roundcube setup
│   └── DEMO.md                 # Step-by-step live demo walkthrough
└── tests/
    ├── sample_emails/          # Demo, XSS, forged header, and risky attachment .eml files
    └── test_phishguard.py      # Unit test suite with mocked IMAP & VirusTotal
```

---

## Documentation

- [`docs/MAILSERVER.md`](docs/MAILSERVER.md) — Setting up PC1 with Postfix, Dovecot (**2.3 & 2.4** differences explicitly covered), Roundcube, two users, lab TLS cert, and strict lab-only relay restrictions.
- [`docs/DEMO.md`](docs/DEMO.md) — Exact step-by-step live college demo instructions using PC2's harmless training simulation page (`demo_site/index.html`) and all three demo emails.
- [`CHANGELOG.md`](CHANGELOG.md) — Version history and release notes.

---

## Running Tests

```bash
./venv/bin/python -m unittest discover -s tests -v
```

GitHub Actions (`.github/workflows/ci.yml`) validates shell script syntax, verifies no `.env` is committed, byte-compiles all Python modules, and runs the full unit test suite on **Python 3.12 and 3.13**.

---

## Known Limitations

- **QR codes:** Cannot decode phishing links embedded inside QR code images.
- **Text inside images:** Does not perform OCR on screenshots or image-only phishing emails.
- **Brand-new phishing sites:** Zero-day domains may not yet be known to VirusTotal (`Not fully checked` if local score is under 35).
- **Encrypted archives:** Password-protected ZIP/RAR attachments cannot be inspected internally.
- **Lab auth headers:** Default Postfix without OpenDMARC/OpenDKIM/SPF policyd does not emit `Authentication-Results`, so lab emails normally display `unverified`.
- **Single operator:** Designed for one local user on PC3, not multi-tenant deployment.

---

## License

Released under the [MIT License](LICENSE). Built strictly for educational and defensive cybersecurity lab use.
