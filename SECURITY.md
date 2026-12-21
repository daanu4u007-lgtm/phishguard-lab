# Security Policy

## Scope & Lab Isolation

PhishGuard Lab is designed for an **isolated college cybersecurity lab** and binds exclusively to `127.0.0.1:5000` with `debug=False`.

- Never expose the Flask dashboard directly to a public or untrusted network.
- Never commit `.env`, SQLite databases, logs, or TLS private keys to Git.
- Never point PhishGuard Lab's demo phishing email or training simulation page at real users or external networks.

## Built-In Protections

- First-run password hashed with `scrypt`.
- Mandatory CSRF protection, strict `Host` header allowlist, and strict Content Security Policy (no inline scripts/styles, no external CDNs).
- Read-only IMAP (`SELECT readonly=True`, `BODY.PEEK[]`) with TLS certificate verification enabled by default.
- Escaped email text and defanged, unclickable URLs throughout the UI.
- VirusTotal lookups never upload files or email contents and never transmit private IP addresses or internal lab hostnames.

## Reporting a Vulnerability

If you discover a security issue in this repository, please open a private report through GitHub Security Advisories or contact the repository owner directly rather than posting sensitive exploit details publicly.
