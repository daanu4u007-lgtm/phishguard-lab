#!/usr/bin/env python3
"""Standalone IMAP connection test script using PhishGuard Lab's .env config.

Never prints passwords or other secrets.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishguard.config import load_config
from phishguard.imap_client import test_imap_connection


def main() -> int:
    cfg = load_config(ensure_secret=False)
    print(f"Testing IMAP connection to {cfg.imap_host or '(unset)'}:{cfg.imap_port} ({cfg.imap_security})...")
    ok, message, _meta = test_imap_connection(cfg)
    print(("[PASS] " if ok else "[FAIL] ") + message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
