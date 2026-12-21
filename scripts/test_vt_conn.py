#!/usr/bin/env python3
"""Standalone VirusTotal API v3 connection test script using .env config.

Never prints the API key.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishguard.config import load_config
from phishguard.database import Database
from phishguard.virustotal import VirusTotalClient


def main() -> int:
    cfg = load_config(ensure_secret=False)
    if not cfg.has_vt_key():
        print("[SKIP] VT_API_KEY is not set in .env. Local detection works without it.")
        return 0
    db = Database(cfg.resolved_db_path)
    vt = VirusTotalClient(db=db, get_config_fn=lambda: cfg)
    print("Testing VirusTotal API v3 key (single lookup for example.com)...")
    ok, message = vt.test_api_key(cfg.vt_api_key)
    print(("[PASS] " if ok else "[FAIL] ") + message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
