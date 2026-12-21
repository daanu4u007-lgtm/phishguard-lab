"""Safe Ubuntu desktop notifications via notify-send (best-effort, shell=False)."""

from __future__ import annotations

import logging
import shutil
import subprocess

logger = logging.getLogger("phishguard.notifications")


def _sanitize_text(text: str, max_len: int = 160) -> str:
    cleaned = "".join(ch for ch in (text or "") if ch >= " " or ch == " ")
    return cleaned.strip()[:max_len]


def send_desktop_alert(title: str, message: str, urgency: str = "critical") -> bool:
    """Send a local desktop notification using notify-send if available on Ubuntu."""
    binary = shutil.which("notify-send")
    if not binary:
        return False
    safe_urgency = urgency if urgency in ("low", "normal", "critical") else "normal"
    safe_title = _sanitize_text(title, 80) or "PhishGuard Lab Alert"
    safe_message = _sanitize_text(message, 220) or "Potential phishing email detected."
    try:
        subprocess.run(
            [binary, "-u", safe_urgency, "-a", "PhishGuard Lab", "--", safe_title, safe_message],
            check=False,
            timeout=5,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            shell=False,
        )
        return True
    except Exception as exc:
        logger.debug("Desktop notification failed: %s", type(exc).__name__)
        return False
