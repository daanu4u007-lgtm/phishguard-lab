"""VirusTotal API v3 client with strict private/internal filtering, persistent cache, and quota limits."""

from __future__ import annotations

import base64
import ipaddress
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

import requests

from .config import (
    DEFAULT_INTERNAL_SUFFIXES,
    VT_BASE_URL,
    VT_CACHE_TTL_KNOWN_SECONDS,
    VT_CACHE_TTL_UNKNOWN_SECONDS,
    VT_MAX_RETRIES,
    VT_RATE_PER_DAY,
    VT_RATE_PER_MINUTE,
    VT_REQUEST_TIMEOUT_SECONDS,
)
from .database import Database
from .detector import is_ip_address
from .email_parser import ExtractedAttachment, ExtractedLink, defang_host, defang_url

logger = logging.getLogger("phishguard.virustotal")

SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def is_private_or_internal_host(host: str, internal_domains: Sequence[str] = ()) -> bool:
    """Return True if a host/IP must NEVER be sent to VirusTotal."""
    cleaned = (host or "").strip().strip("[]").lower().rstrip(".")
    if not cleaned:
        return True

    # Check IPv4 / IPv6 addresses
    try:
        ip = ipaddress.ip_address(cleaned)
        if getattr(ip, "ipv4_mapped", None) is not None:
            ip = ip.ipv4_mapped
        return bool(
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        pass

    # Localhost and single-label internal hostnames (e.g. "pc1", "mail", "intranet")
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        return True
    if "." not in cleaned:
        return True

    # Reserved/local domain suffixes
    for suffix in DEFAULT_INTERNAL_SUFFIXES:
        if cleaned == suffix.lstrip(".") or cleaned.endswith(suffix):
            return True

    # User-configured lab/internal domains
    for dom in internal_domains:
        d = (dom or "").strip().lower().lstrip("*.").rstrip(".")
        if not d:
            continue
        if cleaned == d or cleaned.endswith("." + d):
            return True

    return False


def vt_url_id(url: str) -> str:
    """Encode URL into VirusTotal API v3 URL identifier (unpadded base64url)."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def extract_vt_indicators(
    links: Sequence[ExtractedLink],
    attachments: Sequence[ExtractedAttachment],
    internal_domains: Sequence[str],
) -> List[Tuple[str, str, str, str]]:
    """Return deduplicated list of (indicator_type, value, display_value, initial_status).

    Never includes private IPs or internal hostnames as pending lookups; marks them 'not_applicable'.
    """
    items: List[Tuple[str, str, str, str]] = []
    seen: set[Tuple[str, str]] = set()

    def add(itype: str, val: str, disp: str, status: str) -> None:
        key = (itype, val)
        if key in seen or not val:
            return
        seen.add(key)
        items.append((itype, val, disp, status))

    for link in links:
        url = (link.url or "").strip()
        if not url:
            continue
        low = url.lower()
        if not low.startswith(("http://", "https://")):
            continue
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").strip().strip("[]").lower().rstrip(".")
        except Exception:
            continue
        if not host:
            continue

        internal = is_private_or_internal_host(host, internal_domains)
        if internal:
            add("url", url, defang_url(url), "not_applicable")
            continue

        add("url", url, defang_url(url), "pending")
        if is_ip_address(host):
            add("ip", host, defang_host(host), "pending")
        else:
            add("domain", host, defang_host(host), "pending")

    for att in attachments:
        sha = (att.sha256 or "").strip().lower()
        if sha and SHA256_RE.match(sha):
            label = f"{att.filename} ({sha[:12]}...)"
            add("sha256", sha, label, "pending")

    return items


@dataclass
class VTLookupOutcome:
    status: str  # done | unknown | failed | rate_limited | auth_error
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    flagged_engines: List[str] = field(default_factory=list)
    error_message: str = ""
    from_cache: bool = False
    retry_after: int = 0


def _parse_vt_stats(payload: Dict[str, Any]) -> Tuple[int, int, int, int, List[str]]:
    """Extract engine stats and flagged engine names from a VT API v3 JSON payload."""
    attrs = (payload.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal = int(stats.get("malicious", 0) or 0)
    susp = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)

    flagged: List[str] = []
    results = attrs.get("last_analysis_results") or {}
    if isinstance(results, dict):
        for engine_name, detail in results.items():
            if not isinstance(detail, dict):
                continue
            category = str(detail.get("category", "")).lower()
            if category == "malicious":
                flagged.append(f"mal:{engine_name}")
            elif category == "suspicious":
                flagged.append(f"susp:{engine_name}")
    return mal, susp, harmless, undetected, sorted(flagged)[:50]


class VirusTotalClient:
    """Thread-safe VirusTotal API v3 lookup client enforcing quota and cache rules."""

    def __init__(
        self,
        db: Database,
        get_config_fn: Callable[[], Any],
        http_session: Optional[Any] = None,
    ) -> None:
        self.db = db
        self._get_config = get_config_fn
        self._session = http_session or requests.Session()
        self._invalid_key_seen: Optional[str] = None

    def clear_invalid_key_flag(self) -> None:
        self._invalid_key_seen = None

    def is_key_flagged_invalid(self, api_key: str) -> bool:
        return bool(api_key and self._invalid_key_seen == api_key)

    def _headers(self, api_key: str) -> Dict[str, str]:
        return {
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "PhishGuardLab/1.0",
        }

    def check_quota_wait_seconds(self) -> Tuple[float, bool]:
        """Return (seconds_to_wait, daily_limit_exhausted)."""
        usage = self.db.get_vt_quota_usage()
        if usage["today"] >= VT_RATE_PER_DAY:
            return 0.0, True
        if usage["last_minute"] >= VT_RATE_PER_MINUTE:
            oldest = usage["oldest_in_minute"]
            if oldest is not None:
                wait = max(1.0, (oldest + 60.5) - time.time())
                return wait, False
            return 16.0, False
        return 0.0, False

    def lookup(
        self,
        indicator_type: str,
        indicator_value: str,
        api_key: str,
        submit_unknown_urls: bool = False,
        internal_domains: Sequence[str] = (),
    ) -> VTLookupOutcome:
        """Perform cached, rate-limit-aware VirusTotal API v3 lookup.

        Never sends private IPs or internal hostnames. Never uploads files or email content.
        """
        if not api_key:
            return VTLookupOutcome(status="failed", error_message="No VirusTotal API key configured.")

        # Double-check defense-in-depth before any outbound request
        if indicator_type in ("domain", "ip"):
            if is_private_or_internal_host(indicator_value, internal_domains):
                return VTLookupOutcome(
                    status="done",
                    error_message="Private or internal host skipped (not applicable).",
                )
        elif indicator_type == "url":
            try:
                host = urlsplit(indicator_value).hostname or ""
            except Exception:
                host = ""
            if is_private_or_internal_host(host, internal_domains):
                return VTLookupOutcome(
                    status="done",
                    error_message="Private or internal URL skipped (not applicable).",
                )
        elif indicator_type == "sha256":
            if not SHA256_RE.match(indicator_value.lower()):
                return VTLookupOutcome(status="failed", error_message="Invalid SHA-256 hash.")
        else:
            return VTLookupOutcome(status="failed", error_message="Unsupported indicator type.")

        # 1. Check persistent SQLite cache first
        cached = self.db.get_vt_cache(indicator_type, indicator_value)
        if cached is not None:
            return VTLookupOutcome(
                status=cached["status"],
                malicious=cached["malicious"],
                suspicious=cached["suspicious"],
                harmless=cached["harmless"],
                undetected=cached["undetected"],
                flagged_engines=cached["flagged_engines"],
                from_cache=True,
                error_message="Served from local cache." if cached["status"] == "done" else "Indicator previously unknown to VirusTotal (cached).",
            )

        if self.is_key_flagged_invalid(api_key):
            return VTLookupOutcome(
                status="auth_error",
                error_message="VirusTotal API key was rejected (HTTP 401). Replace it in Settings.",
            )

        # 2. Enforce persistent daily / per-minute quota
        wait_s, daily_exhausted = self.check_quota_wait_seconds()
        if daily_exhausted:
            return VTLookupOutcome(
                status="failed",
                error_message=f"Daily VirusTotal quota reached ({VT_RATE_PER_DAY}/day). Resumes tomorrow (UTC).",
            )
        if wait_s > 0:
            return VTLookupOutcome(
                status="rate_limited",
                retry_after=int(wait_s) + 1,
                error_message=f"Waiting for VirusTotal per-minute limit ({VT_RATE_PER_MINUTE}/min).",
            )

        # 3. Build read-only API v3 endpoint URL
        if indicator_type == "url":
            endpoint = f"{VT_BASE_URL}/urls/{vt_url_id(indicator_value)}"
        elif indicator_type == "domain":
            endpoint = f"{VT_BASE_URL}/domains/{indicator_value}"
        elif indicator_type == "ip":
            endpoint = f"{VT_BASE_URL}/ip_addresses/{indicator_value}"
        else:
            endpoint = f"{VT_BASE_URL}/files/{indicator_value.lower()}"

        try:
            resp = self._session.get(
                endpoint,
                headers=self._headers(api_key),
                timeout=VT_REQUEST_TIMEOUT_SECONDS,
            )
        except requests.Timeout:
            self.db.record_vt_request(indicator_type, 0)
            return VTLookupOutcome(
                status="failed",
                error_message="VirusTotal request timed out. Check PC3's internet interface.",
            )
        except requests.RequestException:
            return VTLookupOutcome(
                status="failed",
                error_message="Could not reach VirusTotal API. Check PC3's internet connection.",
            )

        status_code = int(getattr(resp, "status_code", 0) or 0)
        self.db.record_vt_request(indicator_type, status_code)

        if status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                return VTLookupOutcome(
                    status="failed",
                    error_message="VirusTotal returned an invalid JSON response.",
                )
            mal, susp, harmless, undetected, flagged = _parse_vt_stats(data)
            self.db.set_vt_cache(
                indicator_type,
                indicator_value,
                "done",
                mal,
                susp,
                harmless,
                undetected,
                flagged,
                VT_CACHE_TTL_KNOWN_SECONDS,
            )
            return VTLookupOutcome(
                status="done",
                malicious=mal,
                suspicious=susp,
                harmless=harmless,
                undetected=undetected,
                flagged_engines=flagged,
            )

        if status_code == 404:
            # Optional opt-in URL submission ONLY (never files or email content!)
            if indicator_type == "url" and submit_unknown_urls:
                self._submit_unknown_url(indicator_value, api_key)
                return VTLookupOutcome(
                    status="unknown",
                    error_message="URL was unknown to VirusTotal and was submitted per your opt-in setting. Re-check later for results.",
                )
            self.db.set_vt_cache(
                indicator_type,
                indicator_value,
                "unknown",
                0,
                0,
                0,
                0,
                [],
                VT_CACHE_TTL_UNKNOWN_SECONDS,
            )
            return VTLookupOutcome(
                status="unknown",
                error_message="No existing VirusTotal report found for this indicator.",
            )

        if status_code == 401:
            self._invalid_key_seen = api_key
            logger.warning("VirusTotal returned HTTP 401 Unauthorized.")
            return VTLookupOutcome(
                status="auth_error",
                error_message="VirusTotal rejected the API key (HTTP 401). Please update or remove it in Settings.",
            )

        if status_code == 429:
            retry_after = 60
            try:
                raw_ra = resp.headers.get("Retry-After")
                if raw_ra:
                    retry_after = max(15, min(300, int(raw_ra)))
            except (TypeError, ValueError):
                retry_after = 60
            logger.warning("VirusTotal rate limit reached (HTTP 429); backing off %ss.", retry_after)
            return VTLookupOutcome(
                status="rate_limited",
                retry_after=retry_after,
                error_message="VirusTotal API rate limit hit (HTTP 429). Retrying after backoff.",
            )

        return VTLookupOutcome(
            status="failed",
            error_message=f"VirusTotal API returned HTTP {status_code}.",
        )

    def _submit_unknown_url(self, url: str, api_key: str) -> bool:
        """Submit an unknown PUBLIC URL for scanning (only when explicitly enabled)."""
        wait_s, daily_exhausted = self.check_quota_wait_seconds()
        if daily_exhausted or wait_s > 0:
            return False
        try:
            resp = self._session.post(
                f"{VT_BASE_URL}/urls",
                headers=self._headers(api_key),
                data={"url": url},
                timeout=VT_REQUEST_TIMEOUT_SECONDS,
            )
            self.db.record_vt_request("url_submit", int(getattr(resp, "status_code", 0) or 0))
            return int(getattr(resp, "status_code", 0) or 0) in (200, 201)
        except Exception:
            return False

    def test_api_key(self, api_key: str) -> Tuple[bool, str]:
        """Verify an API key with a single lightweight domain lookup (example.com)."""
        key = (api_key or "").strip()
        if not key:
            return False, "No VirusTotal API key is entered or saved."
        wait_s, daily_exhausted = self.check_quota_wait_seconds()
        if daily_exhausted:
            return False, f"Daily VirusTotal quota reached ({VT_RATE_PER_DAY}/day). Cannot run test now."
        if wait_s > 0:
            return False, f"Rate limit active ({VT_RATE_PER_MINUTE}/min). Wait {int(wait_s) + 1}s and try again."
        try:
            resp = self._session.get(
                f"{VT_BASE_URL}/domains/example.com",
                headers=self._headers(key),
                timeout=VT_REQUEST_TIMEOUT_SECONDS,
            )
        except requests.Timeout:
            return False, "Timed out reaching VirusTotal. Check PC3's internet interface."
        except requests.RequestException:
            return False, "Network error reaching VirusTotal. Check PC3's internet connection."

        code = int(getattr(resp, "status_code", 0) or 0)
        self.db.record_vt_request("test", code)
        if code == 200:
            self._invalid_key_seen = None
            return True, "VirusTotal API key is valid and connected successfully."
        if code == 401:
            self._invalid_key_seen = key
            return False, "VirusTotal rejected the API key (HTTP 401 Unauthorized)."
        if code == 429:
            return False, "VirusTotal rate limit reached (HTTP 429). Wait a minute and retry."
        return False, f"VirusTotal returned unexpected HTTP status {code}."
