"""Local phishing detection rules, SPF/DKIM/DMARC trust check, and verdict engine."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .config import (
    DANGEROUS_SCORE_THRESHOLD,
    DANGEROUS_VT_MALICIOUS_THRESHOLD,
    MAX_LOCAL_SCORE,
    RULE_LABELS,
    RULE_WEIGHTS,
    SUSPICIOUS_SCORE_THRESHOLD,
)
from .email_parser import ParsedEmail, defang_host, defang_url

# Common multi-part public suffixes for accurate base-domain comparisons
MULTI_PART_TLDS = frozenset(
    {
        "co.uk", "ac.uk", "org.uk", "gov.uk", "net.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.in", "ac.in", "edu.in", "gov.in", "org.in", "net.in",
        "co.nz", "co.jp", "co.za", "com.br", "com.mx", "home.arpa",
    }
)

# File extensions commonly used as disguises before a dangerous extension
INNOCENT_EXTENSIONS = frozenset(
    {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
        "txt", "csv", "rtf", "odt", "ods", "jpg", "jpeg",
        "png", "gif", "bmp", "webp", "mp3", "mp4", "wav",
        "zip", "rar", "7z", "tar", "gz",
    }
)

# Risky executable, script, macro, shortcut, and phishing attachment extensions
RISKY_EXTENSIONS = frozenset(
    {
        "exe", "scr", "bat", "cmd", "com", "pif", "msi", "msp",
        "vbs", "vbe", "js", "jse", "wsf", "wsh", "ps1", "psm1",
        "hta", "jar", "lnk", "reg", "iso", "img", "dmg", "vhd",
        "docm", "xlsm", "pptm", "dotm", "xltm", "xlam",
        "html", "htm", "xhtml", "svg", "shtml",
        "sh", "elf", "dll", "cpl", "chm", "py", "pyw", "apk",
    }
)

URL_SHORTENERS = frozenset(
    {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
        "tiny.cc", "bl.ink", "t.ly", "v.gd", "s.id", "lnkd.in",
        "trib.al", "fb.me", "clck.ru", "shorte.st", "bit.do",
    }
)

# Brand / portal names commonly impersonated in lookalike domains
PROTECTED_BRAND_TARGETS = (
    "google", "microsoft", "outlook", "office365", "apple", "icloud",
    "amazon", "paypal", "github", "dropbox", "netflix", "linkedin",
    "facebook", "instagram", "docusign", "adobe", "zoom", "slack",
    "chase", "wellsfargo", "bankofamerica", "citibank", "roundcube",
    "webmail", "university", "labportal",
)

# Patterns for urgent or password-requesting language
URGENT_LANGUAGE_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("urgent action phrasing", re.compile(r"\b(urgent|urgently|immediate action|action required|act now|immediately)\b", re.I)),
    ("account suspension threat", re.compile(r"\b(account\s+(?:has been|will be|is)\s+(?:suspended|locked|disabled|deactivated|closed|compromised)|suspended\s+account)\b", re.I)),
    ("password request", re.compile(r"\b((?:verify|confirm|reset|update|enter|re-enter|validate|keep)\s+(?:your\s+)?(?:current\s+)?password|password\s+(?:will\s+expire|has\s+expired|expiration|reset\s+required))\b", re.I)),
    ("credential / login pressure", re.compile(r"\b((?:verify|confirm|validate)\s+(?:your\s+)?(?:account|identity|credentials|login|sign-?in)|login\s+now|log\s+in\s+(?:now|immediately)|sign\s+in\s+(?:now|immediately)|click\s+(?:here|below)\s+to\s+(?:verify|login|log\s+in|sign\s+in|unlock|confirm))\b", re.I)),
    ("countdown / deadline warning", re.compile(r"\b(within\s+(?:12|24|48)\s+hours?|final\s+(?:notice|warning)|last\s+chance|expires?\s+today|unauthorized\s+(?:access|login|sign-?in)|unusual\s+sign-?in)\b", re.I)),
)

# Match domain-like tokens in visible link text (avoid matching file names like report.pdf)
DOMAIN_IN_TEXT_RE = re.compile(
    r"(?i)(?:https?://)?\b([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)\b"
)

COMMON_NON_DOMAIN_EXTS = frozenset(
    {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv",
        "jpg", "jpeg", "png", "gif", "svg", "zip", "rar", "mp3", "mp4",
        "exe", "scr", "bat", "js", "html", "htm", "eml", "json", "xml",
    }
)

AUTH_TOKEN_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)

RTL_OVERRIDE_CHARS = ("\u202e", "\u202d", "\u202a", "\u202b", "\u2066", "\u2067", "\u2068", "\u2069")


def _clean_host(host: str) -> str:
    return (host or "").strip().strip("[]").lower().rstrip(".")


def is_ip_address(host: str) -> bool:
    cleaned = _clean_host(host)
    if not cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def get_base_domain(domain: str) -> str:
    """Return simplified registrable domain (e.g., sub.lab.local -> lab.local, a.co.uk -> a.co.uk)."""
    cleaned = _clean_host(domain)
    if not cleaned:
        return ""
    if is_ip_address(cleaned):
        return cleaned
    parts = [p for p in cleaned.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _extract_visible_domain(visible_text: str) -> Optional[str]:
    if not visible_text:
        return None
    text = visible_text.strip()
    for match in DOMAIN_IN_TEXT_RE.finditer(text):
        candidate = match.group(1).lower().rstrip(".")
        if is_ip_address(candidate):
            return candidate
        parts = candidate.split(".")
        if len(parts) < 2:
            continue
        tld = parts[-1]
        # Skip pure numeric tokens like "1.5" or "2026.01"
        if tld.isdigit():
            continue
        # Skip obvious file names unless preceded by http(s)://
        raw_prefix = text[max(0, match.start() - 8) : match.start()].lower()
        has_scheme = raw_prefix.endswith("http://") or raw_prefix.endswith("https://")
        if not has_scheme and tld in COMMON_NON_DOMAIN_EXTS:
            continue
        # Single-letter tld isn't a real domain
        if len(tld) < 2:
            continue
        return candidate
    return None


def _normalize_confusables(label: str) -> str:
    """Normalize common ASCII typosquat/homoglyph substitutions for brand comparison."""
    s = label.lower()
    s = s.replace("rn", "m").replace("vv", "w")
    trans = str.maketrans(
        {
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "8": "b",
            "@": "a",
        }
    )
    return s.translate(trans)


def _levenshtein_is_one(a: str, b: str) -> bool:
    """Return True if edit distance between strings `a` and `b` is exactly 1."""
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or a == b:
        return False
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    if la > lb:
        a, b = b, a
    i = j = diffs = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            diffs += 1
            j += 1
            if diffs > 1:
                return False
    return True


def _check_lookalike_domain(domain: str) -> Optional[str]:
    """Return a plain-English reason if domain is punycode, homoglyph, or brand lookalike."""
    cleaned = _clean_host(domain)
    if not cleaned or is_ip_address(cleaned):
        return None
    if any(ord(ch) > 127 for ch in cleaned):
        return f"Domain '{defang_host(cleaned)}' contains non-ASCII/homoglyph characters."
    labels = cleaned.split(".")
    if any(lbl.startswith("xn--") for lbl in labels):
        return f"Domain '{defang_host(cleaned)}' uses punycode encoding (xn--), often used for spoofing."

    # Check base label (e.g. "paypa1" in "paypa1.com" or "login-micros0ft.example")
    base = get_base_domain(cleaned)
    base_label = base.split(".")[0] if base else ""
    if not base_label or len(base_label) < 4:
        return None

    # Exact legitimate brand names should never self-flag
    if base_label in PROTECTED_BRAND_TARGETS:
        return None

    norm = _normalize_confusables(base_label)
    for target in PROTECTED_BRAND_TARGETS:
        if len(target) < 5:
            continue
        if norm == target and base_label != target:
            return (
                f"Domain '{defang_host(cleaned)}' mimics '{target}' using lookalike characters."
            )
        if len(base_label) >= 5 and _levenshtein_is_one(base_label, target):
            return (
                f"Domain '{defang_host(cleaned)}' closely resembles '{target}' (possible typosquat)."
            )
        # Catch hyphens around brand name like "microsoft-secure-login.com" (only on non-official base)
        if "-" in base_label and target in base_label.split("-"):
            return (
                f"Domain '{defang_host(cleaned)}' embeds '{target}' inside a deceptive domain name."
            )
    return None


@dataclass
class AuthCheckResult:
    spf: str = "unverified"
    dkim: str = "unverified"
    dmarc: str = "unverified"
    trusted_server_id: str = ""
    note: str = ""


def check_authentication_headers(
    auth_headers: Sequence[str],
    trusted_server_id: str,
) -> AuthCheckResult:
    """Trust SPF/DKIM/DMARC ONLY from the topmost header matching trusted_server_id."""
    trusted_id = (trusted_server_id or "").strip().lower()
    if not trusted_id:
        return AuthCheckResult(
            note="No trusted mail server ID is configured, so SPF/DKIM/DMARC headers are marked unverified."
        )
    if not auth_headers:
        return AuthCheckResult(
            trusted_server_id=trusted_id,
            note="No Authentication-Results header was present in this message.",
        )

    matched_headers: List[str] = []
    untrusted_count = 0
    for raw in auth_headers:
        folded = " ".join((raw or "").split())
        if not folded:
            continue
        # RFC 8601: authserv-id is the token before the first ';'
        head = folded.split(";", 1)[0].strip()
        # Strip optional trailing comment "(...)"
        token_match = re.match(r"^([^\s;(]+)", head)
        authserv_id = token_match.group(1).lower().rstrip(".") if token_match else ""
        if authserv_id == trusted_id:
            matched_headers.append(folded)
        else:
            untrusted_count += 1

    if not matched_headers:
        return AuthCheckResult(
            trusted_server_id=trusted_id,
            note=(
                f"Ignored {untrusted_count} Authentication-Results header(s) from untrusted "
                f"server ID(s); expected '{trusted_id}'."
            ),
        )

    # Trust only the topmost matching header (prepended by the local MTA)
    top_header = matched_headers[0]
    results = {"spf": "unverified", "dkim": "unverified", "dmarc": "unverified"}
    body_part = top_header.split(";", 1)[1] if ";" in top_header else ""
    for mechanism, status in AUTH_TOKEN_RE.findall(body_part):
        mech_l = mechanism.lower()
        if results[mech_l] == "unverified":
            results[mech_l] = status.lower()

    notes: List[str] = [f"Verified using trusted server ID '{trusted_id}'."]
    if len(matched_headers) > 1:
        notes.append(
            f"Ignored {len(matched_headers) - 1} duplicate lower header(s) claiming '{trusted_id}'."
        )
    if untrusted_count > 0:
        notes.append(f"Ignored {untrusted_count} untrusted header(s) from other server IDs.")

    return AuthCheckResult(
        spf=results["spf"],
        dkim=results["dkim"],
        dmarc=results["dmarc"],
        trusted_server_id=trusted_id,
        note=" ".join(notes),
    )


@dataclass
class TriggeredRule:
    rule_id: str
    label: str
    weight: int
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "label": self.label,
            "weight": self.weight,
            "evidence": self.evidence[:5],
        }


@dataclass
class LocalDetectionResult:
    score: int
    triggered_rules: List[TriggeredRule]
    auth: AuthCheckResult


def run_local_detection(
    parsed: ParsedEmail,
    trusted_auth_server_id: str = "",
) -> LocalDetectionResult:
    """Evaluate all 7 local phishing rules (each counted once) and auth headers."""
    rules_map: Dict[str, List[str]] = {}

    def trigger(rule_id: str, detail: str) -> None:
        bucket = rules_map.setdefault(rule_id, [])
        if detail and detail not in bucket and len(bucket) < 5:
            bucket.append(detail)

    # 1, 2, 3, 7: Inspect extracted links
    for link in parsed.links:
        url = link.url or ""
        host = _clean_host(link.host)
        safe_url = defang_url(url)

        # Userinfo '@' authority deception (e.g., https://trusted.com@evil.com/login)
        try:
            parts = urlsplit(url)
            if parts.username and parts.hostname:
                trigger(
                    "lookalike_or_punycode",
                    f"URL hides the real host behind '@' trick: {safe_url}",
                )
        except Exception:
            pass

        # Rule: ip_url (35)
        if host and is_ip_address(host):
            trigger("ip_url", f"Link uses IP address {defang_host(host)}: {safe_url}")

        # Rule: mismatched_link_text (30)
        if link.visible_text and host:
            visible_dom = _extract_visible_domain(link.visible_text)
            if visible_dom:
                vis_base = get_base_domain(visible_dom)
                actual_base = get_base_domain(host)
                if vis_base and actual_base and vis_base != actual_base:
                    trigger(
                        "mismatched_link_text",
                        f"Link text displays '{defang_host(visible_dom)}' but actually points to '{defang_host(host)}'.",
                    )

        # Rule: lookalike_or_punycode (30)
        if host:
            lookalike_reason = _check_lookalike_domain(host)
            if lookalike_reason:
                trigger("lookalike_or_punycode", lookalike_reason)

        # Rule: url_shortener (15)
        if host:
            base = get_base_domain(host)
            if host in URL_SHORTENERS or base in URL_SHORTENERS:
                trigger("url_shortener", f"Shortened URL hides target destination: {safe_url}")

    # Also check sender & reply-to domains for lookalike/punycode
    for label, dom in (("Sender", parsed.from_domain), ("Reply-To", parsed.reply_to_domain)):
        if dom:
            lookalike_reason = _check_lookalike_domain(dom)
            if lookalike_reason:
                trigger("lookalike_or_punycode", f"{label}: {lookalike_reason}")

    # Rule: risky_or_double_extension (40)
    for att in parsed.attachments:
        fname = (att.filename or "").strip()
        if any(ch in fname for ch in RTL_OVERRIDE_CHARS):
            trigger(
                "risky_or_double_extension",
                f"Attachment filename contains a hidden right-to-left override character to disguise its extension.",
            )
            continue
        cleaned_name = fname.rstrip(" .").lower()
        parts = [p for p in cleaned_name.split(".") if p]
        if len(parts) >= 3 and parts[-2] in INNOCENT_EXTENSIONS and parts[-1] in RISKY_EXTENSIONS:
            trigger(
                "risky_or_double_extension",
                f"Attachment '{fname}' uses a double extension (.{parts[-2]}.{parts[-1]}) to disguise its file type.",
            )
        elif len(parts) >= 2 and parts[-1] in RISKY_EXTENSIONS:
            trigger(
                "risky_or_double_extension",
                f"Attachment '{fname}' has a risky file extension (.{parts[-1]}).",
            )

    # Rule: urgent_or_password_language (20)
    combined_text = f"{parsed.subject}\n{parsed.text_body}"
    for label, pattern in URGENT_LANGUAGE_PATTERNS:
        m = pattern.search(combined_text)
        if m:
            snippet = " ".join(m.group(0).split())[:80]
            trigger("urgent_or_password_language", f"Detected {label}: \"{snippet}\".")

    # Rule: reply_to_mismatch (15)
    if parsed.from_domain and parsed.reply_to_domain:
        from_base = get_base_domain(parsed.from_domain)
        reply_base = get_base_domain(parsed.reply_to_domain)
        if from_base and reply_base and from_base != reply_base:
            trigger(
                "reply_to_mismatch",
                f"Replies go to '{defang_host(parsed.reply_to_domain)}' instead of sender domain '{defang_host(parsed.from_domain)}'.",
            )

    triggered: List[TriggeredRule] = []
    score = 0
    for rule_id, weight in RULE_WEIGHTS.items():
        if rule_id in rules_map:
            score += weight
            triggered.append(
                TriggeredRule(
                    rule_id=rule_id,
                    label=RULE_LABELS.get(rule_id, rule_id),
                    weight=weight,
                    evidence=rules_map[rule_id],
                )
            )
    score = min(MAX_LOCAL_SCORE, score)
    auth = check_authentication_headers(parsed.auth_headers, trusted_auth_server_id)
    return LocalDetectionResult(score=score, triggered_rules=triggered, auth=auth)


def determine_verdict(
    local_score: int,
    triggered_rules: Sequence[Dict[str, Any]],
    parse_complete: bool,
    parse_warnings: Sequence[str],
    has_vt_key: bool,
    vt_lookups: Sequence[Dict[str, Any]],
) -> Tuple[str, List[str], int, int, str]:
    """Compute verdict strictly in the required priority order.

    1. Dangerous (red): 3+ engines report malicious, or local score 70+.
    2. Suspicious (amber): 1-2 engines report malicious or suspicious, or score 35-69.
    3. Not fully checked (grey): no API key, or any applicable lookup is pending,
       unknown or failed (or halted), or the email could not be fully parsed.
    4. No threats found (green): everything else. Never say "guaranteed safe".
    """
    applicable = [item for item in vt_lookups if item.get("status") != "not_applicable"]
    malicious_engines: set[str] = set()
    suspicious_engines: set[str] = set()
    max_malicious = 0
    max_suspicious = 0

    pending_count = 0
    unknown_count = 0
    failed_count = 0
    halted_count = 0

    for item in applicable:
        st = item.get("status", "")
        mal = int(item.get("malicious", 0) or 0)
        susp = int(item.get("suspicious", 0) or 0)
        if mal > max_malicious:
            max_malicious = mal
        if susp > max_suspicious:
            max_suspicious = susp
        for eng in item.get("flagged_engines", []) or []:
            if isinstance(eng, str):
                if eng.startswith("mal:"):
                    malicious_engines.add(eng[4:])
                elif eng.startswith("susp:"):
                    suspicious_engines.add(eng[5:])
                else:
                    malicious_engines.add(eng)
        if st in ("pending", "in_progress"):
            pending_count += 1
        elif st == "unknown":
            unknown_count += 1
        elif st == "failed":
            failed_count += 1
        elif st == "halted":
            halted_count += 1

    vt_mal_count = max(max_malicious, len(malicious_engines))
    vt_susp_count = max(max_suspicious, len(suspicious_engines))

    if not has_vt_key:
        vt_state = "no_key"
    elif not applicable:
        vt_state = "not_applicable"
    elif pending_count > 0:
        vt_state = "pending"
    elif halted_count > 0:
        vt_state = "halted"
    elif failed_count > 0:
        vt_state = "failed"
    elif unknown_count > 0:
        vt_state = "unknown"
    else:
        vt_state = "complete"

    reasons: List[str] = []
    for rule in triggered_rules:
        reasons.append(f"{rule['label']} (+{rule['weight']} points).")

    # Priority 1: Dangerous
    if vt_mal_count >= DANGEROUS_VT_MALICIOUS_THRESHOLD or local_score >= DANGEROUS_SCORE_THRESHOLD:
        if vt_mal_count >= DANGEROUS_VT_MALICIOUS_THRESHOLD:
            reasons.insert(
                0,
                f"VirusTotal reported {vt_mal_count} security engine(s) flagging an indicator as malicious.",
            )
        if local_score >= DANGEROUS_SCORE_THRESHOLD:
            reasons.insert(
                0,
                f"Local phishing risk score is {local_score}/100 (70+ is classified as Dangerous).",
            )
        return "Dangerous", reasons, vt_mal_count, vt_susp_count, vt_state

    # Priority 2: Suspicious
    if vt_mal_count >= 1 or vt_susp_count >= 1 or local_score >= SUSPICIOUS_SCORE_THRESHOLD:
        if vt_mal_count >= 1 or vt_susp_count >= 1:
            reasons.insert(
                0,
                f"VirusTotal reported {vt_mal_count} malicious and {vt_susp_count} suspicious engine flag(s).",
            )
        if local_score >= SUSPICIOUS_SCORE_THRESHOLD:
            reasons.insert(
                0,
                f"Local phishing risk score is {local_score}/100 (35-69 is classified as Suspicious).",
            )
        return "Suspicious", reasons, vt_mal_count, vt_susp_count, vt_state

    # Priority 3: Not fully checked
    incomplete_reasons: List[str] = []
    if not parse_complete:
        incomplete_reasons.append(
            parse_warnings[0] if parse_warnings else "This email could not be fully parsed."
        )
    if not has_vt_key:
        incomplete_reasons.append(
            "No VirusTotal API key is configured, so reputation checks could not be completed."
        )
    else:
        if pending_count > 0:
            incomplete_reasons.append(
                f"{pending_count} VirusTotal lookup(s) are still pending."
            )
        if halted_count > 0:
            incomplete_reasons.append(
                f"{halted_count} VirusTotal lookup(s) were halted when protection stopped."
            )
        if unknown_count > 0:
            incomplete_reasons.append(
                f"{unknown_count} applicable indicator(s) are unknown to VirusTotal."
            )
        if failed_count > 0:
            incomplete_reasons.append(
                f"{failed_count} VirusTotal lookup(s) failed due to an API or network error."
            )

    if incomplete_reasons:
        return "Not fully checked", incomplete_reasons + reasons, vt_mal_count, vt_susp_count, vt_state

    # Priority 4: No threats found (never claim "guaranteed safe")
    summary_reasons = list(reasons)
    if applicable:
        summary_reasons.insert(
            0,
            "Local rules stayed below the warning threshold and completed VirusTotal checks found no flags. Always stay cautious with unexpected messages.",
        )
    else:
        summary_reasons.insert(
            0,
            "Local rules stayed below the warning threshold and no external public indicators required VirusTotal lookup. Always stay cautious with unexpected messages.",
        )
    return "No threats found", summary_reasons, vt_mal_count, vt_susp_count, vt_state
