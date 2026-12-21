"""Safe, bounded email parser supporting text, HTML, HTML attachments, and nested .eml."""

from __future__ import annotations

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.header import decode_header, make_header
from email.message import Message
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .config import (
    MAX_ATTACHMENT_HASH_BYTES,
    MAX_ATTACHMENTS,
    MAX_EMAIL_BYTES,
    MAX_HTML_PARSE_BYTES,
    MAX_MIME_PARTS,
    MAX_NESTING_DEPTH,
    MAX_PREVIEW_CHARS,
    MAX_TEXT_EXTRACT_CHARS,
    MAX_URLS_EXTRACTED,
)

# Plain-text URL regex (conservative to avoid eating trailing punctuation)
URL_TEXT_RE = re.compile(
    r"(?i)\b((?:https?|ftp)://[^\s<>\"'()]+|www\.[a-z0-9\-]+\.[a-z0-9.\-]{2,}[^\s<>\"'()]*)"
)

META_REFRESH_RE = re.compile(r"(?i)\burl\s*=\s*['\"]?([^'\"\s;>]+)")


def safe_decode_header(value: Optional[str]) -> str:
    """Safely decode RFC 2047 headers without crashing on malformed charsets."""
    if not value:
        return ""
    try:
        decoded = str(make_header(decode_header(value)))
    except Exception:
        try:
            parts: List[str] = []
            for raw_part, charset in decode_header(value):
                if isinstance(raw_part, bytes):
                    parts.append(raw_part.decode(charset or "utf-8", errors="replace"))
                else:
                    parts.append(str(raw_part))
            decoded = "".join(parts)
        except Exception:
            decoded = str(value)
    return decoded.replace("\x00", "").strip()


def extract_email_and_domain(raw_header: str) -> Tuple[str, str]:
    """Return (lowercased_email, lowercased_domain) from an address header."""
    decoded = safe_decode_header(raw_header)
    _, addr = parseaddr(decoded)
    addr = addr.strip().lower()
    if "@" not in addr:
        return addr, ""
    domain = addr.rsplit("@", 1)[-1].strip().strip("<>[]().,;").rstrip(".")
    return addr, domain


def normalize_url(raw_url: str) -> str:
    """Normalize extracted URL safely without visiting or resolving it."""
    if not raw_url:
        return ""
    cleaned = raw_url.strip().replace("\r", "").replace("\n", "").replace("\t", "").replace("\x00", "")
    # Strip common trailing punctuation from plain-text sentences
    cleaned = cleaned.rstrip(".,;:!?]>'\"")
    if cleaned.lower().startswith("www."):
        cleaned = "http://" + cleaned
    return cleaned


def defang_url(url: str) -> str:
    """Defang URL so it is safe to display as plain unclickable text."""
    if not url:
        return ""
    result = url.replace("\r", "").replace("\n", "").replace("\x00", "")
    result = re.sub(r"(?i)^http://", "hxxp://", result)
    result = re.sub(r"(?i)^https://", "hxxps://", result)
    result = re.sub(r"(?i)^ftp://", "fxp://", result)
    # Defang host separator and dots
    result = result.replace("@", "[@]").replace(".", "[.]")
    return result


def defang_host(host: str) -> str:
    """Defang a hostname or IP address for safe display."""
    if not host:
        return ""
    return host.replace("\r", "").replace("\n", "").replace("\x00", "").replace(".", "[.]")


def extract_host_from_url(url: str) -> str:
    """Extract lowercase hostname from a URL string without DNS lookups."""
    try:
        parsed = urlsplit(url)
        host = parsed.hostname or ""
        return host.strip().lower().rstrip(".")
    except Exception:
        return ""


@dataclass
class ExtractedLink:
    url: str
    visible_text: str = ""
    source: str = "text"  # html_anchor | html_form | html_meta | text | html_attachment | nested_eml
    defanged_url: str = ""
    host: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "url": self.url,
            "defanged_url": self.defanged_url or defang_url(self.url),
            "visible_text": self.visible_text[:300],
            "host": self.host or extract_host_from_url(self.url),
            "source": self.source,
        }


@dataclass
class ExtractedAttachment:
    filename: str
    content_type: str
    size: int
    sha256: str = ""
    sha256_skipped: bool = False
    is_html: bool = False
    is_eml: bool = False
    source_depth: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "sha256": self.sha256,
            "sha256_skipped": self.sha256_skipped,
            "is_html": self.is_html,
            "is_eml": self.is_eml,
            "source_depth": self.source_depth,
        }


@dataclass
class ParsedEmail:
    subject: str = ""
    message_id: str = ""
    from_raw: str = ""
    from_email: str = ""
    from_domain: str = ""
    reply_to_raw: str = ""
    reply_to_email: str = ""
    reply_to_domain: str = ""
    date_header: str = ""
    auth_headers: List[str] = field(default_factory=list)
    raw_size: int = 0
    text_body: str = ""
    body_preview: str = ""
    links: List[ExtractedLink] = field(default_factory=list)
    attachments: List[ExtractedAttachment] = field(default_factory=list)
    parse_complete: bool = True
    parse_warnings: List[str] = field(default_factory=list)


class _SafeHTMLStripper(HTMLParser):
    """Extract visible text and links from untrusted HTML without executing anything."""

    SKIP_TAGS = frozenset({"script", "style", "noscript", "template", "svg"})

    def __init__(self, source_label: str = "html_anchor") -> None:
        super().__init__(convert_charrefs=True)
        self.source_label = source_label
        self._skip_depth = 0
        self._in_anchor = False
        self._current_href: Optional[str] = None
        self._current_anchor_text: List[str] = []
        self.text_chunks: List[str] = []
        self.links: List[ExtractedLink] = []
        self._text_len = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        tag_l = tag.lower()
        if tag_l in self.SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return

        attr_map = {k.lower(): (v or "") for k, v in attrs if k}
        if tag_l == "a":
            href = attr_map.get("href", "").strip()
            if href:
                self._in_anchor = True
                self._current_href = href
                self._current_anchor_text = []
        elif tag_l == "form":
            action = attr_map.get("action", "").strip()
            if action and action.lower().startswith(("http://", "https://", "www.")):
                self._append_link(action, "", "html_form")
        elif tag_l == "area":
            href = attr_map.get("href", "").strip()
            if href:
                self._append_link(href, attr_map.get("alt", ""), self.source_label)
        elif tag_l == "meta":
            http_equiv = attr_map.get("http-equiv", "").lower()
            content = attr_map.get("content", "")
            if http_equiv == "refresh" and content:
                match = META_REFRESH_RE.search(content)
                if match:
                    self._append_link(match.group(1), "", "html_meta")
        elif tag_l in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "h4"):
            self._append_text("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self.SKIP_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if tag_l == "a" and self._in_anchor:
            visible = " ".join("".join(self._current_anchor_text).split())
            if self._current_href:
                self._append_link(self._current_href, visible, self.source_label)
            self._in_anchor = False
            self._current_href = None
            self._current_anchor_text = []
        elif tag_l in ("p", "div", "tr", "li"):
            self._append_text("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_anchor:
            self._current_anchor_text.append(data)
        self._append_text(data)

    def _append_text(self, chunk: str) -> None:
        if self._text_len >= MAX_TEXT_EXTRACT_CHARS:
            return
        remaining = MAX_TEXT_EXTRACT_CHARS - self._text_len
        clipped = chunk[:remaining]
        self.text_chunks.append(clipped)
        self._text_len += len(clipped)

    def _append_link(self, raw_url: str, visible_text: str, source: str) -> None:
        cleaned = normalize_url(raw_url)
        if not cleaned:
            return
        low = cleaned.lower()
        # Ignore harmless fragment/mailto/cid links, keep http/https/ftp/www
        if low.startswith(("#", "mailto:", "cid:", "tel:")):
            return
        if low.startswith(("javascript:", "data:", "vbscript:")):
            # Record truncated defanged notice without treating as network URL
            self.links.append(
                ExtractedLink(
                    url=cleaned[:160],
                    visible_text=visible_text,
                    source=source,
                    defanged_url=defang_url(cleaned[:160]),
                    host="",
                )
            )
            return
        if not low.startswith(("http://", "https://", "ftp://")):
            return
        self.links.append(
            ExtractedLink(
                url=cleaned[:2048],
                visible_text=visible_text[:300],
                source=source,
                defanged_url=defang_url(cleaned[:2048]),
                host=extract_host_from_url(cleaned),
            )
        )

    def get_text(self) -> str:
        # Flush unclosed anchor tag if HTML was malformed/truncated
        if self._in_anchor and self._current_href:
            visible = " ".join("".join(self._current_anchor_text).split())
            self._append_link(self._current_href, visible, self.source_label)
            self._in_anchor = False
            self._current_href = None
        raw = "".join(self.text_chunks)
        raw = raw.replace("\x00", "")
        raw = re.sub(r"[ \t]+", " ", raw)
        raw = re.sub(r"\n{3,}", "\n\n", raw)
        return raw.strip()


def _extract_links_from_text(text: str, source: str) -> List[ExtractedLink]:
    found: List[ExtractedLink] = []
    for match in URL_TEXT_RE.finditer(text):
        url = normalize_url(match.group(1))
        if url:
            found.append(
                ExtractedLink(
                    url=url[:2048],
                    visible_text="",
                    source=source,
                    defanged_url=defang_url(url[:2048]),
                    host=extract_host_from_url(url),
                )
            )
        if len(found) >= MAX_URLS_EXTRACTED:
            break
    return found


def _decode_part_bytes(payload: bytes, charset: Optional[str]) -> str:
    if not payload:
        return ""
    candidates = [charset, "utf-8", "latin-1"]
    for enc in candidates:
        if not enc:
            continue
        try:
            return payload.decode(enc, errors="replace").replace("\x00", "")
        except LookupError:
            continue
    return payload.decode("utf-8", errors="replace").replace("\x00", "")


def _add_link_dedup(
    links: List[ExtractedLink],
    seen: set[Tuple[str, str]],
    candidate: ExtractedLink,
    result: ParsedEmail,
) -> None:
    key = (candidate.url, candidate.visible_text)
    if key in seen:
        return
    if len(links) >= MAX_URLS_EXTRACTED:
        if "Maximum URL extraction limit reached; some links were skipped." not in result.parse_warnings:
            result.parse_warnings.append(
                "Maximum URL extraction limit reached; some links were skipped."
            )
        result.parse_complete = False
        return
    seen.add(key)
    links.append(candidate)


def _walk_message(
    msg: Message,
    depth: int,
    state: Dict[str, Any],
    result: ParsedEmail,
    text_parts: List[str],
    seen_links: set[Tuple[str, str]],
) -> None:
    """Safely traverse MIME tree explicitly with strict count, size, and nesting bounds."""
    if depth > MAX_NESTING_DEPTH:
        result.parse_complete = False
        msg_warn = f"Nested email exceeded maximum depth ({MAX_NESTING_DEPTH}); deeper content was not inspected."
        if msg_warn not in result.parse_warnings:
            result.parse_warnings.append(msg_warn)
        return

    if msg.is_multipart():
        children = msg.get_payload()
        if not isinstance(children, list):
            return
        for child in children:
            if not isinstance(child, Message):
                continue
            state["parts"] += 1
            if state["parts"] > MAX_MIME_PARTS:
                result.parse_complete = False
                msg_warn = f"Email exceeded maximum MIME part limit ({MAX_MIME_PARTS}); remaining parts were skipped."
                if msg_warn not in result.parse_warnings:
                    result.parse_warnings.append(msg_warn)
                return
            child_ct = (child.get_content_type() or "").lower()
            child_fn = safe_decode_header(child.get_filename()) if child.get_filename() else ""
            if child_ct == "message/rfc822" or child_fn.lower().endswith(".eml"):
                _handle_leaf_part(child, depth, state, result, text_parts, seen_links)
            elif child.is_multipart():
                _walk_message(child, depth, state, result, text_parts, seen_links)
            else:
                _handle_leaf_part(child, depth, state, result, text_parts, seen_links)
        return

    state["parts"] += 1
    if state["parts"] > MAX_MIME_PARTS:
        result.parse_complete = False
        msg_warn = f"Email exceeded maximum MIME part limit ({MAX_MIME_PARTS}); remaining parts were skipped."
        if msg_warn not in result.parse_warnings:
            result.parse_warnings.append(msg_warn)
        return
    _handle_leaf_part(msg, depth, state, result, text_parts, seen_links)


def _handle_leaf_part(
    part: Message,
    depth: int,
    state: Dict[str, Any],
    result: ParsedEmail,
    text_parts: List[str],
    seen_links: set[Tuple[str, str]],
) -> None:
    """Process a single non-multipart leaf or message/rfc822 attachment safely."""
    content_type = (part.get_content_type() or "application/octet-stream").lower()
    disposition = (part.get_content_disposition() or "").lower()
    raw_filename = part.get_filename()
    filename = safe_decode_header(raw_filename) if raw_filename else ""
    lower_name = filename.lower()

    is_eml_part = content_type == "message/rfc822" or lower_name.endswith(".eml")
    is_html_ext = lower_name.endswith((".html", ".htm", ".xhtml"))
    is_html_part = content_type == "text/html" or is_html_ext
    is_attachment = (
        disposition == "attachment"
        or bool(filename)
        or (content_type not in ("text/plain", "text/html", "message/rfc822"))
    )

    # Fetch payload safely without executing anything
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        result.parse_complete = False
        result.parse_warnings.append(f"Could not decode MIME part ({content_type}).")
        return

    if payload is None:
        # message/rfc822 parts often store a Message object list as payload
        raw_obj = part.get_payload()
        if isinstance(raw_obj, list) and raw_obj and isinstance(raw_obj[0], Message):
            if is_eml_part:
                nested_msg = raw_obj[0]
                try:
                    raw_nested = nested_msg.as_bytes() if hasattr(nested_msg, "as_bytes") else b""
                except Exception:
                    raw_nested = b""
                _record_attachment(
                    result,
                    state,
                    filename=filename or "attached-message.eml",
                    content_type=content_type,
                    payload=raw_nested,
                    is_html=False,
                    is_eml=True,
                    depth=depth,
                )
                nested_subj = safe_decode_header(nested_msg.get("Subject"))
                if nested_subj:
                    text_parts.append(f"\n[Attached email subject: {nested_subj}]\n")
                _walk_message(nested_msg, depth + 1, state, result, text_parts, seen_links)
            return
        payload = b""

    if not isinstance(payload, (bytes, bytearray)):
        payload = str(payload).encode("utf-8", errors="replace")
    else:
        payload = bytes(payload)

    # Record attachments (including HTML attachments and attached .eml)
    if is_attachment and (filename or disposition == "attachment" or is_eml_part or content_type not in ("text/plain", "text/html")):
        display_name = filename or f"unnamed-{state['attachments'] + 1}"
        _record_attachment(
            result,
            state,
            filename=display_name,
            content_type=content_type,
            payload=payload,
            is_html=is_html_part,
            is_eml=is_eml_part,
            depth=depth,
        )

    # Recurse into attached .eml bytes
    if is_eml_part and payload:
        if len(payload) > MAX_EMAIL_BYTES:
            result.parse_complete = False
            result.parse_warnings.append(
                f"Attached .eml '{filename or 'message.eml'}' exceeded size limit and was not parsed."
            )
        elif depth + 1 > MAX_NESTING_DEPTH:
            result.parse_complete = False
            msg_warn = f"Nested email exceeded maximum depth ({MAX_NESTING_DEPTH}); deeper content was not inspected."
            if msg_warn not in result.parse_warnings:
                result.parse_warnings.append(msg_warn)
        else:
            try:
                nested_msg = email.message_from_bytes(payload, policy=policy.compat32)
                nested_subj = safe_decode_header(nested_msg.get("Subject"))
                if nested_subj:
                    text_parts.append(f"\n[Attached email subject: {nested_subj}]\n")
                _walk_message(nested_msg, depth + 1, state, result, text_parts, seen_links)
            except Exception:
                result.parse_complete = False
                result.parse_warnings.append("Failed to parse an attached .eml message.")
        return

    # Parse HTML bodies and HTML attachments
    if is_html_part and payload:
        source_tag = (
            "nested_eml"
            if depth > 0
            else ("html_attachment" if (disposition == "attachment" or filename) else "html_anchor")
        )
        if len(payload) > MAX_HTML_PARSE_BYTES:
            result.parse_complete = False
            result.parse_warnings.append(
                f"HTML content ({filename or 'body'}) exceeded {MAX_HTML_PARSE_BYTES // (1024 * 1024)} MB parse limit; truncated."
            )
            payload = payload[:MAX_HTML_PARSE_BYTES]
        html_str = _decode_part_bytes(payload, part.get_content_charset())
        stripper = _SafeHTMLStripper(source_label=source_tag)
        try:
            stripper.feed(html_str)
            stripper.close()
        except Exception:
            result.parse_complete = False
            result.parse_warnings.append("HTML content was malformed and only partially parsed.")
        extracted_text = stripper.get_text()
        if extracted_text:
            text_parts.append(extracted_text)
        for link in stripper.links:
            _add_link_dedup(result.links, seen_links, link, result)
        for link in _extract_links_from_text(extracted_text, source_tag):
            if all(existing.url != link.url for existing in result.links):
                _add_link_dedup(result.links, seen_links, link, result)
        return

    # Parse plain-text bodies
    if content_type == "text/plain" and payload:
        source_tag = "nested_eml" if depth > 0 else "text"
        if len(payload) > MAX_HTML_PARSE_BYTES:
            result.parse_complete = False
            result.parse_warnings.append("Plain-text part exceeded size limit; truncated.")
            payload = payload[:MAX_HTML_PARSE_BYTES]
        text = _decode_part_bytes(payload, part.get_content_charset())
        if text:
            text_parts.append(text)
        for link in _extract_links_from_text(text, source_tag):
            _add_link_dedup(result.links, seen_links, link, result)


def _record_attachment(
    result: ParsedEmail,
    state: Dict[str, Any],
    filename: str,
    content_type: str,
    payload: bytes,
    is_html: bool,
    is_eml: bool,
    depth: int,
) -> None:
    if state["attachments"] >= MAX_ATTACHMENTS:
        result.parse_complete = False
        warn = f"Email exceeded maximum attachment limit ({MAX_ATTACHMENTS}); additional attachments were skipped."
        if warn not in result.parse_warnings:
            result.parse_warnings.append(warn)
        return
    state["attachments"] += 1
    size = len(payload)
    sha256_hex = ""
    skipped = False
    if size > MAX_ATTACHMENT_HASH_BYTES:
        skipped = True
        result.parse_complete = False
        result.parse_warnings.append(
            f"Attachment '{filename}' exceeded {MAX_ATTACHMENT_HASH_BYTES // (1024 * 1024)} MB hash limit."
        )
    elif size > 0:
        sha256_hex = hashlib.sha256(payload).hexdigest()
    result.attachments.append(
        ExtractedAttachment(
            filename=filename[:255],
            content_type=content_type,
            size=size,
            sha256=sha256_hex,
            sha256_skipped=skipped,
            is_html=is_html,
            is_eml=is_eml,
            source_depth=depth,
        )
    )


def parse_raw_email(raw_bytes: bytes) -> ParsedEmail:
    """Safely parse raw RFC 5322 email bytes into a ParsedEmail structure."""
    result = ParsedEmail(raw_size=len(raw_bytes) if raw_bytes else 0)
    if not raw_bytes:
        result.parse_complete = False
        result.parse_warnings.append("Email message was empty.")
        return result

    if len(raw_bytes) > MAX_EMAIL_BYTES:
        result.parse_complete = False
        result.parse_warnings.append(
            f"Email size ({len(raw_bytes) / (1024 * 1024):.1f} MB) exceeded the "
            f"{MAX_EMAIL_BYTES // (1024 * 1024)} MB safety limit; full parsing was skipped."
        )
        # Still try to extract headers from the initial 64 KB safely
        header_slice = raw_bytes[:65536]
        try:
            hdr_msg = email.message_from_bytes(header_slice, policy=policy.compat32)
            _populate_headers(hdr_msg, result)
        except Exception:
            pass
        return result

    try:
        msg = email.message_from_bytes(raw_bytes, policy=policy.compat32)
    except Exception:
        result.parse_complete = False
        result.parse_warnings.append("Malformed email structure could not be parsed.")
        return result

    _populate_headers(msg, result)

    text_parts: List[str] = []
    seen_links: set[Tuple[str, str]] = set()
    state = {"parts": 0, "attachments": 0}
    try:
        _walk_message(msg, 0, state, result, text_parts, seen_links)
    except Exception:
        result.parse_complete = False
        result.parse_warnings.append("Unexpected error while inspecting part of the email.")

    full_text = "\n\n".join(p for p in text_parts if p).replace("\x00", "")
    if len(full_text) > MAX_TEXT_EXTRACT_CHARS:
        full_text = full_text[:MAX_TEXT_EXTRACT_CHARS]
        result.parse_complete = False
        result.parse_warnings.append("Extracted text exceeded maximum length; truncated.")
    result.text_body = full_text
    result.body_preview = full_text[:MAX_PREVIEW_CHARS]
    return result


def _populate_headers(msg: Message, result: ParsedEmail) -> None:
    result.subject = safe_decode_header(msg.get("Subject"))[:500]
    result.message_id = safe_decode_header(msg.get("Message-ID"))[:255]
    result.from_raw = safe_decode_header(msg.get("From"))[:300]
    result.from_email, result.from_domain = extract_email_and_domain(result.from_raw)
    result.reply_to_raw = safe_decode_header(msg.get("Reply-To"))[:300]
    result.reply_to_email, result.reply_to_domain = extract_email_and_domain(result.reply_to_raw)
    result.date_header = safe_decode_header(msg.get("Date"))[:120]
    raw_auth = msg.get_all("Authentication-Results", []) or []
    result.auth_headers = [safe_decode_header(h) for h in raw_auth if h]
