import hashlib
import re
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse


URL_REGEX = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class LinkAndTextExtractor(HTMLParser):
    """Lightweight stdlib HTML parser to extract visible text and anchor (href, text) pairs."""

    def __init__(self) -> None:
        super().__init__()
        self.text_chunks: List[str] = []
        self.links: List[Tuple[str, str]] = []
        self._current_href: str | None = None
        self._current_anchor_text: List[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style"}:
            self._skip_depth += 1
        elif tag_l == "a":
            attr_dict = dict(attrs)
            href = (attr_dict.get("href") or "").strip()
            if href:
                self._current_href = href
                self._current_anchor_text = []

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in {"script", "style"} and self._skip_depth > 0:
            self._skip_depth -= 1
        elif tag_l == "a" and self._current_href is not None:
            anchor_text = " ".join(self._current_anchor_text).strip()
            self.links.append((self._current_href, anchor_text))
            self._current_href = None
            self._current_anchor_text = []

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        cleaned = data.strip()
        if cleaned:
            self.text_chunks.append(cleaned)
            if self._current_href is not None:
                self._current_anchor_text.append(cleaned)


def extract_domain(address: str) -> str:
    _, email_addr = parseaddr(address or "")
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].strip().lower()
    return ""


def parse_auth_header(auth_header: str, received_spf: str) -> Dict[str, str]:
    combined = f"{auth_header or ''} {received_spf or ''}".lower()

    def find_result(mech: str) -> str:
        match = re.search(rf"\b{mech}\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)", combined)
        if match:
            return match.group(1).upper()
        if mech == "spf" and received_spf:
            first_word = received_spf.strip().split()[0].lower()
            if first_word in {"pass", "fail", "softfail", "neutral", "none"}:
                return first_word.upper()
        return "NOT FOUND"

    return {
        "spf": find_result("spf"),
        "dkim": find_result("dkim"),
        "dmarc": find_result("dmarc"),
    }


def detect_spoofing_flags(headers: Dict[str, str], auth_results: Dict[str, str]) -> List[str]:
    flags = []
    from_display, from_email = parseaddr(headers.get("from", ""))
    from_domain = extract_domain(headers.get("from", ""))
    reply_to_domain = extract_domain(headers.get("reply_to", ""))
    return_path_domain = extract_domain(headers.get("return_path", ""))

    if reply_to_domain and from_domain and reply_to_domain != from_domain:
        flags.append(
            f"Reply-To domain mismatch: From is '{from_domain}' but Reply-To points to '{reply_to_domain}'."
        )

    if return_path_domain and from_domain and return_path_domain != from_domain:
        flags.append(
            f"Return-Path mismatch: From is '{from_domain}' but envelope Return-Path is '{return_path_domain}'."
        )

    if "@" in from_display and from_email:
        display_domain = extract_domain(from_display)
        if display_domain and display_domain != from_domain:
            flags.append(
                f"Display name spoofing: Display name shows '{from_display}' while actual sender is '{from_email}'."
            )

    for mech, status in auth_results.items():
        if status in {"FAIL", "SOFTFAIL"}:
            flags.append(f"Email authentication failed: {mech.upper()} = {status}.")

    return flags


def parse_eml(raw_bytes: bytes) -> Dict[str, Any]:
    msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)

    headers = {
        "from": str(msg.get("From", "")),
        "to": str(msg.get("To", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "authentication_results": str(msg.get("Authentication-Results", "")),
        "received_spf": str(msg.get("Received-SPF", "")),
    }

    received_hops = [str(h) for h in msg.get_all("Received", [])]
    sender_ips = sorted(set(IPV4_REGEX.findall(" ".join(received_hops))))

    plain_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[Dict[str, Any]] = []

    if msg.is_multipart():
        for part in msg.walk():
            content_disposition = str(part.get("Content-Disposition", "")).lower()
            content_type = part.get_content_type()

            if "attachment" in content_disposition or part.get_filename():
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    {
                        "filename": part.get_filename() or "unnamed_attachment",
                        "content_type": content_type,
                        "size_bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                )
            elif content_type == "text/plain":
                try:
                    plain_parts.append(part.get_content())
                except Exception:
                    pass
            elif content_type == "text/html":
                try:
                    html_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        content_type = msg.get_content_type()
        try:
            body_content = msg.get_content()
            if content_type == "text/html":
                html_parts.append(body_content)
            else:
                plain_parts.append(body_content)
        except Exception:
            pass

    urls = set()
    mismatched_links: List[Dict[str, str]] = []
    visible_text_chunks = list(plain_parts)

    for text_part in plain_parts:
        urls.update(URL_REGEX.findall(text_part))

    for html_part in html_parts:
        extractor = LinkAndTextExtractor()
        extractor.feed(html_part)
        visible_text_chunks.append(" ".join(extractor.text_chunks))
        for href, anchor_text in extractor.links:
            if href.lower().startswith(("http://", "https://")):
                urls.add(href)
                if anchor_text.lower().startswith(("http://", "https://")):
                    text_host = urlparse(anchor_text).netloc.lower()
                    href_host = urlparse(href).netloc.lower()
                    if text_host and href_host and text_host != href_host:
                        mismatched_links.append(
                            {
                                "displayed_text": anchor_text,
                                "actual_href": href,
                            }
                        )

    auth_results = parse_auth_header(
        headers["authentication_results"], headers["received_spf"]
    )
    spoofing_flags = detect_spoofing_flags(headers, auth_results)
    for link in mismatched_links:
        spoofing_flags.append(
            f"Deceptive hyperlink mismatch: Displays '{link['displayed_text']}' but links to '{link['actual_href']}'."
        )

    body_text = "\n".join(visible_text_chunks).strip()
    sender_domain = extract_domain(headers["from"])

    return {
        "headers": headers,
        "sender_domain": sender_domain,
        "auth_results": auth_results,
        "spoofing_flags": spoofing_flags,
        "sender_ips": sender_ips,
        "urls": sorted(urls),
        "mismatched_links": mismatched_links,
        "attachments": attachments,
        "body_excerpt": body_text[:4000],
    }
