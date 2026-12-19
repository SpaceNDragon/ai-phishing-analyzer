import base64
import ipaddress
import os
from typing import Any, Dict, List
from urllib.parse import urlparse

import dns.resolver
import requests


SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".ru", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".pw", ".click", ".link", ".work", ".zip", ".mov", ".support",
}
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy", "cutt.ly"
}
BRAND_KEYWORDS = [
    "microsoft", "micros0ft", "office365", "outlook", "paypal", "paypa1",
    "google", "g00gle", "apple", "icloud", "amazon", "hdfc", "icici", "sbi",
    "dhl", "fedex", "docusign", "dropbox", "linkedin", "netflix",
]
CREDENTIAL_PATH_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "password", "reset", "confirm", "banking", "invoice", "auth",
]


def is_ip_host(host: str) -> bool:
    clean_host = host.split(":")[0].strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def analyze_url_heuristics(url: str) -> Dict[str, Any]:
    parsed = urlparse(url)
    host = parsed.netloc.lower().split(":")[0]
    path_and_query = f"{parsed.path} {parsed.query}".lower()
    flags: List[str] = []
    score = 0

    if parsed.scheme == "http":
        flags.append("Uses unencrypted HTTP instead of HTTPS")
        score += 15

    if "@" in url:
        flags.append("Contains '@' symbol (classic credential/redirect obfuscation)")
        score += 30

    if is_ip_host(host):
        flags.append("Uses a raw IP address instead of a domain name")
        score += 35

    if "xn--" in host:
        flags.append("Uses Punycode / IDN homograph encoding (xn--)")
        score += 30

    if host in URL_SHORTENERS:
        flags.append("Uses a URL shortener that hides the true destination")
        score += 20

    for tld in SUSPICIOUS_TLDS:
        if host.endswith(tld):
            flags.append(f"High-abuse TLD detected ({tld})")
            score += 20
            break

    if host.count(".") >= 3 and not is_ip_host(host):
        flags.append(f"Excessive subdomains ({host.count('.')} dots in host)")
        score += 15

    for kw in BRAND_KEYWORDS:
        if kw in host:
            official_roots = {
                "microsoft.com", "microsoftonline.com", "google.com", "apple.com",
                "paypal.com", "amazon.com", "amazon.in", "linkedin.com", "github.com",
            }
            if not any(host == root or host.endswith("." + root) for root in official_roots):
                flags.append(f"Possible brand impersonation / typosquatting keyword ('{kw}') in domain")
                score += 30
                break

    matched_path_kws = [kw for kw in CREDENTIAL_PATH_KEYWORDS if kw in path_and_query]
    if matched_path_kws:
        flags.append(f"Credential/action keywords in path: {', '.join(matched_path_kws[:3])}")
        score += 15

    if len(url) > 100:
        flags.append("Unusually long URL (>100 chars)")
        score += 10

    risk_score = min(score, 100)
    risk_level = "High" if risk_score >= 50 else ("Medium" if risk_score >= 25 else "Low")

    return {
        "url": url,
        "host": host,
        "heuristic_score": risk_score,
        "heuristic_risk": risk_level,
        "flags": flags,
    }


def check_domain_dns_auth(domain: str) -> Dict[str, Any]:
    """Queries live DNS TXT records for SPF and DMARC policies (no API key needed)."""
    if not domain:
        return {"status": "skipped", "reason": "No sender domain extracted"}

    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    result: Dict[str, Any] = {
        "domain": domain,
        "spf_record": "Not found",
        "dmarc_record": "Not found",
    }

    try:
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.lower().startswith("v=spf1"):
                result["spf_record"] = txt
                break
    except Exception as exc:
        result["spf_record"] = f"Lookup failed ({type(exc).__name__})"

    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.lower().startswith("v=dmarc1"):
                result["dmarc_record"] = txt
                break
    except Exception as exc:
        result["dmarc_record"] = f"Lookup failed ({type(exc).__name__})"

    return result


def check_virustotal_url(url: str) -> Dict[str, Any]:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key or api_key == "your_virustotal_api_key_here":
        return {"status": "skipped", "reason": "VIRUSTOTAL_API_KEY not set"}

    url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").strip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key}

    try:
        resp = requests.get(endpoint, headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "status": "ok",
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
            }
        if resp.status_code == 404:
            return {"status": "not_found", "message": "URL not previously scanned on VirusTotal"}
        return {"status": "error", "http_code": resp.status_code}
    except requests.RequestException as exc:
        return {"status": "error", "reason": str(exc)}


def check_urlscan_domain(domain: str) -> Dict[str, Any]:
    if not domain or is_ip_host(domain):
        return {"status": "skipped", "reason": "Invalid or IP-based host"}

    headers = {}
    api_key = os.getenv("URLSCAN_API_KEY", "").strip()
    if api_key and api_key != "your_urlscan_api_key_here":
        headers["API-Key"] = api_key

    endpoint = f"https://urlscan.io/api/v1/search/?q=domain:{domain}&size=3"
    try:
        resp = requests.get(endpoint, headers=headers, timeout=10)
        if resp.status_code == 200:
            results = resp.json().get("results", [])
            if not results:
                return {"status": "not_found", "message": "No prior URLScan.io submissions"}
            latest = results[0]
            return {
                "status": "ok",
                "total_scans_seen": len(results),
                "latest_scan_time": latest.get("task", {}).get("time"),
                "page_ip": latest.get("page", {}).get("ip"),
                "page_country": latest.get("page", {}).get("country"),
                "result_link": latest.get("result"),
            }
        return {"status": "error", "http_code": resp.status_code}
    except requests.RequestException as exc:
        return {"status": "error", "reason": str(exc)}


def enrich_urls(urls: List[str]) -> List[Dict[str, Any]]:
    enriched = []
    for url in urls[:5]:
        heuristics = analyze_url_heuristics(url)
        heuristics["virustotal"] = check_virustotal_url(url)
        heuristics["urlscan"] = check_urlscan_domain(heuristics["host"])
        enriched.append(heuristics)
    return enriched
