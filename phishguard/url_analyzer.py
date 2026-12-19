"""Offline heuristic and lexical URL phishing analyzer."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .config import (
    DANGEROUS_EXTENSIONS,
    HOMOGLYPH_MAP,
    MULTI_PART_TLDS,
    PROTECTED_BRANDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    URL_SUSPICIOUS_KEYWORDS,
)
from .scoring import build_recommendations, clamp_score, classify_risk


def _finding(
    code: str,
    title: str,
    description: str,
    severity: str,
    weight: int,
) -> dict[str, Any]:
    return {
        "code": code,
        "title": title,
        "description": description,
        "severity": severity,  # info | low | medium | high | critical
        "weight": weight,
    }


def normalize_url_input(raw_url: str) -> tuple[str, bool]:
    """Trim whitespace and prepend http:// if no scheme is specified.

    Returns (normalized_url, scheme_was_missing).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    if re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", cleaned):
        return cleaned, False
    return f"http://{cleaned}", True


def extract_registered_domain(host: str) -> str:
    """Best-effort extraction of the registrable domain (e.g. sub.example.co.uk -> example.co.uk)."""
    host = host.lower().strip(".")
    if not host:
        return ""
    if _is_ip_address(host):
        return host
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _is_ip_address(host: str) -> bool:
    """Check whether a hostname is an IPv4, IPv6, hex, or decimal-encoded IP address."""
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass
    # Hexadecimal or integer IPv4 obfuscation (e.g. 0x7f000001 or 2130706433)
    if re.fullmatch(r"0x[0-9a-fA-F]+", stripped):
        return True
    if re.fullmatch(r"\d{8,10}", stripped):
        return True
    return False


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) for a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        curr = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalize_homoglyphs(text: str) -> str:
    """Replace common visual lookalike characters with ASCII equivalents."""
    out = text.lower()
    for lookalike, replacement in HOMOGLYPH_MAP.items():
        out = out.replace(lookalike, replacement)
    return out


def _detect_brand_impersonation(
    host: str,
    registered_domain: str,
) -> list[dict[str, Any]]:
    """Detect brand impersonation via subdomain spoofing, homoglyphs, or typosquatting."""
    findings: list[dict[str, Any]] = []
    domain_label = registered_domain.split(".")[0] if registered_domain else ""
    subdomain = host[: -len(registered_domain)].rstrip(".") if host.endswith(registered_domain) else ""
    normalized_label = normalize_homoglyphs(domain_label)
    compact_host = host.replace("-", "").replace(".", "")

    matched_brands: set[str] = set()

    for brand, legit_domains in PROTECTED_BRANDS.items():
        if registered_domain in legit_domains or any(
            host.endswith(f".{ld}") for ld in legit_domains
        ):
            continue

        # 1. Brand appears inside subdomain (e.g. paypal.com.security-check.xyz)
        if subdomain and brand in subdomain.replace("-", ""):
            findings.append(_finding(
                "BRAND_SUBDOMAIN",
                f"Brand impersonation in subdomain ({brand})",
                f"The subdomain references '{brand}', while the actual registered domain is '{registered_domain}'.",
                "critical",
                36,
            ))
            matched_brands.add(brand)
            continue

        # 2. Brand (or homoglyph variant) embedded inside an unofficial domain
        #    (e.g. paypal-login-secure.com or paypa1-verify.xyz)
        if (brand in domain_label or brand in normalized_label) and len(domain_label) > len(brand):
            is_homoglyph = brand not in domain_label
            findings.append(_finding(
                "HOMOGLYPH_SPOOF" if is_homoglyph else "BRAND_IN_DOMAIN",
                (
                    f"Visual lookalike / homoglyph spoofing ({brand})"
                    if is_homoglyph
                    else f"Brand name embedded in unofficial domain ({brand})"
                ),
                f"'{registered_domain}' mimics '{brand}' but is not an official {brand.title()} domain.",
                "critical" if is_homoglyph else "high",
                36 if is_homoglyph else 28,
            ))
            matched_brands.add(brand)
            continue

        # 3. Homoglyph spoofing (e.g. paypa1.com, g00gle.com, micros0ft.com)
        if normalized_label == brand and domain_label != brand:
            findings.append(_finding(
                "HOMOGLYPH_SPOOF",
                f"Visual lookalike / homoglyph spoofing ({brand})",
                f"Domain label '{domain_label}' visually mimics '{brand}' using substituted characters.",
                "critical",
                40,
            ))
            matched_brands.add(brand)
            continue

        # 4. Typosquatting by edit distance (e.g. payapl.com, amazn.com, gogle.com)
        if len(brand) >= 5 and abs(len(domain_label) - len(brand)) <= 2:
            dist = levenshtein_distance(domain_label, brand)
            norm_dist = levenshtein_distance(normalized_label, brand)
            if 1 <= min(dist, norm_dist) <= 1 or (len(brand) >= 8 and min(dist, norm_dist) <= 2):
                findings.append(_finding(
                    "BRAND_TYPOSQUATTING",
                    f"Possible typosquatting of {brand.title()}",
                    f"'{registered_domain}' is very similar to the legitimate '{brand}' domain.",
                    "high",
                    30,
                ))
                matched_brands.add(brand)
                continue

        # 5. Substring check across flattened host (e.g. pay-pal-verify.net)
        if brand not in matched_brands and len(brand) >= 6 and brand in compact_host:
            findings.append(_finding(
                "BRAND_OBFUSCATED",
                f"Obfuscated brand reference ({brand})",
                f"The hostname contains an obfuscated reference to '{brand}' on unofficial domain '{registered_domain}'.",
                "high",
                26,
            ))
            matched_brands.add(brand)

    return findings


def analyze_url(raw_url: str) -> dict[str, Any]:
    """Analyze a URL statically and return a structured phishing risk report."""
    normalized, scheme_missing = normalize_url_input(raw_url)
    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    raw_netloc = parsed.netloc or ""
    host = (parsed.hostname or "").lower().rstrip(".")
    path = parsed.path or ""
    query = parsed.query or ""
    decoded_url = unquote(normalized)

    if not host and scheme not in {"data", "javascript"}:
        raise ValueError("Could not extract a valid hostname from the URL.")

    registered_domain = extract_registered_domain(host) if host else ""
    tld = host.rsplit(".", 1)[-1] if "." in host and not _is_ip_address(host) else ""
    subdomain_part = (
        host[: -len(registered_domain)].rstrip(".")
        if registered_domain and host.endswith(registered_domain)
        else ""
    )
    subdomain_count = len([p for p in subdomain_part.split(".") if p]) if subdomain_part else 0
    url_entropy = round(shannon_entropy(host + path), 2)

    findings: list[dict[str, Any]] = []
    score = 0

    # Dangerous URI schemes
    if scheme in {"javascript", "data", "vbscript"}:
        findings.append(_finding(
            "DANGEROUS_SCHEME",
            f"Dangerous URI scheme ({scheme}:)",
            "Inline script or data URIs are frequently abused to deliver fake login pages or payloads.",
            "critical",
            70,
        ))
    elif scheme == "http":
        findings.append(_finding(
            "NO_HTTPS",
            "Unencrypted HTTP connection",
            "The URL does not use HTTPS encryption. Sensitive data entered here can be intercepted."
            + (" (No scheme was provided, defaulted to HTTP.)" if scheme_missing else ""),
            "medium",
            15 if not scheme_missing else 10,
        ))

    # Userinfo '@' obfuscation (e.g. https://paypal.com@evil.example)
    if "@" in raw_netloc or "@" in parsed.path[:0]:
        findings.append(_finding(
            "AT_SYMBOL_OBFUSCATION",
            "Contains '@' authority trick",
            "Everything before '@' is treated as user credentials by browsers; the real destination follows '@'.",
            "critical",
            35,
        ))

    # Direct IP address host
    if host and _is_ip_address(host):
        findings.append(_finding(
            "IP_ADDRESS_HOST",
            "Uses raw or obfuscated IP address",
            f"Legitimate services rarely direct users to a raw IP address ('{host}').",
            "high",
            28,
        ))

    # Non-ASCII / Unicode / Punycode homograph risk
    if host.startswith("xn--") or ".xn--" in host or any(ord(ch) > 127 for ch in host):
        findings.append(_finding(
            "PUNYCODE_IDN",
            "Internationalized / Punycode hostname detected",
            f"'{host}' uses non-ASCII or punycode characters, which can disguise visual lookalike domains.",
            "high",
            26,
        ))

    # Non-standard port
    try:
        port = parsed.port
    except ValueError:
        port = None
        findings.append(_finding(
            "INVALID_PORT",
            "Malformed port specification",
            "The URL contains an invalid port component, which is often used to confuse parsers.",
            "medium",
            18,
        ))
    if port is not None and port not in {80, 443}:
        findings.append(_finding(
            "NON_STANDARD_PORT",
            f"Non-standard port ({port})",
            f"Web traffic normally uses port 80 or 443; port {port} can indicate a makeshift phishing server.",
            "medium",
            14,
        ))

    # URL shortener
    if host in URL_SHORTENERS or registered_domain in URL_SHORTENERS:
        findings.append(_finding(
            "URL_SHORTENER",
            "Shortened URL hides true destination",
            f"'{host}' is a link shortener that masks the actual target domain until clicked.",
            "medium",
            20,
        ))

    # Suspicious TLD
    if tld in SUSPICIOUS_TLDS:
        findings.append(_finding(
            "SUSPICIOUS_TLD",
            f"High-risk top-level domain (.{tld})",
            f"The '.{tld}' TLD has a disproportionately high rate of phishing and spam abuse.",
            "medium",
            16,
        ))

    # Excessive subdomains
    if subdomain_count >= 3:
        findings.append(_finding(
            "EXCESSIVE_SUBDOMAINS",
            f"Excessive subdomain nesting ({subdomain_count} levels)",
            "Deeply nested subdomains are frequently used to push the real registered domain out of view.",
            "high",
            20,
        ))
    elif subdomain_count == 2:
        findings.append(_finding(
            "MULTIPLE_SUBDOMAINS",
            f"Multiple subdomains ({subdomain_count} levels)",
            "Multiple subdomain labels can sometimes obscure the true registered domain.",
            "low",
            6,
        ))

    # Excessively long URL
    if len(normalized) > 120:
        findings.append(_finding(
            "VERY_LONG_URL",
            f"Very long URL ({len(normalized)} characters)",
            "Unusually long URLs are commonly used to hide suspicious parameters or evade user inspection.",
            "medium",
            14,
        ))
    elif len(normalized) > 75:
        findings.append(_finding(
            "LONG_URL",
            f"Long URL ({len(normalized)} characters)",
            "Long URLs warrant extra care before clicking.",
            "low",
            6,
        ))

    # Excessive hyphens or digits in registered domain
    domain_label = registered_domain.split(".")[0] if registered_domain and not _is_ip_address(host) else ""
    hyphen_count = host.count("-")
    if hyphen_count >= 3:
        findings.append(_finding(
            "EXCESSIVE_HYPHENS",
            f"Heavy hyphenation in hostname ({hyphen_count} hyphens)",
            "Phishing domains frequently join brand names and security words with multiple hyphens.",
            "medium",
            14,
        ))
    if domain_label and sum(c.isdigit() for c in domain_label) >= 3:
        findings.append(_finding(
            "DIGITS_IN_DOMAIN",
            "Many digits inside registered domain",
            f"'{registered_domain}' contains several digits, which is unusual for most legitimate brands.",
            "low",
            10,
        ))

    # Double slash redirect inside path
    if "//" in path:
        findings.append(_finding(
            "DOUBLE_SLASH_PATH",
            "Double slash redirect pattern in path",
            "Extra '//' sequences inside the path can indicate open-redirect chaining.",
            "medium",
            14,
        ))

    # High Shannon entropy (random / generated domain or path)
    domain_entropy = shannon_entropy(domain_label) if domain_label else 0.0
    if domain_label and len(domain_label) >= 12 and domain_entropy >= 3.6:
        findings.append(_finding(
            "HIGH_DOMAIN_ENTROPY",
            f"High randomness in domain ({domain_entropy:.2f} bits/char)",
            "Algorithmically generated or randomized domains are common in disposable phishing campaigns.",
            "medium",
            14,
        ))
    elif url_entropy >= 4.5 and len(host + path) >= 30:
        findings.append(_finding(
            "HIGH_URL_ENTROPY",
            f"High URL entropy ({url_entropy:.2f} bits/char)",
            "The URL contains highly randomized strings, possibly tracking tokens or obfuscated payloads.",
            "low",
            8,
        ))

    # Brand impersonation checks
    if host and not _is_ip_address(host):
        brand_findings = _detect_brand_impersonation(host, registered_domain)
        findings.extend(brand_findings)

    # Suspicious keywords
    lower_decoded = decoded_url.lower()
    matched_keywords = sorted({kw for kw in URL_SUSPICIOUS_KEYWORDS if kw in lower_decoded})
    if matched_keywords:
        kw_weight = min(26, 6 + 5 * len(matched_keywords))
        severity = "high" if len(matched_keywords) >= 3 else "medium" if len(matched_keywords) >= 2 else "low"
        findings.append(_finding(
            "SUSPICIOUS_KEYWORDS",
            f"Phishing-related keywords ({len(matched_keywords)} found)",
            f"Found keywords commonly seen in lure URLs: {', '.join(matched_keywords[:8])}.",
            severity,
            kw_weight,
        ))

    # Open redirect query parameter holding another URL
    params = parse_qs(query)
    redirect_params = [
        k for k, vals in params.items()
        if any(re.search(r"https?://", v, re.IGNORECASE) for v in vals)
    ]
    if redirect_params:
        findings.append(_finding(
            "EMBEDDED_REDIRECT",
            "Embedded URL in query parameters",
            f"Parameter(s) {', '.join(redirect_params[:4])} contain another URL, which may be an open redirect.",
            "medium",
            15,
        ))

    # Percent encoding abuse
    encoded_count = normalized.count("%")
    if encoded_count >= 6:
        findings.append(_finding(
            "HEAVY_ENCODING",
            f"Heavy URL percent-encoding ({encoded_count} escapes)",
            "Excessive percent-encoding can obscure malicious keywords or destination paths.",
            "medium",
            14,
        ))

    # Dangerous file extension in path
    lower_path = path.lower()
    matched_ext = next((ext for ext in DANGEROUS_EXTENSIONS if lower_path.endswith(ext)), None)
    if matched_ext:
        findings.append(_finding(
            "DANGEROUS_EXTENSION",
            f"Potentially dangerous file extension ({matched_ext})",
            f"The URL points directly to a '{matched_ext}' file, which could execute malware or deliver a drop payload.",
            "high",
            26,
        ))

    # Calculate final clamped score
    score = clamp_score(sum(f["weight"] for f in findings))
    risk_level, risk_label = classify_risk(score)

    if not findings:
        findings.append(_finding(
            "NO_ISSUES_FOUND",
            "No lexical or structural anomalies detected",
            "The URL passed all offline heuristic checks (HTTPS, domain structure, brand spoofing, and keyword rules).",
            "info",
            0,
        ))

    findings.sort(key=lambda item: item["weight"], reverse=True)
    recommendations = build_recommendations(risk_level, "url", findings)

    return {
        "scan_type": "url",
        "target": raw_url.strip(),
        "normalized_url": normalized,
        "risk_score": score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "findings": findings,
        "recommendations": recommendations,
        "metadata": {
            "scheme": scheme,
            "host": host,
            "registered_domain": registered_domain,
            "tld": tld or None,
            "port": port,
            "subdomain_count": subdomain_count,
            "url_length": len(normalized),
            "entropy": url_entropy,
            "keyword_hits": matched_keywords,
            "uses_https": scheme == "https",
            "is_ip_host": bool(host and _is_ip_address(host)),
            "is_shortener": bool(host in URL_SHORTENERS or registered_domain in URL_SHORTENERS),
        },
    }
