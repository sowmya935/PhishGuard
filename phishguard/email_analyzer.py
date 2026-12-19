"""Offline email and SMS message phishing analyzer."""

from __future__ import annotations

import re
from typing import Any

from .config import (
    ATTACHMENT_REGEX,
    EMAIL_PATTERNS,
    FREE_EMAIL_PROVIDERS,
    PROTECTED_BRANDS,
)
from .scoring import build_recommendations, clamp_score, classify_risk
from .url_analyzer import analyze_url, extract_registered_domain

URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
HTML_LINK_RE = re.compile(
    r"""<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""",
    re.IGNORECASE | re.DOTALL,
)
EMAIL_ADDR_RE = re.compile(r"[\w.+\-]+@([a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+)")
STRIP_TAGS_RE = re.compile(r"<[^>]+>")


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
        "severity": severity,
        "weight": weight,
    }


def _extract_domain_from_email(address: str) -> str:
    match = EMAIL_ADDR_RE.search(address or "")
    return match.group(1).lower() if match else ""


def _check_sender_spoofing(
    sender: str,
    reply_to: str,
    combined_text: str,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    sender_domain = _extract_domain_from_email(sender)
    reply_domain = _extract_domain_from_email(reply_to)
    sender_reg = extract_registered_domain(sender_domain) if sender_domain else ""
    reply_reg = extract_registered_domain(reply_domain) if reply_domain else ""

    if sender_reg and reply_reg and sender_reg != reply_reg:
        findings.append(_finding(
            "REPLY_TO_MISMATCH",
            "Reply-To domain differs from sender domain",
            f"Sender is from '{sender_reg}', but replies go to '{reply_reg}'. This is a classic spoofing tactic.",
            "high",
            28,
        ))

    lower_sender = (sender or "").lower()
    lower_body = (combined_text or "").lower()

    if sender_reg:
        for brand, legit_domains in PROTECTED_BRANDS.items():
            brand_in_sender_name = brand in lower_sender.split("<")[0] if "<" in lower_sender else False
            brand_in_body = bool(re.search(rf"\b{re.escape(brand)}\b", lower_body))
            if (brand_in_sender_name or brand_in_body) and sender_reg not in legit_domains:
                if sender_reg in FREE_EMAIL_PROVIDERS:
                    findings.append(_finding(
                        "SENDER_BRAND_MISMATCH",
                        f"Claims {brand.title()} using a free email provider",
                        f"Message references '{brand.title()}', but originates from free provider '{sender_reg}'.",
                        "critical",
                        34,
                    ))
                    break
                if brand_in_sender_name:
                    findings.append(_finding(
                        "SENDER_BRAND_MISMATCH",
                        f"Display name claims {brand.title()} from unofficial domain",
                        f"Sender display name mentions '{brand.title()}', yet the actual domain is '{sender_reg}'.",
                        "critical",
                        34,
                    ))
                    break

    return findings


def _check_html_link_mismatches(body: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for href, anchor_html in HTML_LINK_RE.findall(body):
        visible_text = STRIP_TAGS_RE.sub("", anchor_html).strip()
        if not visible_text:
            continue
        if re.search(r"https?://", visible_text, re.IGNORECASE) or re.search(
            r"\b[a-z0-9\-]+\.(?:com|org|net|gov|edu|co\.uk|in)\b",
            visible_text,
            re.IGNORECASE,
        ):
            visible_match = URL_EXTRACT_RE.search(visible_text)
            claimed_target = visible_match.group(0) if visible_match else visible_text
            try:
                href_domain = extract_registered_domain(
                    analyze_url(href)["metadata"]["host"]
                )
                claimed_domain = extract_registered_domain(
                    analyze_url(claimed_target)["metadata"]["host"]
                )
            except ValueError:
                continue
            if href_domain and claimed_domain and href_domain != claimed_domain:
                findings.append(_finding(
                    "LINK_TEXT_MISMATCH",
                    "Visible link text hides a different destination",
                    f"Text displays '{claimed_domain}', but the actual link goes to '{href_domain}'.",
                    "critical",
                    36,
                ))
    return findings


def analyze_email(
    subject: str = "",
    body: str = "",
    sender: str = "",
    reply_to: str = "",
) -> dict[str, Any]:
    """Analyze an email or SMS message for phishing indicators."""
    subject = (subject or "").strip()
    body = (body or "").strip()
    sender = (sender or "").strip()
    reply_to = (reply_to or "").strip()

    if not any([subject, body, sender]):
        raise ValueError("Provide at least a subject, sender, or message body to analyze.")

    combined = "\n".join(part for part in [subject, body] if part)
    findings: list[dict[str, Any]] = []

    # 1. Social engineering & content heuristics
    categories_hit: list[str] = []
    for pattern, description, weight, category in EMAIL_PATTERNS:
        matches = re.findall(pattern, combined, flags=re.IGNORECASE)
        if matches:
            categories_hit.append(category)
            sample = matches[0][0] if isinstance(matches[0], tuple) else matches[0]
            findings.append(_finding(
                f"CONTENT_{category.upper()}",
                description,
                f"Detected phrasing such as \"{str(sample).strip()}\".",
                "high" if weight >= 18 else "medium" if weight >= 12 else "low",
                weight,
            ))

    # 2. Excessive uppercase shouting or exclamation marks in subject
    alpha_chars = [c for c in subject if c.isalpha()]
    if len(alpha_chars) >= 8:
        upper_ratio = sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)
        if upper_ratio >= 0.7:
            findings.append(_finding(
                "EXCESSIVE_CAPS",
                "Subject uses aggressive all-caps formatting",
                "Heavy capitalization is often used to create panic and bypass careful reading.",
                "low",
                8,
            ))
    if subject.count("!") >= 2 or body.count("!") >= 4:
        findings.append(_finding(
            "EXCESSIVE_EXCLAMATION",
            "Excessive exclamation marks",
            "Repeated exclamation points signal emotional pressure typical of phishing lures.",
            "low",
            6,
        ))

    # 3. Sender & Reply-To spoofing analysis
    findings.extend(_check_sender_spoofing(sender, reply_to, combined))

    # 4. Dangerous attachment filenames mentioned in message
    attachments = sorted({m.group(0) for m in re.finditer(ATTACHMENT_REGEX, combined, re.IGNORECASE)})
    if attachments:
        findings.append(_finding(
            "DANGEROUS_ATTACHMENT",
            "References potentially dangerous attachment(s)",
            f"Found risky filename reference(s): {', '.join(attachments[:5])}.",
            "high",
            22,
        ))

    # 5. HTML link text mismatch
    findings.extend(_check_html_link_mismatches(body))

    # 6. Scan embedded URLs
    raw_urls = list(dict.fromkeys(URL_EXTRACT_RE.findall(combined)))
    embedded_results: list[dict[str, Any]] = []
    max_url_score = 0
    for url in raw_urls[:10]:
        cleaned = url.rstrip(".,;:!?")
        try:
            res = analyze_url(cleaned)
            embedded_results.append({
                "url": cleaned,
                "risk_score": res["risk_score"],
                "risk_level": res["risk_level"],
                "top_finding": res["findings"][0]["title"] if res["findings"] else "",
            })
            max_url_score = max(max_url_score, res["risk_score"])
        except ValueError:
            continue

    if max_url_score >= 60:
        findings.append(_finding(
            "HIGH_RISK_LINK",
            "Contains high-risk phishing link(s)",
            f"At least one embedded URL scored {max_url_score}/100 in static URL analysis.",
            "critical",
            30,
        ))
    elif max_url_score >= 25:
        findings.append(_finding(
            "SUSPICIOUS_LINK",
            "Contains suspicious link(s)",
            f"An embedded URL scored {max_url_score}/100 in static URL analysis.",
            "medium",
            14,
        ))

    score = clamp_score(sum(f["weight"] for f in findings))
    risk_level, risk_label = classify_risk(score)

    if not findings:
        findings.append(_finding(
            "NO_ISSUES_FOUND",
            "No common phishing patterns detected",
            "The message did not trigger urgency, spoofing, risky attachment, or suspicious URL rules.",
            "info",
            0,
        ))

    findings.sort(key=lambda item: item["weight"], reverse=True)
    target_preview = subject or sender or (body[:80] + ("..." if len(body) > 80 else ""))
    recommendations = build_recommendations(risk_level, "email", findings)

    return {
        "scan_type": "email",
        "target": target_preview,
        "risk_score": score,
        "risk_level": risk_level,
        "risk_label": risk_label,
        "findings": findings,
        "recommendations": recommendations,
        "embedded_urls": embedded_results,
        "metadata": {
            "sender_domain": _extract_domain_from_email(sender) or None,
            "reply_to_domain": _extract_domain_from_email(reply_to) or None,
            "urls_found": len(raw_urls),
            "attachments_mentioned": attachments,
            "categories_hit": sorted(set(categories_hit)),
            "subject_length": len(subject),
            "body_length": len(body),
        },
    }
