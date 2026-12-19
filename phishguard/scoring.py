"""Risk scoring, verdict labels, and actionable security recommendations."""

from __future__ import annotations

from typing import Any

from .config import RISK_THRESHOLDS


def clamp_score(raw_score: float) -> int:
    """Clamp a raw risk score into the integer range [0, 100]."""
    return max(0, min(100, int(round(raw_score))))


def classify_risk(score: int) -> tuple[str, str]:
    """Return (risk_level, label) tuple for a given 0-100 risk score."""
    if score <= RISK_THRESHOLDS["safe"]:
        return "safe", "Low Risk / Likely Safe"
    if score <= RISK_THRESHOLDS["suspicious"]:
        return "suspicious", "Suspicious / Use Caution"
    return "phishing", "High Risk / Likely Phishing"


def build_recommendations(
    risk_level: str,
    scan_type: str,
    findings: list[dict[str, Any]],
) -> list[str]:
    """Generate practical, user-friendly guidance tailored to the scan outcome."""
    codes = {f.get("code", "") for f in findings}
    recs: list[str] = []

    if risk_level == "phishing":
        if scan_type == "url":
            recs.append("Do not visit this URL or enter any login credentials, payment info, or OTPs.")
        else:
            recs.append("Do not click links, reply, call listed numbers, or open attachments in this message.")
        recs.append("Navigate directly to the official service by typing its address manually or using a bookmark.")
        recs.append("Report this item to your IT/security team or anti-phishing service (e.g. Safe Browsing / APWG).")
    elif risk_level == "suspicious":
        recs.append("Pause and verify the sender or domain through an independent, trusted channel before acting.")
        recs.append("Avoid signing in or sharing sensitive information until authenticity is confirmed.")
    else:
        recs.append("No major phishing indicators were detected, though static checks cannot guarantee 100% safety.")
        recs.append("Always confirm the address bar domain matches the organization you intend to visit.")

    if "URL_SHORTENER" in codes:
        recs.append("Expand shortened URLs using a preview tool before opening them.")
    if "BRAND_TYPOSQUATTING" in codes or "BRAND_SUBDOMAIN" in codes or "HOMOGLYPH_SPOOF" in codes:
        recs.append("Check every character of the domain carefully for subtle lookalike substitutions.")
    if "NO_HTTPS" in codes:
        recs.append("Never submit passwords or personal details over an unencrypted HTTP connection.")
    if "DANGEROUS_ATTACHMENT" in codes or "DANGEROUS_EXTENSION" in codes:
        recs.append("Never run unexpected executables, scripts, archives, or macro-enabled documents.")
    if "SENDER_BRAND_MISMATCH" in codes or "REPLY_TO_MISMATCH" in codes:
        recs.append("Verify the full sender email domain—display names can be freely forged.")
    if "LINK_TEXT_MISMATCH" in codes:
        recs.append("Hover over links to inspect the real destination URL before clicking.")

    return recs
