"""Configuration constants, heuristics, and reference datasets for PhishGuard."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
DATA_DIR = BASE_DIR / "data"
DEFAULT_DB_PATH = DATA_DIR / "phishguard.db"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000
MAX_REQUEST_BYTES = 1 * 1024 * 1024  # 1 MB
MAX_BATCH_URLS = 100

# Risk classification thresholds (0 - 100)
RISK_THRESHOLDS = {
    "safe": 24,        # 0 - 24
    "suspicious": 59,  # 25 - 59
    "phishing": 100,   # 60 - 100
}

# Known high-value target brands for typosquatting & subdomain impersonation checks.
# Mapping: brand_keyword -> list of legitimate registered domains.
PROTECTED_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "google": {"google.com", "google.co.uk", "google.co.in", "accounts.google.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "meta.com", "fb.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "github.io"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "whatsapp": {"whatsapp.com"},
    "twitter": {"twitter.com", "x.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "stripe": {"stripe.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
}

# High-risk / frequently abused top-level domains
SUSPICIOUS_TLDS: set[str] = {
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work",
    "click", "link", "club", "info", "support", "buzz", "rest", "icu",
    "cyou", "cfd", "sbs", "monster", "quest", "shop", "cam", "loan",
    "download", "racing", "win", "bid", "stream", "review", "country",
}

# Common URL shorteners that conceal the final destination
URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "shorturl.at", "rb.gy", "cutt.ly", "tiny.cc",
    "rebrand.ly", "bl.ink", "lnkd.in", "s.id",
}

# Lexical keywords frequently found in credential-harvesting URLs
URL_SUSPICIOUS_KEYWORDS: list[str] = [
    "login", "signin", "sign-in", "log-in", "verify", "verification",
    "account", "update", "secure", "security", "banking", "confirm",
    "password", "passwd", "credential", "wallet", "suspend", "suspended",
    "unlock", "restore", "alert", "billing", "invoice", "refund",
    "auth", "authenticate", "webscr", "cmd=", "recovery", "reset",
    "kyc", "otp", "token", "claim", "bonus", "prize", "gift",
]

# Common executable or archive extensions in URL paths
DANGEROUS_EXTENSIONS: set[str] = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".msi", ".apk", ".iso", ".img", ".hta", ".pif", ".zip", ".rar", ".7z",
}

# Homoglyph substitution map for basic visual spoofing normalization
HOMOGLYPH_MAP: dict[str, str] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
    "|": "l",
    "rn": "m",
    "vv": "w",
    "cl": "d",
}

# Common multi-part public suffixes for lightweight domain extraction
MULTI_PART_TLDS: set[str] = {
    "co.uk", "org.uk", "gov.uk", "ac.uk",
    "co.in", "net.in", "org.in", "gov.in",
    "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "com.br", "co.za",
    "com.sg", "com.mx", "com.tr", "co.kr",
}

# Email / SMS phishing patterns: (pattern, label, weight, category)
EMAIL_PATTERNS: list[tuple[str, str, int, str]] = [
    (r"\b(urgent|immediately|action required|act now|within \d+ hours?|final notice|last warning|expires? (today|soon|in \d+))\b",
     "Urgency or countdown pressure language", 16, "urgency"),
    (r"\b(account (has been |will be )?(suspended|locked|disabled|closed|terminated|restricted|compromised))\b",
     "Account suspension or lockout threat", 20, "threat"),
    (r"\b(verify your (account|identity|email|password|card|wallet|details)|confirm your (identity|account|payment|credentials))\b",
     "Request to verify account or identity", 20, "credential_request"),
    (r"\b(unusual (activity|sign[- ]?in|login)|suspicious (activity|login|transaction)|unauthorized access)\b",
     "Claims of unusual or unauthorized activity", 14, "fear"),
    (r"\b(click (here|below|the link)|log ?in (below|here|now)|reset your password)\b",
     "Direct call-to-action urging a link click", 12, "cta"),
    (r"\b(password|ssn|social security|credit card|cvv|pin code|otp|one[- ]time password|seed phrase|private key|bank account)\b",
     "Mentions sensitive credentials or financial data", 18, "sensitive_data"),
    (r"\b(won|winner|lottery|prize|claim your (reward|bonus|refund|gift)|free gift|tax refund|inheritance)\b",
     "Too-good-to-be-true reward or refund lure", 16, "lure"),
    (r"\b(wire transfer|gift card|bitcoin|crypto|usdt|western union|pay immediately|overdue invoice)\b",
     "High-risk payment or invoice request", 18, "financial"),
    (r"\b(dear (customer|user|valued member|account holder|sir/madam|client))\b",
     "Generic impersonal greeting", 8, "impersonal"),
    (r"\b(kindly|do the needful|avoid (suspension|deactivation|penalty)|failure to comply)\b",
     "Manipulative or coerced phrasing", 10, "social_engineering"),
    (r"\b(attached (invoice|receipt|document|statement|form)|open the attachment|enable macros?)\b",
     "Encourages opening a potentially malicious attachment", 16, "attachment"),
]

# Free email providers often abused when spoofing corporate brands
FREE_EMAIL_PROVIDERS: set[str] = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "aol.com",
    "protonmail.com", "proton.me", "icloud.com", "mail.com", "yandex.com",
    "zoho.com", "gmx.com", "live.com",
}

# Dangerous attachment extensions referenced in email bodies
ATTACHMENT_REGEX = r"\b[\w\-. ]+\.(?:exe|scr|bat|cmd|ps1|vbs|js|jar|msi|apk|iso|docm|xlsm|pptm|zip|rar|7z|hta|html)\b"
