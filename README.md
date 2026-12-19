# PhishGuard

**PhishGuard** is a lightweight, **100% pure-Python** (standard library only, zero external dependencies) web application and REST API for offline heuristic phishing detection. It analyzes suspicious **URLs**, **emails/SMS messages**, and **bulk URL lists**, persists scan history in SQLite, and presents clear risk scores with actionable security recommendations.

> **Safe by design:** PhishGuard performs **static offline analysis only** — it never fetches, connects to, or visits user-submitted URLs.

---

## Features

- **URL Phishing Scanner**
  - Detects unencrypted HTTP, dangerous schemes (`javascript:`, `data:`), raw/hex/decimal IPs, non-standard ports, and `@` authority obfuscation
  - Brand impersonation detection across 25+ major brands (subdomain spoofing, embedded brands, homoglyph/lookalike characters like `paypa1.com`, and Levenshtein typosquatting)
  - High-risk TLDs, URL shorteners, punycode/IDN homographs, excessive subdomains/hyphens, double-slash redirects, open-redirect query parameters, dangerous file extensions, and Shannon entropy checks
- **Email / SMS Phishing Analyzer**
  - Flags urgency cues, suspension threats, credential/payment requests, reward lures, and manipulative phrasing
  - Detects `Reply-To` mismatches and sender display-name brand spoofing (including free email providers)
  - Checks HTML anchor text vs. real `href` mismatches, risky attachment references, and automatically scans embedded URLs
- **Bulk URL Scanner**
  - Scan up to 100 URLs in a single request with summary counts and per-URL inspection
- **SQLite History & Export**
  - Persistent local scan log (`data/phishguard.db`) with filters by type and risk level
  - One-click **CSV** and **JSON** exports
- **Modern Dark Dashboard UI**
  - Responsive, accessible HTML/CSS/JS frontend with XSS-safe DOM rendering and sample presets

---

## Project Structure

```text
phishguard/
├── app.py                     # Threaded HTTP server & REST API router
├── phishguard/
│   ├── __init__.py
│   ├── config.py              # Thresholds, brand lists, TLDs, heuristic patterns
│   ├── url_analyzer.py        # Static URL lexical & brand-spoofing analyzer
│   ├── email_analyzer.py      # Email / SMS phishing analyzer
│   ├── scoring.py             # Risk classification & security recommendations
│   └── storage.py             # SQLite scan history & CSV/JSON export
├── static/
│   ├── index.html             # Single-page dashboard UI
│   ├── styles.css             # Dark-mode styling
│   └── app.js                 # Frontend logic (zero external JS dependencies)
├── tests/
│   └── test_phishguard.py     # Unit & live HTTP API integration tests
├── .github/workflows/ci.yml   # GitHub Actions CI workflow
├── Dockerfile
├── requirements.txt           # Stdlib-only note
├── LICENSE
└── README.md
```

---

## Quick Start

**Requirements:** Python 3.9 or higher (no `pip install` needed).

```bash
python app.py
```

Open your browser at:

```text
http://127.0.0.1:5000
```

### Optional Environment Variables

| Variable | Default | Description |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind address |
| `PORT` | `5000` | Server port |
| `PHISHGUARD_DB_PATH` | `data/phishguard.db` | Custom SQLite database path |

### Running Tests

```bash
python -m unittest discover -s tests -v
```

### Running with Docker

```bash
docker build -t phishguard .
docker run -p 5000:5000 phishguard
```

---

## REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Health check & version |
| `GET` | `/api/stats` | Aggregate scan KPIs |
| `POST` | `/api/analyze/url` | Analyze a single URL (`{"url": "..."}`) |
| `POST` | `/api/analyze/email` | Analyze email/SMS (`{"sender", "reply_to", "subject", "body"}`) |
| `POST` | `/api/analyze/batch` | Analyze up to 100 URLs (`{"urls": [...]}` or newline-separated string) |
| `GET` | `/api/history` | List scans (query params: `limit`, `risk_level`, `scan_type`) |
| `GET` | `/api/history/<id>` | Fetch one scan record |
| `DELETE` | `/api/history/<id>` | Delete one scan record |
| `DELETE` | `/api/history` | Clear all scan records |
| `GET` | `/api/export?format=csv\|json` | Download scan history as CSV or JSON |

---

## Push to Your Git Repository

1. Create a new **empty** repository on GitHub (or GitLab / Bitbucket) named `phishguard` (do not initialize it with a README if you already have this commit).
2. Inside the `phishguard` folder, link your remote and push:

```bash
git remote add origin https://github.com/<your-username>/phishguard.git
git branch -M main
git push -u origin main
```

---

## Disclaimer

PhishGuard is an educational and defensive static-analysis tool. Heuristic rules cannot catch every zero-day phishing campaign or guarantee a URL is completely safe. Always verify sensitive links and requests independently.

## License

Released under the [MIT License](LICENSE).
