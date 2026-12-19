"""Tests for PhishGuard URL/email analyzers, SQLite storage, and REST API."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from app import create_server
from phishguard.email_analyzer import analyze_email
from phishguard.storage import ScanStorage
from phishguard.url_analyzer import analyze_url, extract_registered_domain, levenshtein_distance


class TestUrlAnalyzer(unittest.TestCase):
    def test_legitimate_https_url_is_safe(self) -> None:
        result = analyze_url("https://github.com/explore")
        self.assertEqual(result["risk_level"], "safe")
        self.assertLessEqual(result["risk_score"], 24)
        self.assertTrue(result["metadata"]["uses_https"])

    def test_brand_subdomain_impersonation_is_phishing(self) -> None:
        result = analyze_url("http://paypal.com.security-check.xyz/login/verify")
        codes = {f["code"] for f in result["findings"]}
        self.assertEqual(result["risk_level"], "phishing")
        self.assertIn("BRAND_SUBDOMAIN", codes)
        self.assertIn("SUSPICIOUS_TLD", codes)
        self.assertIn("NO_HTTPS", codes)

    def test_homoglyph_brand_spoofing(self) -> None:
        result = analyze_url("https://paypa1.com/signin")
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("HOMOGLYPH_SPOOF", codes)
        self.assertGreaterEqual(result["risk_score"], 40)

    def test_typosquatting_detection(self) -> None:
        self.assertEqual(levenshtein_distance("payapl", "paypal"), 2)
        result = analyze_url("https://paypql.com/login")
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("BRAND_TYPOSQUATTING", codes)

    def test_ip_address_and_at_symbol_trick(self) -> None:
        result = analyze_url("https://apple.com@192.168.1.50/reset.exe")
        codes = {f["code"] for f in result["findings"]}
        self.assertEqual(result["risk_level"], "phishing")
        self.assertIn("AT_SYMBOL_OBFUSCATION", codes)
        self.assertIn("IP_ADDRESS_HOST", codes)
        self.assertIn("DANGEROUS_EXTENSION", codes)

    def test_url_shortener_flagged(self) -> None:
        result = analyze_url("https://bit.ly/3abcXYZ")
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("URL_SHORTENER", codes)
        self.assertTrue(result["metadata"]["is_shortener"])

    def test_punycode_flagged(self) -> None:
        result = analyze_url("https://xn--pple-43d.com/login")
        codes = {f["code"] for f in result["findings"]}
        self.assertIn("PUNYCODE_IDN", codes)

    def test_empty_url_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            analyze_url("   ")

    def test_extract_registered_domain_multipart_tld(self) -> None:
        self.assertEqual(extract_registered_domain("mail.google.co.uk"), "google.co.uk")
        self.assertEqual(extract_registered_domain("a.b.example.com"), "example.com")


class TestEmailAnalyzer(unittest.TestCase):
    def test_safe_email(self) -> None:
        result = analyze_email(
            sender="GitHub <noreply@github.com>",
            reply_to="noreply@github.com",
            subject="Weekly repository digest",
            body="Here is your summary for the week. View at https://github.com/notifications.",
        )
        self.assertEqual(result["risk_level"], "safe")
        self.assertEqual(len(result["embedded_urls"]), 1)

    def test_phishing_email_detects_multiple_signals(self) -> None:
        result = analyze_email(
            sender="PayPal Security <alert@gmail.com>",
            reply_to="recovery@evil-domain.xyz",
            subject="URGENT: Your account has been SUSPENDED!!",
            body=(
                "Dear Customer, verify your account immediately within 24 hours. "
                'Click <a href="http://paypa1-login.xyz/login">https://paypal.com/login</a> '
                "and open attached invoice.docm."
            ),
        )
        codes = {f["code"] for f in result["findings"]}
        self.assertEqual(result["risk_level"], "phishing")
        self.assertIn("REPLY_TO_MISMATCH", codes)
        self.assertIn("SENDER_BRAND_MISMATCH", codes)
        self.assertIn("LINK_TEXT_MISMATCH", codes)
        self.assertIn("DANGEROUS_ATTACHMENT", codes)
        self.assertIn("HIGH_RISK_LINK", codes)

    def test_empty_email_raises(self) -> None:
        with self.assertRaises(ValueError):
            analyze_email()


class TestStorage(unittest.TestCase):
    def test_save_list_stats_export_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.db"
            storage = ScanStorage(db_path=db)

            safe_res = analyze_url("https://github.com")
            phish_res = analyze_url("http://paypal.com.evil.xyz/login/verify")
            saved_safe = storage.save_scan(safe_res)
            saved_phish = storage.save_scan(phish_res)

            stats = storage.get_stats()
            self.assertEqual(stats["total_scans"], 2)
            self.assertEqual(stats["safe_count"], 1)
            self.assertEqual(stats["phishing_count"], 1)

            only_phish = storage.list_scans(risk_level="phishing")
            self.assertEqual(len(only_phish), 1)
            self.assertEqual(only_phish[0]["id"], saved_phish["id"])

            csv_text = storage.export_csv()
            self.assertIn("risk_score", csv_text)
            self.assertIn("github.com", csv_text)

            self.assertTrue(storage.delete_scan(saved_safe["id"]))
            self.assertIsNone(storage.get_scan(saved_safe["id"]))
            self.assertEqual(storage.clear_history(), 1)


class TestHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        os.environ["PHISHGUARD_QUIET"] = "1"
        self._tmp = tempfile.TemporaryDirectory()
        db_path = Path(self._tmp.name) / "api.db"
        self.server = create_server(host="127.0.0.1", port=0, db_path=db_path)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self._tmp.cleanup()

    def _get(self, path: str) -> tuple[int, str]:
        with urlopen(f"{self.base_url}{path}") as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        req = Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_health_and_static_index(self) -> None:
        status, body = self._get("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("PhishGuard", html)

    def test_url_email_batch_and_history_endpoints(self) -> None:
        status, url_res = self._post_json("/api/analyze/url", {"url": "http://paypa1.xyz/login"})
        self.assertEqual(status, 200)
        self.assertEqual(url_res["risk_level"], "phishing")

        status, email_res = self._post_json("/api/analyze/email", {
            "sender": "Support <a@gmail.com>",
            "subject": "Urgent PayPal password reset",
            "body": "Verify your account now!",
        })
        self.assertEqual(status, 200)
        self.assertEqual(email_res["scan_type"], "email")

        status, batch_res = self._post_json("/api/analyze/batch", {
            "urls": ["https://github.com", "https://bit.ly/test"],
        })
        self.assertEqual(status, 200)
        self.assertEqual(batch_res["summary"]["scanned"], 2)

        status, hist_body = self._get("/api/history")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(hist_body)["count"], 4)

    def test_path_traversal_blocked(self) -> None:
        with self.assertRaises(HTTPError) as ctx:
            self._get("/../app.py")
        self.assertEqual(ctx.exception.code, 403)
        ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
