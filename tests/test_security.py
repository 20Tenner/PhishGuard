import unittest
from unittest.mock import Mock, patch

import requests

import app


class SecurityTests(unittest.TestCase):
    def setUp(self):
        app.openphish_feed.cache_clear()
        self.addCleanup(app.openphish_feed.cache_clear)
        self.client = app.app.test_client()
        self.api_key = patch.object(app, "GOOGLE_API_KEY", "")
        self.api_key.start()
        self.addCleanup(self.api_key.stop)

    def test_http_headers(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    def test_health(self):
        self.assertEqual(self.client.get("/health").json, {"status": "ok"})

    def test_large_form_rejected(self):
        response = self.client.post("/", data={"mode": "email", "body": "x" * (129 * 1024)})
        self.assertEqual(response.status_code, 413)

    def test_invalid_mode(self):
        self.assertEqual(self.client.post("/", data={"mode": "invalid"}).status_code, 400)

    @patch.object(app.requests, "get")
    def test_invalid_url_does_not_contact_provider(self, get):
        for url in ("file:///etc/passwd", "https://", "https://[", "https://example.org:99999", "https://user:secret@example.org"):
            with self.subTest(url=url):
                self.assertEqual(app.check_url(url)["risk"], "MED")
        get.assert_not_called()

    @patch.object(app.requests, "get")
    def test_openphish_match_and_no_match(self, get):
        get.return_value = Mock(status_code=200, text="https://bad.example/login\n")
        self.assertEqual(app.check_url("https://bad.example/login")["risk"], "HIGH")
        self.assertEqual(app.check_url("https://good.example")["risk"], "LOW")
        get.assert_called_once()
        self.assertEqual(get.call_args.args[0], app.OPENPHISH_FEED_URL)

    @patch.object(app.requests, "get", side_effect=requests.Timeout)
    def test_feed_failure_is_not_low_risk(self, get):
        self.assertEqual(app.check_url("https://example.org")["risk"], "MED")

    @patch.object(app, "openphish_feed", return_value=frozenset({"https://bad.example"}))
    @patch.object(app.requests, "post")
    def test_google_failure_is_not_low_risk(self, post, feed):
        post.return_value = Mock(status_code=403)
        post.return_value.raise_for_status.side_effect = requests.HTTPError()
        with patch.object(app, "GOOGLE_API_KEY", "test-key"):
            self.assertEqual(app.check_url("https://example.org")["risk"], "MED")

    @patch.object(app, "check_url", return_value={"risk": "LOW", "source": "test"})
    def test_shortener_checks_hostname_not_substrings(self, lookup):
        result = app.check_email("", "", "https://example.org/bit.ly")
        self.assertEqual(result["score"], 0)
        self.assertEqual(app.check_email("", "", "https://bit.ly/a")["score"], 15)

    @patch.object(app, "check_url", return_value={"risk": "MED", "source": "unavailable"})
    def test_email_scan_failure_not_low(self, lookup):
        self.assertEqual(app.check_email("", "", "https://example.org")["risk"], "MED")

    @patch.object(app, "check_url", return_value={"risk": "LOW", "source": "test"})
    def test_link_limit_is_disclosed(self, lookup):
        body = " ".join(f"https://example.org/{i}" for i in range(6))
        result = app.check_email("", "", body)
        self.assertEqual(lookup.call_count, 5)
        self.assertEqual(result["risk"], "MED")

    def test_rule_based_phishing_signals(self):
        result = app.check_email("sender@paypa1.com", "Urgent", "Verify your account now")
        self.assertEqual(result["risk"], "HIGH")
        self.assertLessEqual(result["score"], 100)


if __name__ == "__main__":
    unittest.main()
