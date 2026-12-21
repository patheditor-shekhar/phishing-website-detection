import json
import unittest
from unittest.mock import patch

from app import create_app
from phishing_detector import (
    FEATURE_NAMES,
    MAX_HTML_LENGTH,
    _registration_check,
    check_network_signals,
    extract_features,
    explain_features,
    inspect_page_html,
    predict_url,
)


class ExtractFeaturesTests(unittest.TestCase):
    def test_extracts_url_signals_without_requiring_scheme(self):
        features = extract_features("http://verify-account.example.test:8080/login?a=1&b=2")

        self.assertEqual(features["uses_https"], 0)
        self.assertEqual(features["has_nonstandard_port"], 1)
        self.assertEqual(features["subdomain_count"], 1)
        self.assertEqual(features["query_parameter_count"], 2)
        self.assertEqual(features["suspicious_token_count"], 3)
        self.assertEqual(set(features), set(FEATURE_NAMES))

    def test_detects_ip_address_and_at_symbol(self):
        features = extract_features("http://user@192.0.2.1/login")

        self.assertEqual(features["is_ip_address"], 1)
        self.assertEqual(features["has_at_symbol"], 1)
        self.assertTrue(any("IP address" in item for item in explain_features(features)))

    def test_rejects_unsupported_or_malformed_urls(self):
        for url in ("", "ftp://example.com", "http://", "http://[invalid"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                extract_features(url)

    def test_prediction_returns_phishing_probability_and_indicators(self):
        class FakeModel:
            classes_ = ["legitimate", "phishing"]

            def predict_proba(self, _features):
                return [[0.2, 0.8]]

            def predict(self, _features):
                return ["phishing"]

        result = predict_url(FakeModel(), "http://192.0.2.1/login")

        self.assertEqual(result["prediction"], "phishing")
        self.assertEqual(result["risk_score"], 0.8)
        self.assertTrue(result["indicators"])

    def test_pasted_html_counts_forms_external_hosts_and_script_signals(self):
        html = """
        <form action="https://login.attacker.test/submit"><input type="password"></form>
        <script src="https://cdn.attacker.test/app.js"></script>
        <script>eval("x");</script>
        <a href="https://outside.test/">external</a>
        <img onerror="run()">
        """

        result = inspect_page_html(html, "https://shop.example.org")

        self.assertEqual(result["form_count"], 1)
        self.assertEqual(result["password_form_count"], 1)
        self.assertEqual(result["external_form_count"], 1)
        self.assertEqual(result["external_link_count"], 1)
        self.assertEqual(result["external_resource_count"], 1)
        self.assertEqual(result["event_handler_count"], 1)
        self.assertEqual(result["script_pattern_count"], 1)

    def test_pasted_html_is_size_limited(self):
        with self.assertRaises(ValueError):
            inspect_page_html("x" * (MAX_HTML_LENGTH + 1), "https://example.com")

    def test_network_checks_block_private_ip_addresses(self):
        result = check_network_signals("https://127.0.0.1")

        self.assertEqual(result["tls"]["status"], "Blocked")
        self.assertEqual(result["registration"]["status"], "Unavailable")

    @patch("phishing_detector._https_get")
    @patch("phishing_detector._rdap_url", return_value="https://rdap.example/domain/example.com")
    def test_registration_lookup_reports_rdap_registration_date(self, _rdap_url, https_get):
        record = {"events": [{"eventAction": "registration", "eventDate": "2020-01-02T00:00:00Z"}]}
        https_get.return_value = (200, json.dumps(record).encode("utf-8"))

        result = _registration_check("www.example.com")

        self.assertEqual(result["status"], "Available")
        self.assertIn("2020-01-02", result["detail"])
        https_get.assert_called_once()


class PublicDemoConfigTests(unittest.TestCase):
    def test_disabled_network_checks_are_hidden_and_rejected(self):
        app = create_app(enable_network_checks=False)
        client = app.test_client()

        page = client.get("/")
        self.assertNotIn(b'name="network_checks"', page.data)
        self.assertIn(b"Live TLS and RDAP checks are disabled", page.data)

        with patch("app.analyze_submission") as analyze:
            response = client.post(
                "/check",
                data={"url": "https://example.com", "network_checks": "on"},
            )

        self.assertEqual(response.status_code, 403)
        self.assertIn(b"disabled on this public demo", response.data)
        analyze.assert_not_called()


if __name__ == "__main__":
    unittest.main()
