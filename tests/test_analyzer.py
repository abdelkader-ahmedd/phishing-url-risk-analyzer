import unittest

from phishing_url_risk_analyzer import analyze_many, analyze_url, levenshtein


def codes(url):
    return {f.code for f in analyze_url(url).findings}


class TestBrandAndHost(unittest.TestCase):
    def test_official_brand_domain_is_low(self):
        result = analyze_url("https://www.paypal.com/account")
        self.assertEqual(result.level, "low")
        self.assertNotIn("brand_in_subdomain", codes(result.url))
        self.assertNotIn("brand_lookalike", codes(result.url))

    def test_official_subdomain_not_flagged_as_impersonation(self):
        self.assertNotIn("brand_in_subdomain", codes("https://login.microsoft.com/"))

    def test_brand_in_subdomain_of_unrelated_domain(self):
        result = analyze_url("https://login.microsoft.com.evil.example/verify")
        self.assertIn("brand_in_subdomain", codes(result.url))
        self.assertIn(result.level, {"high", "critical"})

    def test_brand_on_unofficial_tld(self):
        self.assertIn("brand_sld_unofficial_tld", codes("https://paypal.xyz/login"))

    def test_leetspeak_brand(self):
        self.assertIn("brand_leetspeak", codes("https://paypa1.example.com/"))
        self.assertIn("brand_leetspeak", codes("https://micros0ft.example.com/"))

    def test_typosquat_edit_distance(self):
        self.assertIn("brand_lookalike", codes("https://paypall.example.com/"))
        self.assertIn("brand_lookalike", codes("https://goggle.example.com/"))

    def test_brand_in_path(self):
        self.assertIn("brand_in_path", codes("https://evil.example/paypal/login"))

    def test_levenshtein(self):
        self.assertEqual(levenshtein("paypal", "paypal"), 0)
        self.assertEqual(levenshtein("paypa1", "paypal"), 1)
        self.assertEqual(levenshtein("", "abc"), 3)
        self.assertEqual(levenshtein("kitten", "sitting"), 3)


class TestHostHeuristics(unittest.TestCase):
    def test_ip_host_and_at_confusion(self):
        found = codes("https://paypal.com@185.220.1.9/login")
        self.assertIn("ip_host", found)
        self.assertIn("userinfo_at_confusion", found)
        # An IP host must not also be reported as deep subdomains.
        self.assertNotIn("deep_subdomains", found)

    def test_ipv6_host(self):
        self.assertIn("ip_host", codes("http://[2001:db8::1]/login"))

    def test_encoded_ip_host(self):
        self.assertIn("encoded_ip_host", codes("https://2130706433/login"))
        self.assertIn("encoded_ip_host", codes("https://0x7f000001/login"))

    def test_punycode_and_homograph(self):
        found = codes("https://xn--pypal-4ve.com/login")
        self.assertIn("punycode_host", found)
        self.assertIn("non_ascii_host", found)
        self.assertIn("homograph_confusables", found)
        self.assertIn("mixed_scripts", found)

    def test_raw_unicode_homograph(self):
        # Cyrillic 'р' + 'а' followed by Latin "ypal".
        found = codes("https://\u0440\u0430ypal.com/login")
        self.assertIn("homograph_confusables", found)
        self.assertIn("mixed_scripts", found)

    def test_deep_subdomains(self):
        self.assertIn("deep_subdomains",
                      codes("https://a.b.c.d.example.com/login"))

    def test_suspicious_tld_is_weak_signal(self):
        result = analyze_url("https://example.xyz/")
        self.assertIn("suspicious_tld", codes(result.url))
        self.assertEqual(result.level, "low")

    def test_shortener(self):
        self.assertIn("url_shortener", codes("https://bit.ly/3example"))

    def test_plain_http_and_nonstandard_port(self):
        found = codes("http://example.com:8080/")
        self.assertIn("plain_http", found)
        self.assertIn("nonstandard_port", found)

    def test_default_port_not_flagged(self):
        self.assertNotIn("nonstandard_port", codes("https://example.com:443/"))


class TestPathAndQuery(unittest.TestCase):
    def test_lure_keywords(self):
        self.assertIn("lure_keywords",
                      codes("https://example.com/verify/account/password"))

    def test_redirect_parameter_offsite(self):
        result = analyze_url("https://example.com/go?next=https://evil.example/")
        finding = [f for f in result.findings if f.code == "redirect_parameter"]
        self.assertTrue(finding)
        self.assertEqual(finding[0].weight, 25)

    def test_redirect_parameter_relative_is_weaker(self):
        result = analyze_url("https://example.com/go?next=/dashboard")
        finding = [f for f in result.findings if f.code == "redirect_parameter"]
        self.assertTrue(finding)
        self.assertEqual(finding[0].weight, 10)

    def test_encoded_separators(self):
        self.assertIn("encoded_separators",
                      codes("https://example.com/%40paypal%2flogin"))


class TestMalformed(unittest.TestCase):
    def test_empty_and_none(self):
        for value in ("", "   ", None):
            result = analyze_url(value)
            self.assertIn("empty_url", codes(value))
            self.assertIsNotNone(result.parse_error)

    def test_missing_scheme_still_analyzed(self):
        result = analyze_url("paypa1.example.com/login")
        self.assertIn("missing_scheme", codes(result.url))
        self.assertEqual(result.host, "paypa1.example.com")

    def test_missing_host(self):
        result = analyze_url("https:///login")
        self.assertIn("missing_host", codes(result.url))

    def test_invalid_port_keeps_host(self):
        result = analyze_url("https://example.com:99999/")
        self.assertIn("invalid_port", codes(result.url))
        self.assertEqual(result.host, "example.com")

    def test_dangerous_scheme(self):
        for url in ("javascript:alert(1)", "data:text/html;base64,SGVsbG8="):
            result = analyze_url(url)
            self.assertIn("dangerous_scheme", codes(url))
            self.assertIn(result.level, {"high", "critical"})

    def test_whitespace_and_control_characters(self):
        self.assertIn("embedded_whitespace", codes("https://exa mple.com/"))
        self.assertIn("control_characters", codes("https://example.com/\x01login"))

    def test_score_capped_and_findings_sorted(self):
        result = analyze_url(
            "http://paypal.com@xn--pypal-4ve.xyz:8080/verify/login"
            "?redirect=https://evil.example/"
        )
        self.assertLessEqual(result.score, 100)
        weights = [f.weight for f in result.findings]
        self.assertEqual(weights, sorted(weights, reverse=True))

    def test_deterministic(self):
        url = "https://paypa1-secure-login.xyz/verify"
        self.assertEqual(analyze_url(url).to_dict(), analyze_url(url).to_dict())

    def test_analyze_many_preserves_order(self):
        results = analyze_many(["https://example.com/", "https://bit.ly/x"])
        self.assertEqual([r.host for r in results], ["example.com", "bit.ly"])

    def test_benign_url_scores_zero(self):
        result = analyze_url("https://www.google.com/")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.findings, [])


if __name__ == "__main__":
    unittest.main()
