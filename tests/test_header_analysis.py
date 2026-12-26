import unittest
import header_checker as hc

class TestHeaderAnalysis(unittest.TestCase):
    def test_hsts_strong(self):
        findings = hc.analyze_hsts_value("max-age=31536000; includeSubDomains")
        self.assertIsInstance(findings, list)
    def test_hsts_weak_flagged(self):
        findings = hc.analyze_hsts_value("max-age=60")
        self.assertTrue(findings)
    def test_csp_unsafe_inline_flagged(self):
        findings = hc.analyze_csp_value("default-src 'self' 'unsafe-inline'")
        self.assertTrue(findings)
    def test_xcto_nosniff_ok(self):
        self.assertIsInstance(hc.analyze_xcto_value("nosniff"), list)
    def test_cookies_missing_flags(self):
        findings = hc.analyze_cookies(["session=abc; Path=/"], is_https=True)
        self.assertTrue(findings)

if __name__ == "__main__":
    unittest.main()
