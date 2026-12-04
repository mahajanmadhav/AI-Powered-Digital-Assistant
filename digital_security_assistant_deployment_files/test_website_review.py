import unittest

from website_review import evaluate_response


class WebsiteReviewTests(unittest.TestCase):
    def test_detects_deliberately_weak_local_page_configuration(self):
        review = evaluate_response(
            "http://localhost:8000",
            "http://localhost:8000",
            200,
            {"Content-Type": "text/html"},
            "<form action='http://localhost:8000/submit'></form><img src='http://example.invalid/image.png'>",
            ["demo_session=classroom-example"],
        )
        findings = {item.check: item for item in review.findings}
        self.assertEqual(findings["Transport security"].status, "Warning")
        self.assertEqual(findings["Content-Security-Policy"].status, "Warning")
        self.assertEqual(findings["Cookie attributes"].status, "Warning")
        self.assertEqual(findings["Form submission security"].status, "Warning")
        self.assertEqual(findings["Strict-Transport-Security"].status, "Info")

    def test_https_page_with_security_controls_passes_relevant_checks(self):
        review = evaluate_response(
            "https://demo.example",
            "https://demo.example",
            200,
            {
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "DENY",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=()",
                "Strict-Transport-Security": "max-age=31536000",
            },
            "<form action='/submit'></form><img src='/image.png'>",
            ["session=abc; Secure; HttpOnly; SameSite=Lax"],
        )
        self.assertTrue(all(item.status == "Pass" for item in review.findings))


if __name__ == "__main__":
    unittest.main()
