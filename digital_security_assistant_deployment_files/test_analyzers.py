import unittest

from analyzers import analyse_text, analyse_url


class AnalysisTests(unittest.TestCase):
    def test_ip_url_detects_a_potential_threat(self):
        result = analyse_url("http://192.168.1.20/verify-account")
        self.assertEqual(result.classification, "Potential threat detected")
        self.assertEqual(result.score, 50)
        self.assertEqual(result.score, sum(check.risk_points for check in result.checks))
        self.assertEqual(len(result.checks), 8)
        self.assertIn("IP-address host", [check.label for check in result.checks if check.detected])
        detected_labels = [check.label for check in result.checks if check.detected]
        self.assertIn("Connection scheme", detected_labels)
        self.assertNotIn("Subdomain pattern", detected_labels)

    def test_benign_url_has_no_obvious_warning_signs(self):
        result = analyse_url("https://example.org")
        self.assertEqual(result.classification, "No obvious warning signs found")
        self.assertEqual(result.score, 0)
        self.assertEqual(len(result.checks), 8)
        self.assertTrue(all(not check.detected for check in result.checks))

    def test_connection_scheme_results_do_not_claim_verification(self):
        explicit_https = analyse_url("https://example.org")
        bare_domain = analyse_url("example.org")
        explicit_http = analyse_url("http://example.org")
        scheme_result = lambda result: next(check for check in result.checks if check.label == "Connection scheme")
        self.assertEqual(scheme_result(explicit_https).result, "HTTPS supplied by input")
        self.assertIn("does not connect", scheme_result(explicit_https).detail)
        self.assertEqual(scheme_result(bare_domain).result, "No scheme supplied; HTTPS assumed for parsing only")
        self.assertIn("parsing", scheme_result(bare_domain).detail)
        self.assertEqual(scheme_result(explicit_http).result, "HTTP supplied by input")
        self.assertTrue(scheme_result(explicit_http).detected)

    def test_credential_text_detects_a_potential_threat(self):
        result = analyse_text("Urgent! Send your OTP now to claim a prize.", "SMS")
        self.assertEqual(result.classification, "Potential threat detected")

    def test_legitimate_sms_has_no_contributions(self):
        result = analyse_text("Reminder: Your appointment is scheduled for 10 AM tomorrow.", "SMS")
        self.assertEqual(result.classification, "No obvious warning signs found")
        self.assertEqual(result.score, 0)
        self.assertEqual(result.contributions, [])

    def test_mildly_suspicious_sms_has_verification_contribution(self):
        result = analyse_text("Your account verification is pending. Please review it when convenient.", "SMS")
        self.assertEqual(result.classification, "Potential threat detected")
        self.assertEqual(result.score, 11)
        self.assertEqual([(item.name, item.points) for item in result.contributions], [("KYC or account-verification request", 11)])

    def test_strong_sms_reuses_url_analysis_without_generic_link_points(self):
        message = (
            "URGENT ALERT: Your bank account will be permanently blocked within 2 hours due to incomplete KYC verification. "
            "Verify your account immediately at http://192.168.1.20/secure-kyc to avoid suspension. "
            "Failure to act now may result in loss of access."
        )
        result = analyse_text(message, "SMS")
        contributions = {item.name: item for item in result.contributions}
        self.assertEqual(result.classification, "Potential threat detected")
        self.assertEqual(result.score, 58)
        self.assertEqual(sum(item.points for item in result.contributions), result.score)
        self.assertEqual(contributions["Pressure or urgent language"].points, 9)
        self.assertEqual(contributions["Account restriction or loss-of-access threat"].points, 14)
        self.assertEqual(contributions["KYC or account-verification request"].points, 11)
        self.assertEqual(contributions["KYC or account-verification request"].evidence, "KYC, Verify your account")
        self.assertEqual(contributions["Payment-related request"].points, 13)
        self.assertEqual(contributions["Risk indicators in embedded URL"].points, 11)
        self.assertNotIn("Contains a web link", contributions)

    def test_url_words_do_not_trigger_text_rules(self):
        result = analyse_text("Read this link: http://192.168.1.20/secure-kyc", "SMS")
        contributions = {item.name: item for item in result.contributions}
        self.assertEqual(list(contributions), ["Risk indicators in embedded URL"])
        self.assertEqual(result.score, 11)

    def test_empty_text_is_rejected(self):
        with self.assertRaises(ValueError):
            analyse_text("", "SMS")

    def test_malformed_url_is_rejected(self):
        with self.assertRaises(ValueError):
            analyse_url("not a valid address")

    def test_spaced_url_is_rejected(self):
        with self.assertRaises(ValueError):
            analyse_url("https Google.com//Google.com")


if __name__ == "__main__":
    unittest.main()
