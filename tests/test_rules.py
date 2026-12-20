import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guardian.prompt import normalize_extraction  # noqa: E402
from guardian.rules import analyze, escape_controls, extract_domain  # noqa: E402


def extraction(**overrides):
    base = {
        "sender_display": "", "sender_address": "", "links": [],
        "attachment_names": [], "urgency_signals": [],
        "money_or_otp_request": False, "visible_text": "",
    }
    base.update(overrides)
    return normalize_extraction(base)


def codes(result):
    return {reason["code"] for reason in result["reasons"]}


class AttachmentRuleTests(unittest.TestCase):
    def test_double_extension_flagged(self):
        result = analyze(extraction(attachment_names=["invoice.pdf.exe"]))
        self.assertIn("fake_double_extension", codes(result))
        self.assertGreaterEqual(result["risk_score"], 40)

    def test_double_extension_scr_and_docx(self):
        for name in ["report.docx.scr", "photo.jpg.bat", "invoice.txt.msi"]:
            with self.subTest(name=name):
                self.assertIn("fake_double_extension",
                              codes(analyze(extraction(attachment_names=[name]))))

    def test_padded_extension_flagged(self):
        result = analyze(extraction(attachment_names=["invoice.pdf          .exe"]))
        self.assertIn("fake_double_extension", codes(result))

    def test_plain_executable_flagged(self):
        result = analyze(extraction(attachment_names=["setup.exe"]))
        self.assertIn("executable_attachment", codes(result))

    def test_normal_document_not_flagged(self):
        for name in ["invoice_2026-1201.pdf", "report.docx", "photo.png", "archive.zip"]:
            with self.subTest(name=name):
                result = analyze(extraction(attachment_names=[name]))
                self.assertEqual(result["reasons"], [])
                self.assertEqual(result["risk_level"], "low")


class BidiRuleTests(unittest.TestCase):
    def test_rlo_in_attachment_flagged_with_codepoint_evidence(self):
        # Logical name hides .exe behind a right-to-left override.
        name = "invoice\u202egpj.exe"
        result = analyze(extraction(attachment_names=[name]))
        self.assertIn("bidi_control_characters", codes(result))
        evidence = next(r["evidence"] for r in result["reasons"]
                        if r["code"] == "bidi_control_characters")
        self.assertIn("U+202E", evidence)
        self.assertNotIn("\u202e", evidence)  # evidence itself cannot spoof

    def test_other_bidi_controls_flagged(self):
        for char in ["\u202a", "\u2066", "\u2069", "\u200f"]:
            with self.subTest(char=repr(char)):
                result = analyze(extraction(attachment_names=[f"invoice{char}.pdf"]))
                self.assertIn("bidi_control_characters", codes(result))

    def test_escape_controls(self):
        self.assertEqual(escape_controls("a\u202eb"), "a<U+202E>b")


class LinkRuleTests(unittest.TestCase):
    def test_brand_lookalike_domain_flagged(self):
        result = analyze(extraction(links=[{
            "display_text": "vietcombank.com.vn",
            "url": "https://vietcombank-verify.example/login",
        }]))
        self.assertIn("brand_lookalike_domain", codes(result))

    def test_brand_display_unrelated_domain_flagged(self):
        result = analyze(extraction(links=[{
            "display_text": "PayPal",
            "url": "https://secure-login.example/paypal",
        }]))
        self.assertIn("brand_mismatched_link", codes(result))

    def test_link_text_target_mismatch_flagged(self):
        result = analyze(extraction(links=[{
            "display_text": "acme-supplies.example",
            "url": "https://evil.example/login",
        }]))
        self.assertIn("link_text_target_mismatch", codes(result))

    def test_official_brand_link_not_flagged(self):
        for display, url in [
            ("vietcombank.com.vn", "https://vietcombank.com.vn/login"),
            ("PayPal", "https://www.paypal.com/signin"),
            ("Microsoft", "https://login.microsoft.com/"),
        ]:
            with self.subTest(url=url):
                result = analyze(extraction(links=[{"display_text": display, "url": url}]))
                self.assertEqual(result["reasons"], [])

    def test_matching_unknown_link_not_flagged(self):
        result = analyze(extraction(links=[{
            "display_text": "https://acme-supplies.example/invoices/1",
            "url": "https://acme-supplies.example/invoices/1",
        }]))
        self.assertEqual(result["reasons"], [])


class SenderRuleTests(unittest.TestCase):
    def test_sender_brand_mismatch_flagged(self):
        result = analyze(extraction(
            sender_display="Vietcombank Security",
            sender_address="security@vietcombank-verify.example"))
        self.assertIn("sender_brand_mismatch", codes(result))

    def test_official_sender_not_flagged(self):
        result = analyze(extraction(
            sender_display="Vietcombank",
            sender_address="no-reply@vietcombank.com.vn"))
        self.assertEqual(result["reasons"], [])


class UrgencyRuleTests(unittest.TestCase):
    def test_english_urgency_and_threat(self):
        result = analyze(extraction(
            visible_text="URGENT: verify now or your account will be locked within 24 hours"))
        self.assertIn("urgency_language", codes(result))
        self.assertIn("threat_language", codes(result))

    def test_vietnamese_urgency_and_threat(self):
        result = analyze(extraction(
            visible_text="Khẩn cấp: xác minh ngay, tài khoản sẽ bị khóa trong vòng 24 giờ"))
        self.assertIn("urgency_language", codes(result))
        self.assertIn("threat_language", codes(result))

    def test_vietnamese_without_diacritics(self):
        result = analyze(extraction(
            visible_text="Khan cap: xac minh ngay, tai khoan se bi khoa"))
        self.assertIn("urgency_language", codes(result))
        self.assertIn("threat_language", codes(result))

    def test_urgency_signals_field_also_scanned(self):
        result = analyze(extraction(urgency_signals=["Final warning"]))
        self.assertIn("threat_language", codes(result))

    def test_calm_invoice_language_not_flagged(self):
        result = analyze(extraction(
            visible_text="Thank you for your order. Payment is due within 14 days."))
        self.assertEqual(result["reasons"], [])


class MoneyOtpRuleTests(unittest.TestCase):
    def test_bool_flag(self):
        result = analyze(extraction(money_or_otp_request=True))
        self.assertIn("otp_or_money_request", codes(result))

    def test_english_otp_request_in_text(self):
        result = analyze(extraction(
            visible_text="Please enter your OTP code to continue."))
        self.assertIn("otp_or_money_request", codes(result))

    def test_vietnamese_transfer_request_in_text(self):
        result = analyze(extraction(
            visible_text="Vui lòng chuyển tiền vào tài khoản sau."))
        self.assertIn("otp_or_money_request", codes(result))

    def test_vietnamese_otp_request_in_text(self):
        result = analyze(extraction(
            visible_text="Hãy gửi mã OTP cho nhân viên hỗ trợ."))
        self.assertIn("otp_or_money_request", codes(result))

    def test_routine_invoice_total_not_flagged(self):
        result = analyze(extraction(
            visible_text="Invoice total is 1,250,000 VND, due within 14 days."))
        self.assertEqual(result["reasons"], [])


class ScoringTests(unittest.TestCase):
    def test_empty_extraction_is_low(self):
        result = analyze(extraction())
        self.assertEqual((result["risk_score"], result["risk_level"]), (0, "low"))

    def test_combined_scam_is_critical_and_capped(self):
        result = analyze(extraction(
            sender_display="Vietcombank Security",
            sender_address="security@vietcombank-verify.example",
            links=[{"display_text": "vietcombank.com.vn",
                    "url": "https://vietcombank-verify.example/login"}],
            attachment_names=["invoice.pdf.exe"],
            money_or_otp_request=True,
            visible_text="URGENT: enter your OTP immediately or your account will be locked",
        ))
        self.assertEqual(result["risk_level"], "critical")
        self.assertLessEqual(result["risk_score"], 100)
        self.assertTrue(all(r["evidence"] for r in result["reasons"]))

    def test_extract_domain(self):
        self.assertEqual(extract_domain("https://www.PayPal.com/signin"), "paypal.com")
        self.assertEqual(extract_domain("billing@acme-supplies.example"), "acme-supplies.example")
        self.assertEqual(extract_domain(""), "")


if __name__ == "__main__":
    unittest.main()
