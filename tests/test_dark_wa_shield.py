"""Tests for DARK-WA-SHIELD v3.0.7. Run: python3 -m unittest discover -s tests"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wa_shield.core.analyzer import analyze_contact_pattern
from wa_shield.core.auditor import (
    AuditState, full_audit, risk_level, score_settings,
)
from wa_shield.core.scanner import analyze_text, extract_urls
from wa_shield.reports.exporter import build_report, export_both


class RiskLevelTests(unittest.TestCase):
    def test_levels(self):
        self.assertEqual(risk_level(0), "LOW")
        self.assertEqual(risk_level(24), "LOW")
        self.assertEqual(risk_level(25), "MEDIUM")
        self.assertEqual(risk_level(50), "HIGH")
        self.assertEqual(risk_level(75), "CRITICAL")
        self.assertEqual(risk_level(100), "CRITICAL")


class AuditorTests(unittest.TestCase):
    def test_fully_private_scores_zero(self):
        state = AuditState()
        state.set_setting("profile_photo", "nobody")
        state.set_setting("last_seen", "nobody")
        state.set_setting("online", "same_as_last_seen")
        state.set_setting("groups", "nobody")
        state.set_setting("calls", "on")
        state.set_setting("live_location", "not_sharing")
        state.set_setting("read_receipts", "off")
        score, rows = score_settings(state.settings)
        # online 'same as last seen' carries half exposure by design
        self.assertLess(score, 10)
        self.assertEqual(len(rows), 7)

    def test_fully_public_scores_high(self):
        state = AuditState()
        state.set_setting("profile_photo", "everyone")
        state.set_setting("about", "everyone")
        state.set_setting("last_seen", "everyone")
        state.set_setting("online", "everyone")
        state.set_setting("groups", "everyone")
        score, _rows = score_settings(state.settings)
        self.assertEqual(score, 100)

    def test_contacts_is_middle_ground(self):
        score, rows = score_settings({"profile_photo": "contacts"})
        self.assertEqual(score, 40)
        self.assertEqual(rows[0]["level"], "MEDIUM")

    def test_calls_silence_on_is_safe(self):
        score_on, _ = score_settings({"calls": "on"})
        score_off, _ = score_settings({"calls": "off"})
        self.assertEqual(score_on, 0)
        self.assertEqual(score_off, 100)

    def test_invalid_value_rejected(self):
        state = AuditState()
        with self.assertRaises(ValueError):
            state.set_setting("profile_photo", "the-whole-planet")
        with self.assertRaises(ValueError):
            state.set_setting("nope", "everyone")

    def test_full_audit_combines_protection(self):
        state = AuditState()
        state.set_setting("profile_photo", "nobody")
        state.two_step_enabled = False
        state.backup_encrypted = False
        audit = full_audit(state)
        self.assertEqual(audit["privacy_score"], 0)
        self.assertEqual(audit["protection_score"], 100)
        self.assertEqual(audit["overall_score"], 50)
        self.assertEqual(audit["overall_level"], "HIGH")

    def test_empty_audit(self):
        audit = full_audit(AuditState())
        self.assertEqual(audit["overall_score"], 0)
        self.assertEqual(audit["answered_settings"], 0)


class ScannerTests(unittest.TestCase):
    def test_official_domain_is_clean(self):
        result = analyze_text("See https://faq.whatsapp.com for help")
        self.assertEqual(result["score"], 0)

    def test_lookalike_domain_flagged(self):
        result = analyze_text("Login at http://whatsapp-verify.xyz/login")
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("Lookalike" in t for t in titles))
        self.assertGreaterEqual(result["score"], 50)

    def test_shortener_flagged(self):
        result = analyze_text("Claim here: https://bit.ly/free-gift")
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("Shortened" in t for t in titles))

    def test_whatsapp_gold_flagged(self):
        result = analyze_text("Download WhatsApp Gold new version free!")
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("Fake WhatsApp" in t for t in titles))

    def test_otp_request_flagged(self):
        result = analyze_text(
            "I am from WhatsApp support. Send me the 6 digit code "
            "you received, urgent, your account will be blocked.")
        self.assertGreaterEqual(result["score"], 75)
        self.assertEqual(result["level"], "CRITICAL")

    def test_prize_scam_flagged(self):
        result = analyze_text(
            "Congratulations! You have won a prize. Click the link "
            "to claim your free money now.")
        self.assertGreaterEqual(result["score"], 25)

    def test_normal_message_clean(self):
        result = analyze_text("Assalamu alaikum, class starts at 8 pm today.")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["findings"], [])

    def test_apk_flagged(self):
        result = analyze_text("Install this app: update.apk")
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("APK" in t for t in titles))

    def test_ip_link_flagged(self):
        result = analyze_text("Open http://192.168.10.5/login")
        titles = [f["title"] for f in result["findings"]]
        self.assertTrue(any("IP address" in t for t in titles))

    def test_extract_urls(self):
        urls = extract_urls("go to https://example.com/a and www.test.org/b.")
        self.assertEqual(len(urls), 2)

    def test_score_capped_at_100(self):
        result = analyze_text(
            "URGENT WhatsApp Gold! You won a prize, send OTP code and "
            "PIN, click the link http://whatsapp-verify.xyz/login.apk "
            "bit.ly/x account will be blocked immediately")
        self.assertLessEqual(result["score"], 100)


class AnalyzerTests(unittest.TestCase):
    def test_no_pattern(self):
        result = analyze_contact_pattern({})
        self.assertEqual(result["score"], 0)

    def test_danger_pattern(self):
        result = analyze_contact_pattern({
            "unknown_number": True, "money_request": True,
            "asks_for_code": True, "threats_or_pressure": True,
            "messages_per_day": 60, "days_active": 10,
        })
        self.assertEqual(result["level"], "CRITICAL")
        self.assertLessEqual(result["score"], 100)

    def test_new_number_scam(self):
        result = analyze_contact_pattern({
            "unknown_number": True, "new_number_claim": True,
            "money_request": True,
        })
        self.assertGreaterEqual(result["score"], 50)

    def test_volume_tiers(self):
        low = analyze_contact_pattern({"messages_per_day": 3})
        mid = analyze_contact_pattern({"messages_per_day": 10})
        high = analyze_contact_pattern({"messages_per_day": 30})
        self.assertEqual(low["score"], 0)
        self.assertGreater(mid["score"], 0)
        self.assertGreater(high["score"], mid["score"])


class ExporterTests(unittest.TestCase):
    def _state(self):
        state = AuditState()
        state.set_setting("profile_photo", "everyone")
        state.two_step_enabled = False
        state.scan_results.append(analyze_text("send me your OTP urgent"))
        state.contact_analysis = analyze_contact_pattern(
            {"unknown_number": True})
        return state

    def test_build_report(self):
        report = build_report(self._state())
        self.assertEqual(report["tool"], "DARK-WA-SHIELD")
        self.assertEqual(report["version"], "3.0.7")
        self.assertIn("overall_exposure_score", report)

    def test_export_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path, html_path = export_both(self._state(), tmp)
            self.assertTrue(os.path.exists(json_path))
            self.assertTrue(os.path.exists(html_path))
            with open(json_path, encoding="utf-8") as handle:
                data = json.load(handle)
            self.assertEqual(data["author"], "DARK IBRAHIM")
            with open(html_path, encoding="utf-8") as handle:
                page = handle.read()
            self.assertIn("DARK-WA-SHIELD", page)
            self.assertIn("Profile Photo", page)

    def test_html_escapes_user_input(self):
        state = AuditState()
        state.scan_results.append(
            analyze_text("<script>alert(1)</script> send OTP"))
        with tempfile.TemporaryDirectory() as tmp:
            _json_path, html_path = export_both(state, tmp)
            with open(html_path, encoding="utf-8") as handle:
                page = handle.read()
            self.assertNotIn("<script>alert(1)</script>", page)
            self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
