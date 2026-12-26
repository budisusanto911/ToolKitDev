import io
import plistlib
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from engine.ios_release import FAIL, PASS, REVIEW, UNKNOWN, effective_global, inspect_release
from engine.ios_codesign import profile_allows


class ReleaseChecks(unittest.TestCase):
    def audit(self, aasa=None, signed=None):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as z:
            app = "Payload/Test.app/"
            z.writestr(app + "Info.plist", plistlib.dumps({
                "NSCameraUsageDescription": "",
                "CFBundleURLTypes": [{"CFBundleURLSchemes": ["login"]}],
                "NSAppTransportSecurity": {"NSExceptionDomains": {
                    "legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}}}))
            z.writestr(app + "PlugIns/Share.appex/Info.plist", plistlib.dumps({"NSMicrophoneUsageDescription": "Rekam pesan"}))
            z.writestr(app + "Frameworks/Kit.framework/Info.plist", b"invalid")
        with zipfile.ZipFile(stream) as z, patch("engine.ios_release.signing", return_value=signed or {}):
            return inspect_release(z, app, "release", aasa)

    def test_target_attribution(self):
        audit = self.audit()
        self.assertEqual(len(audit["targets"]), 3)
        checks = {(r["id"], Path(r["target"]).name): r["status"] for r in audit["checks"]}
        self.assertEqual(checks["IOS-PERMISSION", "Test.app"], FAIL)
        self.assertEqual(checks["IOS-PERMISSION", "Share.appex"], PASS)
        self.assertEqual(checks["IOS-INFO-PLIST", "Kit.framework"], UNKNOWN)
        self.assertEqual(checks["IOS-URL-SCHEME", "Test.app"], REVIEW)
        self.assertEqual(checks["IOS-ATS-DOMAIN", "Test.app"], FAIL)

    def test_reviewed_scheme_appears_in_findings_without_score_penalty(self):
        from engine.ipa_analyzer import IpaAnalyzer
        with tempfile.TemporaryDirectory() as tmp:
            results = {}
            for scheme in ("login", "exampleapp"):
                archive = Path(tmp) / f"{scheme}.zip"
                with zipfile.ZipFile(archive, "w") as z:
                    z.writestr("Payload/Test.app/Info.plist", plistlib.dumps({
                        "CFBundleIdentifier": "com.example.test",
                        "CFBundleName": "Test",
                        "CFBundleURLTypes": [{"CFBundleURLSchemes": [scheme]}],
                    }))
                results[scheme] = IpaAnalyzer(str(archive)).analyze()
        findings = [f for f in results["login"]["findings"] if f["id"] == "IOS-URL-SCHEME"]
        self.assertEqual(len(findings), 1)
        self.assertEqual((findings[0]["status"], findings[0]["severity"]), (REVIEW, "INFO"))
        self.assertIn("validasi host, path", findings[0]["remediation"])
        self.assertFalse(any(f["id"] == "IOS-URL-SCHEME" for f in results["exampleapp"]["findings"]))
        self.assertEqual(results["login"]["security_score"], results["exampleapp"]["security_score"])

    def test_local_aasa(self):
        claims = {"application-identifier": "TEAM.app", "com.apple.developer.associated-domains": ["applinks:example.com"]}
        for aasa, expected in [(None, UNKNOWN), ({"applinks": {"details": [{"appIDs": ["TEAM.app"]}]}}, PASS),
                               ({"applinks": {"details": []}}, FAIL)]:
            checks = self.audit(aasa, claims)["checks"]
            self.assertEqual(next(r["status"] for r in checks if r["id"] == "IOS-UNIVERSAL-LINK"), expected)

    def test_scoped_ats(self):
        info = {"MinimumOSVersion": "16.0", "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}
        self.assertTrue(effective_global(info))
        info["NSAppTransportSecurity"]["NSAllowsLocalNetworking"] = False
        self.assertFalse(effective_global(info))

    def test_unavailable_verifier(self):
        from engine.ios_release import signing
        rows = []
        self.assertEqual(signing(None, "release", lambda *row: rows.append(row), "unknown"), {})
        self.assertEqual(rows[0][1], UNKNOWN)

    def test_full_profile_claim_comparison(self):
        allowed = {"application-identifier": "TEAM.*", "get-task-allow": False}
        self.assertIsNone(profile_allows({"application-identifier": "TEAM.example", "get-task-allow": False}, allowed))
        self.assertEqual(profile_allows({"application-identifier": "OTHER.example"}, allowed), "application-identifier")
        self.assertEqual(profile_allows({"new-capability": True}, allowed), "new-capability")

    def test_ats_tls_and_subdomains(self):
        from engine.ios_release import audit_domain
        rows = []
        audit_domain("legacy.example.com", {"NSExceptionMinimumTLSVersion": "TLSv1.0", "NSIncludesSubdomains": True}, lambda *row: rows.append(row))
        self.assertEqual(rows[0][1], FAIL)
        self.assertIn("subdomain=True", rows[0][2])
        rows.clear()
        audit_domain("example.com", {"NSExceptionRequiresForwardSecrecy": False}, lambda *row: rows.append(row))
        self.assertEqual(rows[0][1], FAIL)

    def test_two_aasa_domains(self):
        claims = {"application-identifier": "TEAM.app", "com.apple.developer.associated-domains": [
            "applinks:one.example", "applinks:two.example"]}
        first = {"applinks": {"details": [{"appIDs": ["TEAM.app"]}]}}
        second = {"applinks": {"details": [{"appIDs": ["OTHER.app"]}]}}
        checks = self.audit({"one.example": first, "two.example": second}, claims)["checks"]
        statuses = [r["status"] for r in checks if r["id"] == "IOS-UNIVERSAL-LINK" and r["target"] == "Payload/Test.app"]
        self.assertEqual(statuses, [PASS, FAIL])

    def test_signed_profile_claims(self):
        from engine.ios_codesign import signing
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "Test.app"
            app.mkdir()
            (app / "embedded.mobileprovision").write_bytes(b"fixture")
            claims = plistlib.dumps({"application-identifier": "TEAM.com.example.app", "get-task-allow": True})
            allowed = plistlib.dumps({"Entitlements": {"application-identifier": "TEAM.*", "get-task-allow": False}})
            responses = [
                subprocess.CompletedProcess([], 0, b"", b""),
                subprocess.CompletedProcess([], 0, claims, b""),
                subprocess.CompletedProcess([], 0, allowed, b""),
            ]
            rows = []
            with patch("engine.ios_codesign.subprocess.run", side_effect=responses):
                signing(app, "release", lambda *row: rows.append(row), "unknown")
            self.assertIn(("PROFILE", FAIL), [(r[0], r[1]) for r in rows])
            self.assertIn(("DEBUG", FAIL), [(r[0], r[1]) for r in rows])
