"""
test_risk_engine.py - Unit Tests for Risk Scoring Engine
Author: Adeka Ene Diana | BHU/22/04/09/0019
Description: Unit tests for the core risk engine module.
             Tests risk score calculation, severity labelling, NIST scoring,
             and top fix generation as required by the Waterfall testing phase.

Run with: python -m pytest tests/ -v
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import unittest
from backend.models.risk_engine import RiskEngine


class TestRiskEngine(unittest.TestCase):
    """Test suite for the RiskEngine class."""

    def setUp(self):
        """Initialise a fresh RiskEngine instance before each test."""
        self.engine = RiskEngine()

    # ── Score Calculation Tests ──────────────────────────────────────

    def test_perfect_score_no_issues(self):
        """A scan with zero vulnerabilities and no exposure should score 100."""
        scan_data = {
            "target": "clean-business.com.ng",
            "nmap_results":   {"open_ports": [80, 443], "vulnerabilities": []},
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        result = self.engine.calculate_risk_score(scan_data)
        # With only safe ports (80, 443) and no vulns, score should be high
        self.assertGreater(result.risk_score, 70)

    def test_rdp_open_reduces_score(self):
        """Opening RDP (port 3389) should deduct 10 points from the score."""
        no_rdp = {
            "target": "test.com.ng",
            "nmap_results":   {"open_ports": [80, 443], "vulnerabilities": []},
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        with_rdp = {
            "target": "test.com.ng",
            "nmap_results":   {"open_ports": [80, 443, 3389], "vulnerabilities": []},
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        score_clean = self.engine.calculate_risk_score(no_rdp).risk_score
        score_rdp   = self.engine.calculate_risk_score(with_rdp).risk_score
        self.assertLess(score_rdp, score_clean)
        self.assertEqual(score_clean - score_rdp, 10)

    def test_critical_vulnerability_deducts_15(self):
        """A Critical CVSS 9.8 vulnerability should deduct 15 points."""
        no_vuln = {
            "target": "test.com.ng",
            "nmap_results":   {"open_ports": [80, 443], "vulnerabilities": []},
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        with_critical = {
            "target": "test.com.ng",
            "nmap_results": {
                "open_ports": [80, 443],
                "vulnerabilities": [{
                    "cve_id": "CVE-2019-0708",
                    "severity": "Critical",
                    "cvss_score": 9.8,
                    "description": "BlueKeep RCE",
                    "affected_service": "RDP",
                    "fix_action": "Patch now",
                    "fix_cost_naira": 0,
                    "fix_time_hours": 2
                }]
            },
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        base_score     = self.engine.calculate_risk_score(no_vuln).risk_score
        critical_score = self.engine.calculate_risk_score(with_critical).risk_score
        self.assertEqual(base_score - critical_score, 15)

    def test_score_never_goes_below_zero(self):
        """Risk score should always be >= 0 even with many vulnerabilities."""
        many_vulns = [
            {
                "cve_id": f"CVE-2024-{i:04d}",
                "severity": "Critical",
                "cvss_score": 9.8,
                "description": f"Critical vulnerability {i}",
                "affected_service": "Test Service",
                "fix_action": "Fix immediately",
                "fix_cost_naira": 0,
                "fix_time_hours": 1
            }
            for i in range(20)
        ]
        scan_data = {
            "target": "worst-case.com.ng",
            "nmap_results":   {"open_ports": [21, 22, 23, 3389, 1433], "vulnerabilities": many_vulns},
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        result = self.engine.calculate_risk_score(scan_data)
        self.assertGreaterEqual(result.risk_score, 0)

    def test_score_never_exceeds_100(self):
        """Risk score should always be <= 100."""
        scan_data = {
            "target": "clean.com.ng",
            "nmap_results":   {"open_ports": [], "vulnerabilities": []},
            "shodan_results":  {"exposure_factors": [], "vulnerabilities": []},
            "compliance_gaps": [],
            "assets": [],
            "threats": []
        }
        result = self.engine.calculate_risk_score(scan_data)
        self.assertLessEqual(result.risk_score, 100)

    # ── Risk Label Tests ─────────────────────────────────────────────

    def test_risk_label_low(self):
        """Score 85 should return 'Low Risk' and green color."""
        label, color = self.engine._get_risk_label(85)
        self.assertEqual(label, "Low Risk")
        self.assertEqual(color, "#27ae60")

    def test_risk_label_moderate(self):
        """Score 65 should return 'Moderate Risk'."""
        label, color = self.engine._get_risk_label(65)
        self.assertEqual(label, "Moderate Risk")

    def test_risk_label_high(self):
        """Score 45 should return 'High Risk'."""
        label, color = self.engine._get_risk_label(45)
        self.assertEqual(label, "High Risk")

    def test_risk_label_critical(self):
        """Score 25 should return 'Critical Risk'."""
        label, color = self.engine._get_risk_label(25)
        self.assertEqual(label, "Critical Risk")

    # ── NIST Compliance Tests ────────────────────────────────────────

    def test_nist_starts_at_100_percent(self):
        """With no compliance gaps, all NIST categories should be 100%."""
        scores = self.engine._compute_nist_scores([])
        for category, score in scores.items():
            self.assertEqual(score, 100.0, f"{category} should be 100% with no gaps")

    def test_nist_deducts_per_gap(self):
        """Each compliance gap should deduct 20% from its NIST category."""
        gaps = [
            {"nist_category": "Protect", "gap_description": "No HTTPS", "remediation": "Add SSL"},
        ]
        scores = self.engine._compute_nist_scores(gaps)
        self.assertEqual(scores["Protect"], 80.0)
        self.assertEqual(scores["Identify"], 100.0)  # Unaffected

    def test_nist_score_never_below_zero(self):
        """NIST category score should not go below 0%."""
        gaps = [{"nist_category": "Protect", "gap_description": f"Gap {i}", "remediation": "Fix"} for i in range(10)]
        scores = self.engine._compute_nist_scores(gaps)
        self.assertGreaterEqual(scores["Protect"], 0.0)

    def test_all_nist_categories_present(self):
        """All 5 NIST CSF categories should always be present in the output."""
        scores = self.engine._compute_nist_scores([])
        expected = {"Identify", "Protect", "Detect", "Respond", "Recover"}
        self.assertEqual(set(scores.keys()), expected)

    # ── Port Evaluation Tests ─────────────────────────────────────────

    def test_telnet_port_deducts_8(self):
        """Port 23 (Telnet) should deduct 8 points."""
        deductions = self.engine._evaluate_ports([23])
        total_deducted = sum(d["points"] for d in deductions)
        self.assertEqual(total_deducted, 8)

    def test_safe_ports_no_deduction(self):
        """Ports 80 (HTTP) and 443 (HTTPS) should not deduct any points."""
        deductions = self.engine._evaluate_ports([80, 443])
        self.assertEqual(deductions, [])

    def test_multiple_risky_ports(self):
        """Multiple risky ports should each deduct separately."""
        deductions = self.engine._evaluate_ports([3389, 23, 21])  # RDP, Telnet, FTP
        self.assertEqual(len(deductions), 3)

    # ── Top Fix Generation Tests ──────────────────────────────────────

    def test_top_fixes_max_five(self):
        """generate_top_fixes should return at most 5 fixes."""
        many_vulns = [
            {
                "cve_id": f"CVE-2024-{i:04d}",
                "severity": "High",
                "cvss_score": 7.0 + (i * 0.1),
                "description": f"Vulnerability {i}",
                "affected_service": "Service",
                "fix_action": "Patch it",
                "fix_cost_naira": 0,
                "fix_time_hours": 2
            }
            for i in range(10)
        ]
        fixes = self.engine._generate_top_fixes(many_vulns, [], [])
        self.assertLessEqual(len(fixes), 5)

    def test_critical_urgency_label(self):
        """A Critical severity should map to 'Fix Today' urgency."""
        urgency = self.engine._get_urgency("Critical")
        self.assertEqual(urgency, "Fix Today")

    def test_low_urgency_label(self):
        """A Low severity should map to 'Monitor' urgency."""
        urgency = self.engine._get_urgency("Low")
        self.assertEqual(urgency, "Monitor")

    # ── Full Integration Test ─────────────────────────────────────────

    def test_full_scan_result_structure(self):
        """Full scan result should contain all required fields."""
        scan_data = {
            "target": "integration-test.com.ng",
            "nmap_results": {
                "open_ports": [80, 443, 3389],
                "vulnerabilities": [{
                    "cve_id": "CVE-2019-0708",
                    "severity": "Critical",
                    "cvss_score": 9.8,
                    "description": "BlueKeep",
                    "affected_service": "RDP",
                    "fix_action": "Patch",
                    "fix_cost_naira": 0,
                    "fix_time_hours": 2
                }]
            },
            "shodan_results": {
                "exposure_factors": [{
                    "key": "no_https",
                    "description": "No HTTPS",
                    "fix_action": "Add SSL cert"
                }],
                "vulnerabilities": []
            },
            "compliance_gaps": [{
                "nist_category": "Protect",
                "gap_description": "No MFA",
                "remediation": "Enable 2FA",
                "priority": "High"
            }],
            "assets": [],
            "threats": []
        }

        result = self.engine.calculate_risk_score(scan_data)

        # Check all required fields are present
        self.assertIsNotNone(result.target)
        self.assertIsNotNone(result.scan_date)
        self.assertIsNotNone(result.risk_score)
        self.assertIsNotNone(result.risk_label)
        self.assertIsNotNone(result.risk_color)
        self.assertIsNotNone(result.compliance_score)
        self.assertIsInstance(result.nist_scores, dict)
        self.assertIsInstance(result.vulnerabilities, list)
        self.assertIsInstance(result.top_fixes, list)
        self.assertIsInstance(result.open_ports, list)

        # Score and compliance should be within valid range
        self.assertGreaterEqual(result.risk_score, 0)
        self.assertLessEqual(result.risk_score, 100)
        self.assertGreaterEqual(result.compliance_score, 0)
        self.assertLessEqual(result.compliance_score, 100)


class TestScannerSimulation(unittest.TestCase):
    """Test suite for the Nmap and Shodan simulation modules."""

    def test_nmap_returns_open_ports_list(self):
        """Nmap scan should return an open_ports list in real or demo mode."""
        from backend.scanner.nmap_scanner import run_nmap_scan
        result = run_nmap_scan("test-business.com.ng")
        self.assertIn("open_ports", result)
        self.assertIsInstance(result.get("open_ports", []), list)

    def test_nmap_simulated_has_required_fields(self):
        """Simulated Nmap scan should return the main fields used by the app."""
        from backend.scanner.nmap_scanner import run_nmap_scan
        result = run_nmap_scan("my-shop.com.ng")
        self.assertIn("open_ports", result)
        self.assertIn("services", result)
        self.assertIn("vulnerabilities", result)

    def test_shodan_simulated_returns_assets(self):
        """Simulated Shodan scan should return at least one asset."""
        from backend.scanner.shodan_scanner import run_shodan_scan
        result = run_shodan_scan("test-business.com.ng")
        self.assertGreater(len(result.get("assets", [])), 0)

    def test_shodan_returns_threats(self):
        """Simulated Shodan scan should return threat activity."""
        from backend.scanner.shodan_scanner import run_shodan_scan
        result = run_shodan_scan("test-business.com.ng")
        self.assertGreater(len(result.get("threats", [])), 0)


class TestInputValidation(unittest.TestCase):
    """Test suite for target input validation."""

    def test_valid_domain(self):
        """Standard .com.ng domain should be valid."""
        from backend.controllers.scan_controller import validate_target
        is_valid, _ = validate_target("mybusiness.com.ng")
        self.assertTrue(is_valid)

    def test_valid_ip_address(self):
        """Valid Nigerian IP address should pass validation."""
        from backend.controllers.scan_controller import validate_target
        is_valid, _ = validate_target("197.210.54.12")
        self.assertTrue(is_valid)

    def test_empty_input(self):
        """Empty string should fail validation."""
        from backend.controllers.scan_controller import validate_target
        is_valid, error = validate_target("")
        self.assertFalse(is_valid)
        self.assertTrue(len(error) > 0)

    def test_http_prefix_rejected(self):
        """Domain with http:// prefix should fail with helpful message."""
        from backend.controllers.scan_controller import validate_target
        is_valid, error = validate_target("http://mybusiness.com.ng")
        self.assertFalse(is_valid)

    def test_invalid_ip_rejected(self):
        """IP with out-of-range octet should fail."""
        from backend.controllers.scan_controller import validate_target
        is_valid, _ = validate_target("300.168.1.1")
        self.assertFalse(is_valid)

    def test_whitespace_trimmed(self):
        """Leading/trailing whitespace should be trimmed before validation."""
        from backend.controllers.scan_controller import validate_target
        is_valid, _ = validate_target("  mybusiness.com.ng  ")
        self.assertTrue(is_valid)


if __name__ == "__main__":
    print("=" * 60)
    print("SME Cyber Exposure Dashboard — Unit Tests")
    print("Author: Adeka Ene Diana | BHU/22/04/09/0019")
    print("=" * 60)
    unittest.main(verbosity=2)
