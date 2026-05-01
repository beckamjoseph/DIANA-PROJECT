from dataclasses import dataclass
from datetime import datetime


@dataclass
class ScanResult:
    target: str
    scan_date: str
    risk_score: int
    risk_label: str
    risk_color: str
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    open_ports: list
    compliance_score: float
    nist_scores: dict
    vulnerabilities: list
    assets: list
    threats: list
    compliance_gaps: list
    top_fixes: list
    scan_duration_seconds: int = 47


class RiskEngine:
    def __init__(self):
        self.start_score = 100

    def calculate_risk_score(self, scan_data):
        # The score starts from 100 and loses points when problems are found.
        score = self.start_score

        nmap_data = scan_data.get("nmap_results", {})
        shodan_data = scan_data.get("shodan_results", {})
        open_ports = nmap_data.get("open_ports", [])

        for item in self._evaluate_ports(open_ports):
            score -= item["points"]

        vulnerabilities = nmap_data.get("vulnerabilities", []) + shodan_data.get("vulnerabilities", [])
        for item in vulnerabilities:
            severity = item.get("severity", "Medium")
            if severity == "Critical":
                score -= 15
            elif severity == "High":
                score -= 10
            elif severity == "Medium":
                score -= 5
            else:
                score -= 2

        # Shodan exposure factors are things like no HTTPS or public cloud bucket.
        exposure_factors = shodan_data.get("exposure_factors", [])
        exposure_points = {
            "no_https": 10,
            "default_login": 12,
            "public_cloud_bucket": 10,
            "outdated_wordpress": 8,
            "weak_mx": 5,
            "no_mfa": 7,
        }
        for factor in exposure_factors:
            score -= exposure_points.get(factor.get("key"), 0)

        compliance_gaps = scan_data.get("compliance_gaps", [])
        score -= min(len(compliance_gaps) * 3, 20)

        score = max(0, min(100, score))
        risk_label, risk_color = self._get_risk_label(score)
        nist_scores = self._compute_nist_scores(compliance_gaps)
        compliance_score = round(sum(nist_scores.values()) / len(nist_scores), 1)

        critical_count = sum(1 for v in vulnerabilities if v.get("severity") == "Critical")
        high_count = sum(1 for v in vulnerabilities if v.get("severity") == "High")
        medium_count = sum(1 for v in vulnerabilities if v.get("severity") == "Medium")
        low_count = sum(1 for v in vulnerabilities if v.get("severity") == "Low")

        return ScanResult(
            target=scan_data.get("target", "unknown"),
            scan_date=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            risk_score=score,
            risk_label=risk_label,
            risk_color=risk_color,
            total_vulnerabilities=len(vulnerabilities),
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            open_ports=open_ports,
            compliance_score=compliance_score,
            nist_scores=nist_scores,
            vulnerabilities=vulnerabilities,
            assets=scan_data.get("assets", []),
            threats=scan_data.get("threats", []),
            compliance_gaps=compliance_gaps,
            top_fixes=self._generate_top_fixes(vulnerabilities, exposure_factors, open_ports),
        )

    def _evaluate_ports(self, open_ports):
        # Some ports are more dangerous when they are open to the internet.
        risky_ports = {
            3389: ("RDP is open", 10),
            23: ("Telnet is open", 8),
            21: ("FTP is open", 6),
            22: ("SSH is open", 4),
            445: ("SMB is open", 5),
            1433: ("MS SQL is open", 5),
            3306: ("MySQL is open", 5),
        }

        results = []
        for port in open_ports:
            if port in risky_ports:
                reason, points = risky_ports[port]
                results.append({"port": port, "reason": reason, "points": points})
        return results

    def _compute_nist_scores(self, compliance_gaps):
        scores = {
            "Identify": 100.0,
            "Protect": 100.0,
            "Detect": 100.0,
            "Respond": 100.0,
            "Recover": 100.0,
        }

        for gap in compliance_gaps:
            category = gap.get("nist_category", "Protect")
            if category in scores:
                scores[category] = max(0.0, scores[category] - 20.0)

        return scores

    def _get_risk_label(self, score):
        if score >= 80:
            return "Low Risk", "#27ae60"
        if score >= 60:
            return "Moderate Risk", "#f39c12"
        if score >= 40:
            return "High Risk", "#e74c3c"
        return "Critical Risk", "#e74c3c"

    def _generate_top_fixes(self, vulnerabilities, exposure_factors, open_ports):
        fixes = []

        sorted_vulns = sorted(vulnerabilities, key=lambda x: x.get("cvss_score", 0), reverse=True)
        for vuln in sorted_vulns:
            urgency = self._get_urgency(vuln.get("severity", "Medium"))
            fixes.append({
                "title": vuln.get("description", "Security issue found"),
                "urgency": urgency,
                "action": vuln.get("fix_action", "Apply the recommended security patch"),
                "cost_naira": vuln.get("fix_cost_naira", 0),
                "time_hours": vuln.get("fix_time_hours", 1),
                "cve": vuln.get("cve_id", "N/A"),
            })

        for factor in exposure_factors:
            fixes.append({
                "title": factor.get("description", "Exposure issue found"),
                "urgency": "Fix This Week",
                "action": factor.get("fix_action", "Reduce the exposure"),
                "cost_naira": factor.get("fix_cost_naira", 0),
                "time_hours": factor.get("fix_time_hours", 1),
                "cve": "N/A",
            })

        return fixes[:5]

    def _get_urgency(self, severity):
        if severity == "Critical":
            return "Fix Today"
        if severity == "High":
            return "Fix This Week"
        if severity == "Low":
            return "Monitor"
        return "Plan for Next Month"
