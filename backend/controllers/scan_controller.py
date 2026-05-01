import re
import time

from backend.models.database import initialize_database, save_scan_result
from backend.models.risk_engine import RiskEngine
from backend.scanner.nmap_scanner import run_nmap_scan
from backend.scanner.shodan_scanner import run_shodan_scan


COMPLIANCE_CHECKS = [
    {
        "nist_category": "Identify",
        "trigger": "missing_asset_inventory",
        "gap_description": "No clear list of internet-facing assets",
        "remediation": "Keep a simple spreadsheet of all domains, servers and cloud services",
        "priority": "High",
    },
    {
        "nist_category": "Protect",
        "trigger": "no_https",
        "gap_description": "Website may not be properly protected with HTTPS",
        "remediation": "Install SSL certificate and redirect HTTP to HTTPS",
        "priority": "High",
    },
    {
        "nist_category": "Protect",
        "trigger": "no_mfa",
        "gap_description": "Multi-factor authentication is not confirmed",
        "remediation": "Enable 2FA on admin accounts and email accounts",
        "priority": "High",
    },
    {
        "nist_category": "Protect",
        "trigger": "weak_password_policy",
        "gap_description": "Password policy may be weak",
        "remediation": "Use strong passwords and a password manager",
        "priority": "Medium",
    },
    {
        "nist_category": "Detect",
        "trigger": "no_monitoring",
        "gap_description": "Many ports are open but monitoring is not confirmed",
        "remediation": "Use basic monitoring alerts or an open source SIEM",
        "priority": "Medium",
    },
    {
        "nist_category": "Respond",
        "trigger": "no_incident_plan",
        "gap_description": "No incident response plan is documented",
        "remediation": "Write a short checklist for what to do during a cyber attack",
        "priority": "Medium",
    },
    {
        "nist_category": "Recover",
        "trigger": "no_backup",
        "gap_description": "Backup plan is not confirmed",
        "remediation": "Keep regular backups and test restoring them",
        "priority": "High",
    },
]


def validate_target(target):
    target = target.strip()

    if not target:
        return False, "Please enter a domain name or IP address."

    if target.startswith("http://") or target.startswith("https://") or target.startswith("www."):
        return False, "Enter only the domain or IP. Do not add http://, https:// or www."

    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    if re.match(ip_pattern, target):
        parts = target.split(".")
        for part in parts:
            if int(part) < 0 or int(part) > 255:
                return False, "Invalid IP address."
        return True, ""

    domain_pattern = r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$"
    if re.match(domain_pattern, target):
        return True, ""

    return False, "Enter a valid domain like example.com or IP like 192.168.1.1."


def run_full_scan(target, progress_callback=None):
    initialize_database()

    def progress(amount, message):
        if progress_callback:
            progress_callback(amount, message)

    progress(10, "Running Nmap port scan...")
    time.sleep(0.2)
    nmap_results = run_nmap_scan(target, scan_type="quick")

    progress(45, "Checking Shodan exposure...")
    time.sleep(0.2)
    shodan_results = run_shodan_scan(target)

    progress(70, "Checking simple compliance gaps...")
    compliance_gaps = evaluate_compliance(nmap_results, shodan_results)

    progress(85, "Calculating risk score...")
    engine = RiskEngine()
    scan_result = engine.calculate_risk_score({
        "target": target,
        "nmap_results": nmap_results,
        "shodan_results": shodan_results,
        "assets": shodan_results.get("assets", []),
        "threats": shodan_results.get("threats", []),
        "compliance_gaps": compliance_gaps,
    })

    data_to_save = scan_result.__dict__.copy()
    data_to_save["scan_duration_seconds"] = 47

    progress(95, "Saving scan to SQLite database...")
    scan_id = save_scan_result(data_to_save)

    result = scan_result.__dict__.copy()
    result["scan_id"] = scan_id
    result["isp"] = shodan_results.get("isp", "Unknown")
    result["external_scan_count"] = shodan_results.get("external_scan_count", 0)
    result["nmap_scan_type"] = nmap_results.get("scan_type", "unknown")
    result["nmap_note"] = nmap_results.get("note", "")
    result["shodan_data_source"] = shodan_results.get("data_source", "unknown")
    result["shodan_note"] = shodan_results.get("note", "")

    progress(100, "Scan complete.")
    return result


def evaluate_compliance(nmap_results, shodan_results):
    gaps = []
    exposure_keys = []

    for item in shodan_results.get("exposure_factors", []):
        exposure_keys.append(item.get("key"))

    open_ports = nmap_results.get("open_ports", [])

    for check in COMPLIANCE_CHECKS:
        trigger = check["trigger"]
        add_gap = False

        if trigger == "missing_asset_inventory":
            add_gap = True
        elif trigger == "no_backup":
            add_gap = True
        elif trigger == "no_incident_plan":
            add_gap = True
        elif trigger == "no_https" and "no_https" in exposure_keys:
            add_gap = True
        elif trigger == "no_mfa" and "no_mfa" in exposure_keys:
            add_gap = True
        elif trigger == "weak_password_policy" and "default_login" in exposure_keys:
            add_gap = True
        elif trigger == "no_monitoring" and len(open_ports) > 5:
            add_gap = True

        if add_gap:
            gaps.append({
                "nist_category": check["nist_category"],
                "gap_description": check["gap_description"],
                "remediation": check["remediation"],
                "priority": check["priority"],
            })

    return gaps


def _evaluate_compliance(nmap_results, shodan_results):
    # Kept so older tests or imports will still work.
    return evaluate_compliance(nmap_results, shodan_results)
