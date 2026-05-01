import os
import random
import shutil

def load_settings_file(filename):
    if not os.path.exists(filename):
        return

    with open(filename, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


load_settings_file(".env")
load_settings_file(".env.example")


def setting_is_true(name):
    return os.getenv(name, "false").lower() == "true"


def run_nmap_scan(target, scan_type="quick"):
    # Nmap checks open ports and service versions on the target.
    if setting_is_true("USE_REAL_NMAP"):
        return real_nmap_scan(target, scan_type)
    return fake_nmap_scan(target)


def real_nmap_scan(target, scan_type="quick"):
    try:
        import nmap
    except Exception:
        result = fake_nmap_scan(target)
        result["note"] = "python-nmap package was not found, so demo data was used."
        return result

    nmap_paths = [
        shutil.which("nmap") or "nmap",
        r"C:\Program Files\Nmap\nmap.exe",
        r"C:\Program Files (x86)\Nmap\nmap.exe",
    ]

    try:
        scanner = nmap.PortScanner(nmap_search_path=tuple(nmap_paths))
    except Exception as error:
        result = fake_nmap_scan(target)
        result["note"] = f"Nmap could not start, so demo data was used. Reason: {error}"
        return result

    arguments = "-sV -T4 --top-ports 100"
    if scan_type == "full":
        arguments = "-sV -T4 -p-"

    try:
        scanner.scan(hosts=target, arguments=arguments)
    except Exception as error:
        result = fake_nmap_scan(target)
        result["note"] = f"Nmap scan failed, so demo data was used. Reason: {error}"
        return result

    open_ports = []
    services = {}
    vulnerabilities = []

    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in scanner[host][proto]:
                details = scanner[host][proto][port]
                if details.get("state") == "open":
                    service = details.get("name", "unknown")
                    version = details.get("version", "")
                    open_ports.append(port)
                    services[port] = (service + " " + version).strip()

                    vuln = check_port_problem(port)
                    if vuln:
                        vulnerabilities.append(vuln)

    return {
        "target": target,
        "open_ports": sorted(open_ports),
        "services": services,
        "vulnerabilities": vulnerabilities,
        "scan_type": "real",
        "note": "Real Nmap scan was used.",
    }


def check_port_problem(port):
    # This is a small student version of vulnerability matching.
    problems = {
        3389: {
            "cve_id": "CVE-2019-0708",
            "severity": "Critical",
            "cvss_score": 9.8,
            "description": "RDP is exposed to the internet",
            "affected_service": "Remote Desktop",
            "fix_action": "Disable RDP or allow it only through VPN",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        23: {
            "cve_id": "N/A",
            "severity": "Critical",
            "cvss_score": 9.1,
            "description": "Telnet sends passwords in plain text",
            "affected_service": "Telnet",
            "fix_action": "Disable Telnet and use SSH",
            "fix_cost_naira": 0,
            "fix_time_hours": 1,
        },
        21: {
            "cve_id": "N/A",
            "severity": "High",
            "cvss_score": 7.4,
            "description": "FTP can expose usernames and passwords",
            "affected_service": "FTP",
            "fix_action": "Disable FTP and use SFTP",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        3306: {
            "cve_id": "N/A",
            "severity": "High",
            "cvss_score": 7.8,
            "description": "MySQL database is reachable from the internet",
            "affected_service": "MySQL",
            "fix_action": "Block MySQL from public internet using firewall",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        1433: {
            "cve_id": "N/A",
            "severity": "Critical",
            "cvss_score": 8.8,
            "description": "MS SQL Server is exposed",
            "affected_service": "MS SQL Server",
            "fix_action": "Block port 1433 from public access",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        8080: {
            "cve_id": "N/A",
            "severity": "High",
            "cvss_score": 7.5,
            "description": "Admin web service may be exposed on port 8080",
            "affected_service": "Web Admin",
            "fix_action": "Restrict admin panel access",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
    }
    return problems.get(port)


def fake_nmap_scan(target):
    # Demo scan for when Nmap is not installed.
    # It changes each scan so testing the app does not always show the same result.
    demo_random = random.SystemRandom()

    possible_ports = [22, 21, 23, 25, 3306, 3389, 1433, 8080, 8443]
    open_ports = [80, 443]
    for port in possible_ports:
        if demo_random.random() < 0.35:
            open_ports.append(port)

    open_ports = sorted(set(open_ports))

    service_names = {
        80: "Apache HTTP",
        443: "Apache HTTPS",
        22: "OpenSSH",
        21: "FTP",
        23: "Telnet",
        25: "SMTP",
        3306: "MySQL",
        3389: "Remote Desktop",
        1433: "MS SQL Server",
        8080: "Web Admin",
        8443: "HTTPS Admin",
    }

    vulnerabilities = []
    for port in open_ports:
        problem = check_port_problem(port)
        if problem:
            vulnerabilities.append(problem)

    web_problems = [
        {
            "cve_id": "N/A",
            "severity": "High",
            "cvss_score": 7.5,
            "description": "WordPress admin login page is exposed",
            "affected_service": "WordPress",
            "fix_action": "Enable 2FA and limit login attempts",
            "fix_cost_naira": 0,
            "fix_time_hours": 1,
        },
        {
            "cve_id": "N/A",
            "severity": "Medium",
            "cvss_score": 5.8,
            "description": "Old web server version may be running",
            "affected_service": "Web Server",
            "fix_action": "Update the web server software",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        {
            "cve_id": "N/A",
            "severity": "Medium",
            "cvss_score": 5.5,
            "description": "Directory listing may be enabled",
            "affected_service": "Website",
            "fix_action": "Disable directory listing on the web server",
            "fix_cost_naira": 0,
            "fix_time_hours": 1,
        },
    ]

    if demo_random.random() < 0.75:
        vulnerabilities.append(demo_random.choice(web_problems))

    return {
        "target": target,
        "open_ports": open_ports,
        "services": {p: service_names.get(p, "Unknown") for p in open_ports},
        "vulnerabilities": vulnerabilities,
        "scan_type": "simulated",
        "note": "Demo Nmap data was used.",
    }
