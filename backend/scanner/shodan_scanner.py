import os
import random
import socket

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


def run_shodan_scan(target):
    # Shodan shows what the public internet can see about the target.
    if setting_is_true("USE_REAL_SHODAN") and os.getenv("SHODAN_API_KEY"):
        return real_shodan_scan(target)
    return fake_shodan_scan(target)


def real_shodan_scan(target):
    try:
        import shodan
    except Exception:
        result = fake_shodan_scan(target)
        result["note"] = "Shodan package was not installed, so demo data was used."
        return result

    try:
        ip_address = socket.gethostbyname(target)
    except Exception:
        ip_address = target

    try:
        api = shodan.Shodan(os.getenv("SHODAN_API_KEY"))
        host = api.host(ip_address)
    except Exception as error:
        result = fake_shodan_scan(target)
        result["note"] = f"Shodan API lookup failed, so demo data was used. Reason: {error}"
        return result

    assets = []
    vulnerabilities = []

    for item in host.get("data", []):
        port = item.get("port")
        service = item.get("product", "Unknown")
        assets.append({
            "asset_name": f"{target}:{port}",
            "asset_type": classify_service(port),
            "ip_address": ip_address,
            "port": port,
            "service": service,
            "is_exposed": True,
            "exposure_note": "Visible on Shodan",
        })

        for cve_id, cve_data in item.get("vulns", {}).items():
            cvss = cve_data.get("cvss", 5.0)
            vulnerabilities.append({
                "cve_id": cve_id,
                "severity": "High" if cvss >= 7 else "Medium",
                "cvss_score": cvss,
                "description": cve_data.get("summary", "Shodan vulnerability found"),
                "affected_service": service,
                "fix_action": "Apply vendor patch",
                "fix_cost_naira": 0,
                "fix_time_hours": 4,
            })

    return {
        "target": target,
        "ip_address": ip_address,
        "country": host.get("country_name", "Unknown"),
        "isp": host.get("isp", "Unknown"),
        "assets": assets,
        "vulnerabilities": vulnerabilities,
        "exposure_factors": [],
        "threats": [],
        "external_scan_count": len(assets) * 10,
        "data_source": "real_shodan",
        "note": "Real Shodan API data was used.",
    }


def fake_shodan_scan(target):
    # This simulated Shodan data is for testing and presentation without API cost.
    # It changes each time so demo scans are not always identical.
    demo_random = random.SystemRandom()

    ip_address = f"197.{demo_random.randint(200, 255)}.{demo_random.randint(1, 254)}.{demo_random.randint(1, 254)}"

    assets = [
        {
            "asset_name": f"{target} website",
            "asset_type": "Website",
            "ip_address": ip_address,
            "port": 80,
            "service": "Apache/WordPress",
            "is_exposed": True,
            "exposure_note": "Website is visible from the internet",
        }
    ]

    extra_assets = [
        ("Email server", "Email", 25, "Postfix SMTP"),
        ("Database server", "Database", 3306, "MySQL"),
        ("Admin panel", "Website", 8080, "Web Admin"),
        ("Cloud storage", "Cloud Storage", 443, "Public bucket"),
    ]

    for name, asset_type, port, service in demo_random.sample(extra_assets, demo_random.randint(1, 3)):
        assets.append({
            "asset_name": f"{target} {name}",
            "asset_type": asset_type,
            "ip_address": ip_address,
            "port": port,
            "service": service,
            "is_exposed": True,
            "exposure_note": f"{service} can be found from the internet",
        })

    factors = [
        {
            "key": "no_https",
            "description": "Website does not force HTTPS",
            "fix_action": "Install SSL and redirect HTTP to HTTPS",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        {
            "key": "default_login",
            "description": "Default admin login page is exposed",
            "fix_action": "Change login URL and enable 2FA",
            "fix_cost_naira": 0,
            "fix_time_hours": 1,
        },
        {
            "key": "weak_mx",
            "description": "Email DNS records look weak",
            "fix_action": "Add SPF, DKIM and DMARC records",
            "fix_cost_naira": 0,
            "fix_time_hours": 2,
        },
        {
            "key": "no_mfa",
            "description": "MFA is not confirmed on admin accounts",
            "fix_action": "Enable MFA on admin accounts",
            "fix_cost_naira": 0,
            "fix_time_hours": 1,
        },
    ]

    threats = []
    countries = ["Russia", "China", "USA", "Brazil", "Germany"]
    for country in demo_random.sample(countries, demo_random.randint(2, 4)):
        count = demo_random.randint(5, 100)
        threats.append({
            "threat_type": "Internet scan",
            "source_country": country,
            "count": count,
            "description": f"{count} scan events seen from {country}",
            "severity": "High" if count > 60 else "Medium",
        })

    return {
        "target": target,
        "ip_address": ip_address,
        "country": "Nigeria",
        "isp": demo_random.choice(["MTN Nigeria", "Airtel Nigeria", "Glo", "IPNX"]),
        "assets": assets,
        "vulnerabilities": [],
        "exposure_factors": demo_random.sample(factors, demo_random.randint(1, 3)),
        "threats": threats,
        "external_scan_count": sum(t["count"] for t in threats),
        "data_source": "simulated",
        "note": "Demo Shodan data was used.",
    }


def classify_service(port):
    if port in [80, 443, 8080, 8443]:
        return "Website"
    if port in [25, 110, 143]:
        return "Email"
    if port in [3306, 1433]:
        return "Database"
    return "Server"
