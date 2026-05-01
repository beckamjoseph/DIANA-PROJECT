import json
import os
import sqlite3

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


DEFAULT_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "cyber_dashboard.db")
DB_PATH = os.getenv("DB_PATH", DEFAULT_DB_PATH)


def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    connection = sqlite3.connect(DB_PATH, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    # SQLite stores the scan history locally in data/cyber_dashboard.db.
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            scan_date TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            total_vulnerabilities INTEGER DEFAULT 0,
            critical_count INTEGER DEFAULT 0,
            high_count INTEGER DEFAULT 0,
            medium_count INTEGER DEFAULT 0,
            low_count INTEGER DEFAULT 0,
            open_ports TEXT,
            compliance_score REAL DEFAULT 0,
            scan_duration_seconds INTEGER DEFAULT 47
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            cve_id TEXT,
            severity TEXT,
            cvss_score REAL,
            description TEXT,
            affected_service TEXT,
            fix_action TEXT,
            fix_cost_naira INTEGER,
            fix_time_hours INTEGER,
            status TEXT DEFAULT 'Open'
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            asset_name TEXT,
            asset_type TEXT,
            ip_address TEXT,
            port INTEGER,
            service TEXT,
            is_exposed INTEGER,
            exposure_note TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            threat_type TEXT,
            source_country TEXT,
            count INTEGER,
            description TEXT,
            severity TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS compliance_gaps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id INTEGER NOT NULL,
            nist_category TEXT,
            gap_description TEXT,
            remediation TEXT,
            priority TEXT
        )
    """)

    conn.commit()
    conn.close()


def save_scan_result(scan_data):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("""
        INSERT INTO scans (
            target, scan_date, risk_score, total_vulnerabilities,
            critical_count, high_count, medium_count, low_count,
            open_ports, compliance_score, scan_duration_seconds
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        scan_data.get("target"),
        scan_data.get("scan_date"),
        scan_data.get("risk_score", 0),
        scan_data.get("total_vulnerabilities", 0),
        scan_data.get("critical_count", 0),
        scan_data.get("high_count", 0),
        scan_data.get("medium_count", 0),
        scan_data.get("low_count", 0),
        json.dumps(scan_data.get("open_ports", [])),
        scan_data.get("compliance_score", 0),
        scan_data.get("scan_duration_seconds", 47),
    ))

    scan_id = cur.lastrowid

    for vuln in scan_data.get("vulnerabilities", []):
        cur.execute("""
            INSERT INTO vulnerabilities (
                scan_id, cve_id, severity, cvss_score, description,
                affected_service, fix_action, fix_cost_naira, fix_time_hours
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            vuln.get("cve_id"),
            vuln.get("severity"),
            vuln.get("cvss_score"),
            vuln.get("description"),
            vuln.get("affected_service"),
            vuln.get("fix_action"),
            vuln.get("fix_cost_naira", 0),
            vuln.get("fix_time_hours", 1),
        ))

    for asset in scan_data.get("assets", []):
        cur.execute("""
            INSERT INTO assets (
                scan_id, asset_name, asset_type, ip_address,
                port, service, is_exposed, exposure_note
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            asset.get("asset_name"),
            asset.get("asset_type"),
            asset.get("ip_address"),
            asset.get("port"),
            asset.get("service"),
            1 if asset.get("is_exposed", True) else 0,
            asset.get("exposure_note"),
        ))

    for threat in scan_data.get("threats", []):
        cur.execute("""
            INSERT INTO threats (
                scan_id, threat_type, source_country, count, description, severity
            ) VALUES (?, ?, ?, ?, ?, ?)
        """, (
            scan_id,
            threat.get("threat_type"),
            threat.get("source_country"),
            threat.get("count", 0),
            threat.get("description"),
            threat.get("severity"),
        ))

    for gap in scan_data.get("compliance_gaps", []):
        cur.execute("""
            INSERT INTO compliance_gaps (
                scan_id, nist_category, gap_description, remediation, priority
            ) VALUES (?, ?, ?, ?, ?)
        """, (
            scan_id,
            gap.get("nist_category"),
            gap.get("gap_description"),
            gap.get("remediation"),
            gap.get("priority"),
        ))

    conn.commit()
    conn.close()
    return scan_id


def rows_to_dicts(rows):
    return [dict(row) for row in rows]


def get_all_scans():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM scans ORDER BY id DESC")
    rows = rows_to_dicts(cur.fetchall())
    conn.close()
    return rows


def get_scan_by_id(scan_id):
    conn = get_connection()
    cur = conn.cursor()

    cur.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
    scan = cur.fetchone()
    if not scan:
        conn.close()
        return None

    data = dict(scan)

    cur.execute("SELECT * FROM vulnerabilities WHERE scan_id = ?", (scan_id,))
    data["vulnerabilities"] = rows_to_dicts(cur.fetchall())

    cur.execute("SELECT * FROM assets WHERE scan_id = ?", (scan_id,))
    data["assets"] = rows_to_dicts(cur.fetchall())

    cur.execute("SELECT * FROM threats WHERE scan_id = ?", (scan_id,))
    data["threats"] = rows_to_dicts(cur.fetchall())

    cur.execute("SELECT * FROM compliance_gaps WHERE scan_id = ?", (scan_id,))
    data["compliance_gaps"] = rows_to_dicts(cur.fetchall())

    conn.close()
    return data


def get_latest_scan():
    scans = get_all_scans()
    if not scans:
        return None
    return get_scan_by_id(scans[0]["id"])


def get_risk_score_history(limit=10):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("""
        SELECT target, scan_date, risk_score, compliance_score
        FROM scans
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    rows = rows_to_dicts(cur.fetchall())
    conn.close()
    return list(reversed(rows))


def get_vulnerability_stats():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT severity, COUNT(*) as count FROM vulnerabilities GROUP BY severity")
    rows = cur.fetchall()
    conn.close()
    return {row["severity"]: row["count"] for row in rows}


def count_scans():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as total FROM scans")
    total = cur.fetchone()["total"]
    conn.close()
    return total
