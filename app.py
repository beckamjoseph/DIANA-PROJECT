import csv
import io
import json

import streamlit as st

from backend.controllers.scan_controller import run_full_scan, validate_target
from backend.models.database import (
    count_scans,
    get_all_scans,
    get_latest_scan,
    get_scan_by_id,
    initialize_database,
)

try:
    import plotly.express as px
except Exception:
    px = None


st.set_page_config(page_title="SME Cyber Exposure Dashboard", layout="wide")

st.markdown("""
<style>
    .block-container {
        max-width: 1100px;
        padding-top: 1.5rem;
        padding-bottom: 2rem;
    }
    [data-testid="stMetric"] {
        background: white;
        border: 1px solid #e5e7eb;
        padding: 14px;
        border-radius: 8px;
    }
</style>
""", unsafe_allow_html=True)


def risk_label_and_color(score):
    if score >= 80:
        return "Low Risk", "green"
    if score >= 60:
        return "Moderate Risk", "yellow"
    if score >= 40:
        return "High Risk", "red"
    return "Critical Risk", "red"


def show_risk_message(score):
    label, color = risk_label_and_color(score)
    text = f"Risk Score: {score}/100 - {label}"

    if color == "green":
        st.success(text)
    elif color == "yellow":
        st.warning(text)
    else:
        st.error(text)


def get_ports(scan):
    ports = scan.get("open_ports", [])
    if isinstance(ports, str):
        try:
            return json.loads(ports)
        except Exception:
            return []
    return ports


def show_scan_summary(scan):
    st.subheader("Scan Summary")
    st.write(f"Target: **{scan.get('target', 'Unknown')}**")
    st.write(f"Scan date: **{scan.get('scan_date', 'Unknown')}**")
    show_risk_message(scan.get("risk_score", 0))

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Vulnerabilities", scan.get("total_vulnerabilities", 0))
    col2.metric("Critical", scan.get("critical_count", 0))
    col3.metric("High", scan.get("high_count", 0))
    col4.metric("Compliance", f"{scan.get('compliance_score', 0):.0f}%")

    ports = get_ports(scan)
    if ports:
        st.caption("Open ports: " + ", ".join(str(port) for port in ports))


def show_scan_sources(scan):
    nmap_type = scan.get("nmap_scan_type")
    shodan_source = scan.get("shodan_data_source")

    if not nmap_type and not shodan_source:
        return

    with st.expander("Scan source details"):
        if nmap_type:
            st.write("Nmap:", nmap_type)
            st.caption(scan.get("nmap_note", ""))
        if shodan_source:
            st.write("Shodan:", shodan_source)
            st.caption(scan.get("shodan_note", ""))


def show_vulnerability_chart(scan):
    data = {
        "Severity": ["Critical", "High", "Medium", "Low"],
        "Count": [
            scan.get("critical_count", 0),
            scan.get("high_count", 0),
            scan.get("medium_count", 0),
            scan.get("low_count", 0),
        ],
    }

    if px:
        fig = px.bar(
            data,
            x="Severity",
            y="Count",
            color="Severity",
            title="Vulnerability Counts",
            color_discrete_map={
                "Critical": "red",
                "High": "orange",
                "Medium": "gold",
                "Low": "green",
            },
        )
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.bar_chart(dict(zip(data["Severity"], data["Count"])))


def show_risk_trend():
    scans = get_all_scans()
    scans = list(reversed(scans[:10]))

    if not scans:
        st.write("No history yet.")
        return

    data = {
        "Date": [scan.get("scan_date", "") for scan in scans],
        "Risk Score": [scan.get("risk_score", 0) for scan in scans],
    }

    if px:
        fig = px.line(data, x="Date", y="Risk Score", markers=True, title="Historical Risk Trend")
        fig.update_yaxes(range=[0, 100])
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.line_chart(dict(zip(data["Date"], data["Risk Score"])))


def make_compliance_csv(scan):
    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["Target", scan.get("target", "")])
    writer.writerow(["Scan Date", scan.get("scan_date", "")])
    writer.writerow(["Compliance Score", scan.get("compliance_score", 0)])
    writer.writerow([])
    writer.writerow(["NIST Category", "Gap", "Remediation", "Priority"])

    for gap in scan.get("compliance_gaps", []):
        writer.writerow([
            gap.get("nist_category", ""),
            gap.get("gap_description", ""),
            gap.get("remediation", ""),
            gap.get("priority", ""),
        ])

    return output.getvalue()


def make_fixes_from_vulnerabilities(scan):
    fixes = scan.get("top_fixes", [])
    if fixes:
        return fixes

    fixes = []
    for item in scan.get("vulnerabilities", [])[:5]:
        fixes.append({
            "title": item.get("description", "Security issue"),
            "action": item.get("fix_action", "Apply security fix"),
            "cost_naira": item.get("fix_cost_naira", 0),
            "time_hours": item.get("fix_time_hours", 1),
            "urgency": "Fix This Week",
        })
    return fixes


def show_top_fixes(scan):
    st.subheader("Priority Fixes")
    fixes = make_fixes_from_vulnerabilities(scan)

    if not fixes:
        st.write("No urgent fixes found.")
        return

    for number, fix in enumerate(fixes, start=1):
        with st.container(border=True):
            st.write(f"**{number}. {fix.get('title', 'Fix issue')}**")
            st.write("Action:", fix.get("action", "Apply security fix"))
            st.caption(
                f"Urgency: {fix.get('urgency', 'Plan')} | "
                f"Cost: NGN {fix.get('cost_naira', 0):,} | "
                f"Time: {fix.get('time_hours', 1)} hour(s)"
            )


def show_dashboard():
    st.title("SME Cyber Exposure Dashboard")
    st.caption("Latest risk view for the scanned SME target.")

    scan = get_latest_scan()
    if not scan:
        st.info("No scan has been saved yet. Go to Run Scan to start.")
        return

    show_scan_summary(scan)
    st.divider()

    left, right = st.columns([1, 1])
    with left:
        show_vulnerability_chart(scan)
    with right:
        show_top_fixes(scan)

    st.divider()
    tab_assets, tab_vulns, tab_compliance, tab_trend = st.tabs([
        "Assets",
        "Vulnerabilities",
        "Compliance",
        "Trend",
    ])

    with tab_assets:
        st.subheader("Internet-facing Assets")
        assets = scan.get("assets", [])
        if assets:
            st.dataframe(assets, use_container_width=True)
        else:
            st.write("No assets recorded.")

    with tab_vulns:
        st.subheader("Main Vulnerabilities")
        vulnerabilities = scan.get("vulnerabilities", [])
        if vulnerabilities:
            st.dataframe(vulnerabilities, use_container_width=True)
        else:
            st.write("No vulnerabilities recorded.")

    with tab_compliance:
        st.subheader("Compliance Gaps")
        gaps = scan.get("compliance_gaps", [])
        if gaps:
            st.dataframe(gaps, use_container_width=True)
            st.download_button(
                "Download Compliance Report",
                make_compliance_csv(scan),
                file_name="compliance_report.csv",
                mime="text/csv",
            )
        else:
            st.write("No compliance gaps recorded.")

    with tab_trend:
        show_risk_trend()
        st.write("Total scans saved:", count_scans())


def show_run_scan():
    st.title("Run Vulnerability Scan")
    st.caption("Only scan a domain or IP address that you own or have permission to test.")

    with st.container(border=True):
        target = st.text_input("Domain or IP address", placeholder="example.com or 127.0.0.1")
        st.info("For a safe local test, use 127.0.0.1.")

    if st.button("Start Scan", use_container_width=True):
        ok, error = validate_target(target)
        if not ok:
            st.error(error)
            return

        progress = st.progress(0)
        status = st.empty()

        def update_progress(amount, message):
            progress.progress(amount)
            status.write(message)

        with st.spinner("Scanning target..."):
            result = run_full_scan(target.strip(), progress_callback=update_progress)

        st.success("Scan finished and saved to the database.")
        show_scan_summary(result)
        show_scan_sources(result)
        st.divider()
        show_top_fixes(result)


def show_history():
    st.title("Admin / Scan History")
    st.caption("For IT staff and compliance officers.")

    scans = get_all_scans()
    if not scans:
        st.info("No scans found.")
        return

    st.dataframe(scans, use_container_width=True)

    labels = {}
    for scan in scans:
        label = f"{scan['id']} - {scan['target']} - {scan['scan_date']}"
        labels[label] = scan["id"]

    selected = st.selectbox("View full scan", list(labels.keys()))
    scan = get_scan_by_id(labels[selected])

    if not scan:
        st.error("Could not load selected scan.")
        return

    st.divider()
    show_scan_summary(scan)

    tab_fixes, tab_vulns, tab_assets, tab_compliance = st.tabs([
        "Fixes",
        "Vulnerabilities",
        "Assets",
        "Compliance",
    ])

    with tab_fixes:
        show_top_fixes(scan)
    with tab_vulns:
        st.dataframe(scan.get("vulnerabilities", []), use_container_width=True)
    with tab_assets:
        st.dataframe(scan.get("assets", []), use_container_width=True)
        st.subheader("Threat Activity")
        st.dataframe(scan.get("threats", []), use_container_width=True)
    with tab_compliance:
        st.dataframe(scan.get("compliance_gaps", []), use_container_width=True)
        st.download_button(
            "Download Compliance Report",
            make_compliance_csv(scan),
            file_name=f"compliance_report_{scan.get('id')}.csv",
            mime="text/csv",
        )


def show_methodology():
    st.title("Project Methodology")
    st.write("This project uses the Waterfall Methodology.")

    phases = [
        "Analysis - identify SME cyber exposure problems and requirements.",
        "Design - plan the dashboard, database, scan flow and MVC structure.",
        "Implementation - build the Streamlit, Nmap, Shodan and SQLite system.",
        "Testing - test risk scoring, scanning flow and database saving.",
        "Deployment - run or deploy the app with Streamlit.",
        "Maintenance - update fixes, tools and vulnerability checks later.",
    ]

    for phase in phases:
        st.write("-", phase)


def main():
    initialize_database()

    st.sidebar.title("Menu")
    role = st.sidebar.selectbox("User type", ["SME Owner", "IT Administrator", "Compliance Officer"])
    st.sidebar.caption(f"Current user: {role}")

    if role == "SME Owner":
        pages = ["Dashboard", "Run Scan", "Methodology"]
    else:
        pages = ["Dashboard", "Run Scan", "Admin / Scan History", "Methodology"]

    page = st.sidebar.radio("Choose page", pages)

    if page == "Dashboard":
        show_dashboard()
    elif page == "Run Scan":
        show_run_scan()
    elif page == "Admin / Scan History":
        show_history()
    else:
        show_methodology()


if __name__ == "__main__":
    main()
