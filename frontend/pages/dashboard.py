import json

import streamlit as st

from backend.models.database import count_scans, get_latest_scan


def show():
    st.title("Dashboard")
    scan = get_latest_scan()

    if not scan:
        st.info("No scan yet. Run a scan first.")
        return

    st.write("Latest target:", scan.get("target"))
    st.write("Risk score:", f"{scan.get('risk_score', 0)}/100")
    st.write("Compliance score:", f"{scan.get('compliance_score', 0):.0f}%")
    st.write("Total scans:", count_scans())

    ports = scan.get("open_ports", "[]")
    if isinstance(ports, str):
        ports = json.loads(ports)
    st.write("Open ports:", ports)

    st.write("Vulnerabilities")
    st.dataframe(scan.get("vulnerabilities", []), use_container_width=True)

    st.write("Assets")
    st.dataframe(scan.get("assets", []), use_container_width=True)
