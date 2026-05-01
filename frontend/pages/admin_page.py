import streamlit as st

from backend.models.database import get_all_scans, get_scan_by_id


def show():
    st.title("Scan History")
    scans = get_all_scans()

    if not scans:
        st.info("No scans saved yet.")
        return

    st.dataframe(scans, use_container_width=True)

    selected_id = st.selectbox("Choose scan ID", [scan["id"] for scan in scans])
    scan = get_scan_by_id(selected_id)

    if scan:
        st.write("Full scan data")
        st.json(scan)
