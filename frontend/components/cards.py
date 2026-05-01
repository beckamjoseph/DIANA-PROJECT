import streamlit as st


def section_header(title, subtitle=""):
    st.write("### " + title)
    if subtitle:
        st.write(subtitle)


def info_banner(message, color="#3498db"):
    st.info(message)


def metric_card(title, value, subtitle="", color="#3498db", icon=""):
    st.write(title, value)
    if subtitle:
        st.write(subtitle)


def vulnerability_card(vuln, index=0):
    st.write(vuln.get("severity", "Medium"), "-", vuln.get("description", "No description"))
    st.write("Fix:", vuln.get("fix_action", "Apply patch"))


def fix_recommendation_card(fix, rank=1):
    st.write(rank, fix.get("title", "Fix issue"))
    st.write("Action:", fix.get("action", "Apply fix"))


def asset_card(asset):
    st.write(asset.get("asset_name", "Asset"), asset.get("service", "Unknown service"))


def compliance_gap_card(gap, index=0):
    st.write(gap.get("nist_category", "Protect"), "-", gap.get("gap_description", "Gap"))
    st.write("Fix:", gap.get("remediation", "Fix this gap"))
