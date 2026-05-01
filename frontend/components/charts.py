import streamlit as st


def risk_score_gauge(score, risk_label="", risk_color=""):
    st.write("Risk score:", score, risk_label)


def vulnerability_bar_chart(critical=0, high=0, medium=0, low=0):
    st.bar_chart({
        "Critical": critical,
        "High": high,
        "Medium": medium,
        "Low": low,
    })


def nist_compliance_radar(nist_scores):
    st.bar_chart(nist_scores)


def threat_activity_bar(threats):
    data = {t.get("source_country", "Unknown"): t.get("count", 0) for t in threats}
    st.bar_chart(data)


def risk_trend_line(history):
    data = {h.get("scan_date", ""): h.get("risk_score", 0) for h in history}
    st.line_chart(data)


def asset_exposure_pie(assets):
    data = {}
    for asset in assets:
        asset_type = asset.get("asset_type", "Other")
        data[asset_type] = data.get(asset_type, 0) + 1
    st.bar_chart(data)


def open_ports_heatmap(open_ports):
    st.write("Open ports:", open_ports)
