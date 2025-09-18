import streamlit as st
import pandas as pd

def show_dashboard():
    st.title("📊 Threat Dashboard")

    threat_log = st.session_state.get("threat_log", [])
    upload_history = st.session_state.get("upload_history", [])

    if not threat_log:
        st.info("No threats detected yet.")
        return

    all_ips = [ip for entry in threat_log for ip in entry["bad_ips"]]
    all_urls = [url for entry in threat_log for url in entry["flagged_urls"]]
    timestamps = [entry["timestamp"] for entry in threat_log]

    st.subheader("📈 Threats Over Time")
    threat_counts = pd.DataFrame({
        "Time": timestamps,
        "Threats": [len(entry["bad_ips"]) + len(entry["flagged_urls"]) for entry in threat_log]
    })
    st.line_chart(threat_counts.set_index("Time"))

    if all_ips:
        st.subheader("🔥 Most Common IPs")
        ip_series = pd.Series(all_ips)
        st.bar_chart(ip_series.value_counts())

    if all_urls:
        st.subheader("🔗 Most Flagged URLs")
        url_series = pd.Series(all_urls)
        st.bar_chart(url_series.value_counts())

    if upload_history:
        st.subheader("📁 Upload History")
        for item in upload_history:
            st.write(f"{item['filename']} — {item['timestamp']}")
