import streamlit as st
import matplotlib.pyplot as plt
import pandas as pd
import socketio
from datetime import datetime
from detectors.ip_checker import check_ips_in_log
from detectors.url_checker import extract_urls_from_lines, check_urls_against_phishtank, load_phishtank_data
from geolocation.ip_locator import get_geolocations_for_ips
from streamlit_autorefresh import st_autorefresh
import time

st.title("ThreatWatch- Real-Time Threat Detection")
st.markdown("""
    **Welcome to ThreatWatch, a real-time cybersecurity threat detection tool.
    This app helps to identify suspicious IPs and phishing URLs in log files, providing instant feedback with real-time updates.
""")


st.sidebar.title("Navigation")
page = st.sidebar.radio("Select a page", ["Dashboard", "Real-Time Monitoring"])

if "live_bad_ips" not in st.session_state:
    st.session_state["live_bad_ips"] = []

if "live_flagged_urls" not in st.session_state:
    st.session_state["live_flagged_urls"] = []

if "threat_stats" not in st.session_state:
    st.session_state["threat_stats"] = {"timestamps": [], "bad_ips_count": [], "flagged_urls_count": []}

sio = socketio.Client()

@sio.on('detected_threat')
def on_threat(data):
    st.subheader("🚨 Real-Time Threat Detected")
    if 'ips' in data and data['ips']:
        st.warning(f"Suspicious IPs: {data['ips']}")
        st.session_state["live_bad_ips"] = list(set(st.session_state["live_bad_ips"] + data['ips']))
    if 'urls' in data and data['urls']:
        st.warning(f"Phishing URLs: {data['urls']}")
        st.session_state["live_flagged_urls"] = list(set(st.session_state["live_flagged_urls"] + data['urls']))

if page == "Real-Time Monitoring":
    st.header("Real-Time Threat Monitoring Simulator")

    try:
        if not sio.connected:
            sio.connect("http://localhost:5000")
        st.success("Connected to threat detection server.")
    except Exception as e:
        st.error(f"Connection failed: {e}")

    st_autorefresh(interval=5000, key="auto_refresh")

    current_time = datetime.now().strftime("%H:%M:%S")
    st.session_state["threat_stats"]["timestamps"].append(current_time)
    st.session_state["threat_stats"]["bad_ips_count"].append(len(st.session_state["live_bad_ips"]))
    st.session_state["threat_stats"]["flagged_urls_count"].append(len(st.session_state["live_flagged_urls"]))

    if len(st.session_state["threat_stats"]["timestamps"]) > 1:
        fig3, ax3 = plt.subplots(figsize=(10, 5))
        ax3.plot(st.session_state["threat_stats"]["timestamps"], st.session_state["threat_stats"]["bad_ips_count"], label="Bad IPs", color="red", marker="o")
        ax3.plot(st.session_state["threat_stats"]["timestamps"], st.session_state["threat_stats"]["flagged_urls_count"], label="Phishing URLs", color="orange", marker="x")
        ax3.set_xlabel("Time")
        ax3.set_ylabel("Threat Count")
        ax3.set_title("Threat Detection Over Time")
        ax3.legend()
        st.pyplot(fig3)

    st.subheader("🧪 Collected Threats")
    st.write(f"**Suspicious IPs:** {st.session_state['live_bad_ips']}")
    st.write(f"**Phishing URLs:** {st.session_state['live_flagged_urls']}")

if page == "Dashboard":
    st.header("Dashboard")
    uploaded_file = st.file_uploader("Upload your log file (.log, .txt, .pdf)", type=["log", "txt", "pdf"])

    if uploaded_file is not None:
        with open("uploaded_log.log", "wb") as f:
            f.write(uploaded_file.getbuffer())
        try:
            with open("uploaded_log.log", "r", encoding="utf-8", errors="ignore") as f:
                text_lines = [line.strip() for line in f.readlines()]
        except Exception as e:
            st.error(f"Error reading uploaded file: {e}")
            text_lines = []
        st.success("File uploaded successfully!")

        bad_ips = check_ips_in_log("uploaded_log.log")
        st.session_state["live_bad_ips"] = list(set(st.session_state["live_bad_ips"] + bad_ips))

        st.subheader("Suspicious IPs Detected 🚨")
        if st.session_state["live_bad_ips"]:
            st.markdown(f"Detected **{len(st.session_state['live_bad_ips'])}** suspicious IPs!")
            ip_counts = {ip: st.session_state["live_bad_ips"].count(ip) for ip in set(st.session_state["live_bad_ips"])}
            fig, ax = plt.subplots()
            ax.bar(ip_counts.keys(), ip_counts.values(), color="red")
            ax.set_ylabel('Frequency')
            ax.set_title('Suspicious IP Detection')
            st.pyplot(fig)
        else:
            st.info("No suspicious IPs detected yet.")

        urls_found = extract_urls_from_lines(text_lines)
        phish_db = load_phishtank_data()
        flagged_urls = check_urls_against_phishtank(urls_found, phish_db)

        st.session_state["live_flagged_urls"] = list(set(st.session_state["live_flagged_urls"] + flagged_urls))

        st.subheader("Phishing URLs Detected 🚨")
        if st.session_state["live_flagged_urls"]:
            st.markdown(f"Detected **{len(st.session_state['live_flagged_urls'])}** phishing URLs!")
            url_counts = {url: st.session_state["live_flagged_urls"].count(url) for url in set(st.session_state["live_flagged_urls"])}
            fig2, ax2 = plt.subplots()
            ax2.barh(list(url_counts.keys()), list(url_counts.values()), color='orange')
            ax2.set_xlabel("Frequency")
            ax2.set_title("Phishing URL Detection")
            st.pyplot(fig2)
        else:
            st.info("No phishing URLs detected yet.")

        st.subheader("🌍 Suspicious IP Geolocation Map")
        geolocations = get_geolocations_for_ips(st.session_state["live_bad_ips"])
        geo_data = [
            {"latitude": loc["latitude"], "longitude": loc["longitude"]}
            for loc in geolocations
            if isinstance(loc.get("latitude"), float) and isinstance(loc.get("longitude"), float)
        ]
        if geo_data:
            df_geo = pd.DataFrame(geo_data)
            st.map(df_geo)
        else:
            st.info("No geolocation data available to display on the map.")

        st.subheader("🧪 Extracted URLs and Bad IPs")
        st.write(f"**Extracted URLs**: {urls_found}")
        st.write(f"**Flagged Phishing URLs**: {flagged_urls}")
        st.write(f"**Suspicious IPs**: {bad_ips}")
    else:
        st.warning("Please upload a log file to begin threat detection.")

st.markdown("""
    <footer style="text-align: center; padding: 20px;">
        <p style="color: gray;">&copy; 2025 ThreatWatch Lite - Real-time Threat Detection</p>
    </footer>
""", unsafe_allow_html=True)
