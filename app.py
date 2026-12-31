"""Streamlit UI. Run: streamlit run app.py"""
import json
import hashlib
import tempfile
from pathlib import Path
import streamlit as st
import streamlit.components.v1 as components
from pcap_analyzer import analyze, render_html

st.set_page_config(page_title="5G PCAP Insight-PDF File transmission", page_icon="", layout="wide")
st.title("5G PCAP Insight (Only PDF file transmission")
st.write("Upload a packet capture to see aN evidence based 5G network analysis.")
st.caption("PCAP/PCAPNG · cleartext HTTP upload verification · inferred topology · packet-number references")
uploaded = st.file_uploader("Choose a PCAP or PCAPNG file", type=["pcap", "pcapng"], accept_multiple_files=False)
offset = st.number_input("Report UTC offset (India = +5.5)", min_value=-12.0, max_value=14.0, value=5.5, step=0.5)
if uploaded is not None:
    fingerprint = hashlib.sha256(uploaded.getbuffer()).hexdigest()
    if st.session_state.get("capture_fingerprint") != fingerprint:
        st.session_state.pop("result", None)
        st.session_state.capture_fingerprint = fingerprint
    st.caption("Only upload captures that you have permission to analyze. A cloud deployment processes the file on its server.")
    if st.button("Analyze capture", type="primary"):
        st.session_state.pop("result", None)
        try:
            with st.spinner("Decoding packets and reassembling supported HTTP streams…"):
                with tempfile.TemporaryDirectory() as tmp:
                    name = Path(uploaded.name).name
                    path = Path(tmp) / name
                    path.write_bytes(uploaded.getbuffer())
                    st.session_state.result = analyze(path)
        except Exception as exc:
            st.error(f"Could not analyze capture: {exc}")
    a = st.session_state.get("result")
    if a is not None and a["filename"] == Path(uploaded.name).name:
        c1,c2,c3,c4=st.columns(4)
        c1.metric("Captured packets", f"{a['total']:,}")
        c2.metric("Capture duration", f"{a['duration']:.2f} s" if a["duration"] is not None else "Unknown")
        c3.metric("GTP-U records", f"{a['gtp_count']:,}")
        c4.metric("PDF upload groups", len(a["transfers"]))
        report = render_html(a, offset)
        col1,col2 = st.columns(2)
        col1.download_button("Download HTML report", report.encode("utf-8"), "pcap_report.html", "text/html", use_container_width=True)
        col2.download_button("Download JSON evidence", json.dumps(a, indent=2, ensure_ascii=False), "pcap_evidence.json", "application/json", use_container_width=True)
        components.html(report, height=1300, scrolling=True)
else:
    st.session_state.pop("result", None)
    st.info("Select your capture, then click Analyze capture.")
