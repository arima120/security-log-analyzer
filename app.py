import json
from pathlib import Path
import streamlit as st
from analyzer import analyze

st.set_page_config(page_title="Security Log Analyzer", page_icon="🛡️")
st.title("Security Log Analyzer")
st.caption("Authentication monitoring · Educational SOC prototype")
uploaded = st.file_uploader("Upload JSON authentication events", type=["json"])
threshold = st.slider("Failed attempts threshold", 2, 20, 5)
window = st.slider("Time window (seconds)", 30, 900, 300)
try:
    events = json.load(uploaded) if uploaded else json.loads(Path(__file__).with_name("sample.json").read_text())
    alerts = analyze(events, threshold, window)
    a, b = st.columns(2)
    a.metric("Events", len(events))
    b.metric("Alerts", len(alerts))
    st.subheader("Authentication events")
    st.dataframe(events, use_container_width=True)
    st.subheader("Detection results")
    if alerts:
        st.warning("Suspicious activity detected — analyst review required.")
        st.dataframe(alerts, use_container_width=True)
        st.download_button("Export alerts", json.dumps(alerts, indent=2), "alerts.json", "application/json")
    else:
        st.success("No alerts under the selected rule.")
except (ValueError, KeyError, TypeError, AttributeError) as exc:
    st.error(f"Invalid event data: {exc}")
