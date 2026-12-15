import csv
import io
import json
from datetime import datetime, timezone, timedelta
import pandas as pd
import streamlit as st
from analyzer import analyze

def demo():
    start = datetime(2026,1,1,9,tzinfo=timezone.utc)
    events = []
    def add(ip,user,status,seconds):
        events.append(dict(ip=ip,user=user,status=status,timestamp=(start+timedelta(seconds=seconds)).isoformat()))
    for i in range(8):
        add("192.0.2.10","demo-admin","failed",i*15)
        add("192.0.2.20",f"demo-user-{i}","failed",120+i*15)
    add("192.0.2.10","demo-admin","success",130)
    for i in range(20):
        add("198.51.100.5","demo-staff","success",i*60)
    return events

st.set_page_config(page_title="Security Log Analyzer 2.0",page_icon="🛡️",layout="wide")
st.markdown("**SOC Toolkit** · [Incident Operations](https://cyber-incident-management-api-rbkq.onrender.com/) · [Phishing detector](https://arima120-ai-phishing-detector.streamlit.app/) · [Portfolio](https://github.com/arima120)")
st.title("Security Operations Dashboard")
st.caption("Security Log Analyzer 2.0 • Offline authentication monitoring")
st.warning("Educational SOC prototype. Upload synthetic data only. Alerts require analyst review.")
uploaded=st.sidebar.file_uploader("Authentication logs",type=["json","csv"])
threshold=st.sidebar.slider("Detection threshold",2,20,5)
window=st.sidebar.slider("Window (seconds)",30,900,300)
try:
    if uploaded:
        raw=uploaded.getvalue().decode("utf-8-sig")
        events=json.loads(raw) if uploaded.name.lower().endswith(".json") else list(csv.DictReader(io.StringIO(raw)))
    else:
        events=demo()
    if not isinstance(events,list):
        raise ValueError("Expected an array of events")
    alerts=analyze(events,threshold,window)
    cols=st.columns(4)
    for col,label,value in zip(cols,["Events","Alerts","Critical alerts","Suspicious IPs"],[len(events),len(alerts),sum(a["severity"]=="critical" for a in alerts),len({a["ip"] for a in alerts})]):
        col.metric(label,value)
    overview,investigate,entities,method=st.tabs(["Overview","Alert investigation","Entity explorer","Detection rules"])
    with overview:
        st.subheader("Authentication activity (UTC)")
        if events:
            df=pd.DataFrame(events)
            df["minute"]=pd.to_datetime(df["timestamp"],utc=True,format="mixed").dt.floor("min")
            st.line_chart(df.groupby(["minute","status"]).size().unstack(fill_value=0))
            st.dataframe(df.drop(columns=["minute"]),hide_index=True)
        if alerts:
            st.subheader("Alerts by rule")
            st.bar_chart(pd.Series([a["rule"] for a in alerts]).value_counts())
    with investigate:
        severities=st.multiselect("Severity",["high","critical"],default=["high","critical"])
        ips=st.multiselect("Source IP",sorted({a["ip"] for a in alerts}))
        filtered=[a for a in alerts if a["severity"] in severities and (not ips or a["ip"] in ips)]
        st.dataframe(filtered,hide_index=True)
        if not filtered: st.info("No matching alerts.")
        st.download_button("Export filtered alerts (JSON)",json.dumps(filtered,indent=2),"alerts.json","application/json")
    with entities:
        st.subheader("Investigate an IP or account")
        if events:
            entity_df=pd.DataFrame(events)
            entity_df["user"]=entity_df.get("user",pd.Series("",index=entity_df.index)).fillna("").astype(str)
            entity_df["timestamp"]=pd.to_datetime(entity_df["timestamp"],utc=True,format="mixed")
            dimension=st.radio("Investigate by",["ip","user"],horizontal=True)
            options=sorted(str(x) for x in entity_df[dimension].unique() if x)
            if options:
                selected=st.selectbox("Entity",options)
                subset=entity_df[entity_df[dimension].astype(str)==selected].sort_values("timestamp")
                a,b,c=st.columns(3)
                a.metric("Entity events",len(subset))
                b.metric("Failed logins",int((subset.status=="failed").sum()))
                c.metric("Successful logins",int((subset.status=="success").sum()))
                st.caption("Related alerts match the selected entity exactly; IP-level spraying alerts may not identify an account.")
                st.dataframe([a for a in alerts if a.get(dimension)==selected],hide_index=True)
                st.subheader("Event timeline (UTC)")
                st.dataframe(subset,hide_index=True)
            else:
                st.info("No identified entities.")
        else:
            st.info("No events available.")
    with method:
        st.markdown("**T1110.001:** repeated failures for an IP/account.\n\n**T1110.003:** failures across distinct accounts from one IP (possible spraying).\n\n**T1078:** successful login after repeated failures for the same IP/account (possible valid-account abuse).\n\nThese heuristics cannot confirm attacks. Missing user fields support only generic repeated-failure detection. Input fields: timestamp (ISO 8601 with timezone), ip, status (failed/success), optional user.")
except (ValueError,KeyError,TypeError,AttributeError) as exc:
    st.error(f"Invalid event data: {exc}")
