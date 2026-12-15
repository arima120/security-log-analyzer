# Security Log Analyzer 2.0

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Streamlit-FF4B4B?logo=streamlit&logoColor=white)](https://arima120-security-log-analyzer.streamlit.app/)

Defensive SOC portfolio prototype for offline authentication monitoring.

## Features
- Sliding-window detection with configurable threshold and duration.
- Account-aware brute-force detection (MITRE ATT&CK T1110.001).
- Possible password spraying across distinct accounts (T1110.003).
- Successful authentication after repeated failures (possible T1078).
- Severity, IP filters, activity charts and JSON alert export.
- CSV and JSON input in the dashboard.

## Input
Fields: timestamp (timezone-aware ISO 8601), ip, status (failed or success), optional user. Missing users support generic repeated-failure detection only. The built-in dashboard demo uses synthetic events and documentation-range IPs.

## Run
```bash
python -m pip install -r requirements.txt
python analyzer.py sample.json
python -m unittest -v
python -m streamlit run app.py
```

## Limitations
Heuristic alerts require analyst review. Password spraying cannot be confirmed without additional evidence; shared IPs and legitimate authentication errors may trigger alerts. No distributed correlation, SIEM integration, streaming ingestion or production-grade validation. Severity is a demonstration policy, not a verified incident assessment. Use synthetic data only in the public demo.

AI-assisted learning project.

## Application preview

### Dashboard
![Dashboard](soc-overview.png)

### Activity charts
![Activity charts](soc-charts.png)

### Alert investigation
![Alert investigation](soc-alerts.png)

### Detection rules
![Detection rules](soc-rules.png)
