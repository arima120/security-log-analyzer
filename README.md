# Security Log Analyzer

![Python](https://img.shields.io/badge/Python-3.11-blue)

A defensive security portfolio prototype that detects repeated authentication failures per IP using a sliding time window.

## Run
```bash
python analyzer.py sample.json
python -m unittest -v
```

The synthetic sample produces one alert after five failures within five minutes. Alerts are indicators for analyst review, not proof of compromise. Input is a JSON array with timezone-aware ISO timestamps, IP addresses and status fields. No external dependencies.

## Limitations
Offline batch processing; no SIEM integration, distributed attack correlation or production-grade input validation.

AI-assisted learning project using synthetic data.

## Interactive web demo

```bash
python -m pip install -r requirements-ui.txt
python -m streamlit run app.py
```

Open the local URL printed by Streamlit. The interface runs locally; it is not a hosted service.
