import argparse
import json
import ipaddress
from collections import defaultdict, deque
from datetime import datetime

def analyze(events, threshold=5, window=300):
    """Flag repeated failed logins per IP within a sliding time window."""
    queues = defaultdict(deque)
    alerts = []
    for event in sorted(events, key=lambda e: datetime.fromisoformat(e["timestamp"])):
        if event["status"] != "failed":
            continue
        ip = str(ipaddress.ip_address(event["ip"]))
        now = datetime.fromisoformat(event["timestamp"]).timestamp()
        q = queues[ip]
        while q and now - q[0] > window:
            q.popleft()
        q.append(now)
        if len(q) == threshold:
            alerts.append({"ip": ip, "timestamp": event["timestamp"], "failed_attempts": len(q), "rule": "repeated_login_failures"})
    return alerts

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze JSON authentication events")
    parser.add_argument("file")
    args = parser.parse_args()
    with open(args.file, encoding="utf-8") as f:
        print(json.dumps(analyze(json.load(f)), indent=2))
