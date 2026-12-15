import argparse
import json
import ipaddress
from collections import defaultdict, deque
from datetime import datetime

def analyze(events, threshold=5, window=300):
    """Detect suspicious authentication patterns in a sliding window."""
    if threshold < 2 or window <= 0:
        raise ValueError("Invalid detection settings")
    normalized = []
    for e in events:
        dt = datetime.fromisoformat(e["timestamp"])
        if dt.utcoffset() is None:
            raise ValueError("Timezone required")
        if e["status"] not in ("failed", "success"):
            raise ValueError("Invalid status")
        normalized.append((dt, str(ipaddress.ip_address(e["ip"])), str(e.get("user") or ""), e["status"]))
    accounts, sources = defaultdict(deque), defaultdict(deque)
    alerts = []
    def emit(dt, ip, user, rule, severity, technique, count):
        alerts.append(dict(timestamp=dt.isoformat(), ip=ip, user=user, rule=rule, severity=severity, mitre=technique, failed_attempts=count))
    for dt, ip, user, status in sorted(normalized, key=lambda e:e[0]):
        now = dt.timestamp()
        q, s = accounts[ip,user], sources[ip]
        for queue in (q,s):
            while queue and now-queue[0][0] > window:
                queue.popleft()
        if status == "failed":
            before = len({u for _,u in s if u})
            q.append((now,user))
            s.append((now,user))
            if len(q)==threshold:
                emit(dt,ip,user,"brute_force" if user else "repeated_login_failures","high","T1110.001" if user else "T1110",len(q))
            after = len({u for _,u in s if u})
            if before < threshold <= after:
                emit(dt,ip,"","possible_password_spraying","high","T1110.003",len(s))
        elif user and len(q)>=threshold:
            emit(dt,ip,user,"success_after_failures","critical","T1078",len(q))
            q.clear()
    return alerts

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze JSON authentication events")
    parser.add_argument("file")
    args = parser.parse_args()
    with open(args.file, encoding="utf-8") as f:
        print(json.dumps(analyze(json.load(f)), indent=2))
