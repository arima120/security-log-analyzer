import unittest
from analyzer import analyze

class TestAnalyzer(unittest.TestCase):
    def test_threshold(self):
        events = [{"timestamp": f"2026-01-01T00:00:0{i}+00:00", "ip": "192.0.2.1", "status": "failed"} for i in range(5)]
        self.assertEqual(len(analyze(events)), 1)
        self.assertEqual(analyze(events[:4]), [])

    def test_success(self):
        self.assertEqual(analyze([{"timestamp": "2026-01-01T00:00:00+00:00", "ip": "192.0.2.1", "status": "success"}]), [])

    def test_account_rules(self):
        events = [{"timestamp": f"2026-01-01T00:00:0{i}+00:00", "ip":"192.0.2.1","status":"failed","user":"demo"} for i in range(5)]
        events.append({"timestamp":"2026-01-01T00:00:06+00:00","ip":"192.0.2.1","status":"success","user":"demo"})
        self.assertEqual([a["rule"] for a in analyze(events)],["brute_force","success_after_failures"])
    def test_spraying(self):
        events = [{"timestamp": f"2026-01-01T00:00:0{i}+00:00", "ip":"192.0.2.1","status":"failed","user":str(i)} for i in range(5)]
        self.assertEqual([a["rule"] for a in analyze(events)],["possible_password_spraying"])
    def test_expired_window(self):
        events = [{"timestamp": f"2026-01-01T00:0{i}:00+00:00", "ip":"192.0.2.1","status":"failed","user":"demo"} for i in range(5)]
        self.assertEqual(analyze(events,window=30),[])
