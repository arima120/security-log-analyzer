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

    def event(self, second=0, ip="192.0.2.1", user="demo", status="failed"):
        return dict(timestamp=f"2026-01-01T00:00:{second:02d}+00:00", ip=ip, user=user, status=status)

    def test_out_of_order(self):
        events = [self.event(i) for i in range(5)]
        self.assertEqual(analyze(events), analyze(list(reversed(events))))

    def test_independent_ips(self):
        self.assertEqual(analyze([self.event(i, ip=f"192.0.2.{i+1}") for i in range(5)]), [])

    def test_success_other_account(self):
        events = [self.event(i) for i in range(5)]
        events.append(self.event(6,user="other",status="success"))
        self.assertEqual([a["rule"] for a in analyze(events)], ["brute_force"])

    def test_no_duplicate_success_alert(self):
        events = [self.event(i) for i in range(5)]
        events += [self.event(i,status="success") for i in (6,7)]
        self.assertEqual([a["rule"] for a in analyze(events)], ["brute_force","success_after_failures"])

    def test_window_boundary(self):
        self.assertEqual(len(analyze([self.event(0),self.event(30)],threshold=2,window=30)),1)
        self.assertEqual(analyze([self.event(0),self.event(31)],threshold=2,window=30),[])

    def test_invalid_inputs(self):
        for event in [self.event(ip="invalid"),self.event(status="unknown"),dict(self.event(),timestamp="2026-01-01T00:00:00")]:
            with self.subTest(event=event), self.assertRaises(ValueError):
                analyze([event])

    def test_invalid_settings(self):
        for settings in [{"threshold":1},{"window":0}]:
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                analyze([],**settings)

    def test_ipv6_normalization(self):
        events = [self.event(0,ip="2001:db8::1"),self.event(1,ip="2001:0db8:0:0:0:0:0:1")]
        self.assertEqual(analyze(events,threshold=2)[0]["ip"],"2001:db8::1")

    def test_empty(self):
        self.assertEqual(analyze([]),[])
