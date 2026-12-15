import unittest
from analyzer import analyze

class TestAnalyzer(unittest.TestCase):
    def test_threshold(self):
        events = [{"timestamp": f"2026-01-01T00:00:0{i}+00:00", "ip": "192.0.2.1", "status": "failed"} for i in range(5)]
        self.assertEqual(len(analyze(events)), 1)
        self.assertEqual(analyze(events[:4]), [])

    def test_success(self):
        self.assertEqual(analyze([{"timestamp": "2026-01-01T00:00:00+00:00", "ip": "192.0.2.1", "status": "success"}]), [])
