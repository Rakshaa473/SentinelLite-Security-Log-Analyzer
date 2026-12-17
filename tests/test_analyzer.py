import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer import parse_log_files, detect_alerts  # noqa: E402


class SentinelLiteTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sample_dir = ROOT / "data" / "sample_logs"
        files = [(p.name, p.read_text(encoding="utf-8")) for p in sorted(sample_dir.glob("*.log"))]
        cls.events, cls.skipped = parse_log_files(files)
        cls.alerts = detect_alerts(cls.events)

    def test_all_sample_events_parse(self):
        self.assertEqual(len(self.events), 14)
        self.assertEqual(self.skipped, 0)

    def test_login_burst_followed_by_success_alert(self):
        matches = [a for a in self.alerts if a["category"] == "Authentication"]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["severity"], "High")
        self.assertEqual(matches[0]["source_ip"], "192.0.2.25")

    def test_four_expected_alerts(self):
        self.assertEqual(len(self.alerts), 4)

    def test_firewall_source_is_not_misattributed_to_login_ip(self):
        firewall_alerts = [a for a in self.alerts if a["category"] == "Firewall"]
        self.assertEqual(len(firewall_alerts), 1)
        self.assertEqual(firewall_alerts[0]["source_ip"], "10.0.0.15")
        self.assertNotEqual(firewall_alerts[0]["source_ip"], "192.0.2.25")

    def test_malformed_line_is_skipped(self):
        events, skipped = parse_log_files([("bad.log", "not a supported event")])
        self.assertEqual(events, [])
        self.assertEqual(skipped, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
