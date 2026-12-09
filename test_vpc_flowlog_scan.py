import unittest

from vpc_flowlog_scan import parse_line, analyze, is_private


def rec(src, dst, dstport, action="ACCEPT", bytes_=0):
    return {"src": src, "dst": dst, "srcport": 50000, "dstport": dstport,
            "packets": 1, "bytes": bytes_, "action": action}


class ParseLineTests(unittest.TestCase):
    def test_parses_valid_v2_line(self):
        line = ("2 123456789012 eni-0a1b2c3d 10.0.0.1 10.0.0.2 "
                "50000 443 6 10 840 1764847000 1764847060 ACCEPT OK")
        parsed = parse_line(line)
        self.assertEqual(parsed["dstport"], 443)
        self.assertEqual(parsed["action"], "ACCEPT")

    def test_rejects_short_line(self):
        self.assertIsNone(parse_line("2 123456789012 eni-x"))

    def test_rejects_non_numeric_port(self):
        line = ("2 123456789012 eni-0a1b2c3d 10.0.0.1 10.0.0.2 "
                "x y 6 10 840 1764847000 1764847060 ACCEPT OK")
        self.assertIsNone(parse_line(line))


class AnalyzeTests(unittest.TestCase):
    def test_rejected_sensitive_port_is_high(self):
        findings = analyze([rec("198.51.100.1", "10.0.0.1", 22, "REJECT")])
        self.assertTrue(any(f["type"] == "rejected-sensitive-port"
                            and f["severity"] == "high" for f in findings))

    def test_accepted_sensitive_port_is_not_flagged(self):
        findings = analyze([rec("198.51.100.1", "10.0.0.1", 22)])
        self.assertEqual(findings, [])

    def test_port_scan_needs_ten_distinct_ports(self):
        records = [rec("198.51.100.1", "10.0.0.1", p) for p in range(1, 11)]
        findings = analyze(records)
        self.assertTrue(any(f["type"] == "possible-port-scan" for f in findings))
        records = [rec("198.51.100.1", "10.0.0.1", p) for p in range(1, 10)]
        findings = analyze(records)
        self.assertFalse(any(f["type"] == "possible-port-scan" for f in findings))

    def test_high_volume_egress_flagged(self):
        findings = analyze([rec("10.0.0.1", "203.0.113.5", 443,
                                bytes_=2_000_000)])
        self.assertTrue(any(f["type"] == "high-volume-egress"
                            and f["severity"] == "medium" for f in findings))

    def test_internal_traffic_not_egress(self):
        findings = analyze([rec("10.0.0.1", "10.0.0.2", 443,
                                bytes_=2_000_000)])
        self.assertFalse(any(f["type"] == "high-volume-egress" for f in findings))

    def test_is_private(self):
        self.assertTrue(is_private("10.0.0.1"))
        self.assertFalse(is_private("203.0.113.5"))


if __name__ == "__main__":
    unittest.main()
