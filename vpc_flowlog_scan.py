"""Offline first-pass review of AWS VPC Flow Log lines.

Reads a plain-text file of VPC Flow Log records (version 2 format) and
reports simple suspicious patterns as JSON. It never calls AWS; it reads a
file you give it.

This is an educational tool, not an intrusion-detection system.
"""
import argparse
import ipaddress
import json
import sys
from collections import defaultdict

SENSITIVE_PORTS = {22, 3389, 1433, 3306, 5432, 6379, 27017}
PORT_SCAN_THRESHOLD = 10
EGRESS_BYTES_THRESHOLD = 1_000_000


def parse_line(line):
    """Parse one VPC Flow Log v2 line into a dict, or None if unusable."""
    parts = line.split()
    if len(parts) < 14:
        return None
    try:
        return {
            "src": parts[3],
            "dst": parts[4],
            "srcport": int(parts[5]),
            "dstport": int(parts[6]),
            "packets": int(parts[8]),
            "bytes": int(parts[9]),
            "action": parts[12],
        }
    except ValueError:
        return None


RFC1918 = [ipaddress.ip_network(net) for net in
         ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def is_private(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return any(ip in net for net in RFC1918)


def analyze(records):
    findings = []
    ports_by_pair = defaultdict(set)
    egress_bytes = defaultdict(int)
    for rec in records:
        if rec["action"] == "REJECT" and rec["dstport"] in SENSITIVE_PORTS:
            findings.append({
                "type": "rejected-sensitive-port",
                "severity": "high",
                "detail": "rejected connection from %s to %s:%d"
                          % (rec["src"], rec["dst"], rec["dstport"]),
            })
        ports_by_pair[(rec["src"], rec["dst"])].add(rec["dstport"])
        if is_private(rec["src"]) and not is_private(rec["dst"]):
            egress_bytes[rec["src"]] += rec["bytes"]
    for (src, dst), ports in ports_by_pair.items():
        if len(ports) >= PORT_SCAN_THRESHOLD:
            findings.append({
                "type": "possible-port-scan",
                "severity": "high",
                "detail": "%s touched %d distinct ports on %s"
                          % (src, len(ports), dst),
            })
    for src, total in egress_bytes.items():
        if total >= EGRESS_BYTES_THRESHOLD:
            findings.append({
                "type": "high-volume-egress",
                "severity": "medium",
                "detail": "%s sent %d bytes to external destinations" % (src, total),
            })
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="file with VPC Flow Log v2 lines")
    args = parser.parse_args(argv)
    with open(args.path, encoding="utf-8") as handle:
        records = []
        skipped = 0
        for line in handle:
            line = line.strip()
            if not line:
                continue
            rec = parse_line(line)
            if rec is None:
                skipped += 1
            else:
                records.append(rec)
    findings = analyze(records)
    json.dump({"records": len(records), "skipped_lines": skipped,
               "findings": findings}, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if any(f["severity"] == "high" for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
