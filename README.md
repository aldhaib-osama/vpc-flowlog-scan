# vpc-flowlog-scan

Offline first-pass review of AWS VPC Flow Log lines, for learning network-monitoring basics.

You give it a plain-text file of VPC Flow Log records (version 2 format, exported from CloudWatch or S3). It reports findings as JSON: rejected connections to sensitive ports (SSH, RDP, databases), one source touching many distinct ports on one host (possible port scan), and internal hosts with high-volume egress to external destinations.

## What it is

- An offline educational checker. It reads one text file and prints findings.
- A starting point for learning how flow-log analysis works before you reach for a SIEM.

## What it is NOT

- Not an intrusion-detection system. The thresholds are fixed and naive; real detection needs baselines, context, and tuning.
- Not a safety certification. A clean run does not make a network safe.
- It never calls AWS; it reads a file you give it.

## Usage

```
python vpc_flowlog_scan.py example.log
```

`example.log` is fictional and intentionally noisy so you can see every finding type. Exit code is 1 when any high-severity finding exists, 0 otherwise, so it can sit in a pipeline.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
