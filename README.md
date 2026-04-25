# Perimeter Security Audit Dashboard

**Python · Firewall API · Nmap · Grafana-ready reporting**

A security tool that ingests firewall configuration exports, detects misconfigurations, unused rules, and configuration drift, and outputs structured remediation reports — aligned with **NIST SP 800-53**, **NIST SP 800-82**, and **CIS Benchmarks**.

> Built as a portfolio project demonstrating skills in network security hardening, automation scripting, and perimeter security auditing relevant to enterprise fiber/telecom environments.

---

## Features

| Check | Description |
|---|---|
| Unused Rule Detection | Flags firewall rules with zero hit-count over configurable threshold |
| Misconfiguration Scan | Detects open management ports, permissive ACLs, missing deny-all defaults |
| Configuration Drift | Compares current device config vs. saved baseline, highlights changes |
| Nmap Integration | Discovers unauthorized services on network segments |
| Compliance Mapping | Maps each finding to NIST SP 800-53 / CIS Benchmark controls |
| Remediation Export | Generates CSV/JSON reports ready for ticketing systems |

---

## Project Structure

```
perimeter-audit-dashboard/
├── src/
│   ├── audit_engine.py         # Core audit logic
│   ├── drift_detector.py       # Config baseline comparison
│   ├── nmap_scanner.py         # Nmap integration wrapper
│   ├── report_generator.py     # CSV/JSON export
│   └── compliance_mapper.py    # Maps findings to NIST/CIS controls
├── reports/
│   └── sample_audit_report.csv # Sample output
├── docs/
│   ├── ARCHITECTURE.md
│   └── CONTROLS_MAPPING.md     # Finding → NIST control mapping table
├── tests/
│   └── test_audit_engine.py
├── requirements.txt
└── README.md
```

---

## Quickstart

```bash
git clone https://github.com/JenishPatel08/perimeter-audit-dashboard
cd perimeter-audit-dashboard
pip install -r requirements.txt

# Run audit against a firewall config export
python src/audit_engine.py --config configs/sample_firewall.json --baseline configs/baseline/firewall_baseline.json

# Generate remediation report
python src/report_generator.py --output reports/audit_output.csv
```

---

## Sample Output

```
[CRITICAL] Rule ID 47: No deny-all at end of ACL → NIST AC-4, CIS Control 12.4
[HIGH]     Rule ID 12: SSH open on WAN interface (port 22) → NIST SC-7, CIS Control 9.2
[MEDIUM]   Rule ID 23: Unused rule (0 hits, 90+ days) → CIS Control 12.8
[INFO]     Config drift detected on device fw-core-01: 3 rules modified since baseline
```

---

## Controls Coverage

| Finding Type | NIST SP 800-53 | CIS Benchmark |
|---|---|---|
| Unused/stale rules | CM-7, CM-6 | Control 12.8 |
| Open management ports | SC-7, AC-17 | Control 9.2, 11.3 |
| Missing deny-all | SC-7(5), AC-4 | Control 12.4 |
| Config drift | CM-3, CM-6 | Control 5.2 |
| Unauthorized services | CM-7, SI-3 | Control 9.6 |

---

## Technologies

- **Python 3.11+** — core scripting and automation
- **Nmap / python-nmap** — network service discovery
- **pandas** — structured report generation
- **PowerShell** — Windows-side scheduled reporting
- **JSON/XML parsing** — firewall config ingestion

---

## Skills Demonstrated

- Network device configuration review and hardening gap identification
- Perimeter security auditing with automated misconfiguration detection
- Configuration drift monitoring (baseline vs. current state)
- Compliance mapping to NIST SP 800-53, NIST SP 800-82, CIS Benchmarks
- Python scripting for security automation and reporting
