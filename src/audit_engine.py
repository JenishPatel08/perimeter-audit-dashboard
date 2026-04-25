"""
audit_engine.py
---------------
Core logic for the Perimeter Security Audit Dashboard.
Ingests firewall config exports (JSON) and runs misconfiguration checks.
"""

import json
import argparse
import csv
from datetime import datetime, timedelta
from compliance_mapper import map_to_controls


# ──────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────

RISKY_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 8080: "HTTP-ALT", 80: "HTTP"}
STALE_RULE_DAYS = 90  # Rules with no hits for this many days are flagged
MANAGEMENT_INTERFACES = ["WAN", "OUTSIDE", "UNTRUST"]


# ──────────────────────────────────────────────
# Finding Model
# ──────────────────────────────────────────────

class Finding:
    def __init__(self, severity, rule_id, description, device, control_refs):
        self.severity = severity        # CRITICAL / HIGH / MEDIUM / LOW / INFO
        self.rule_id = rule_id
        self.description = description
        self.device = device
        self.control_refs = control_refs  # list of NIST/CIS control strings
        self.timestamp = datetime.utcnow().isoformat()

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "severity": self.severity,
            "device": self.device,
            "rule_id": self.rule_id,
            "description": self.description,
            "controls": "; ".join(self.control_refs),
        }

    def __str__(self):
        controls = ", ".join(self.control_refs)
        return f"[{self.severity:<8}] Rule {self.rule_id} on {self.device}: {self.description} → {controls}"


# ──────────────────────────────────────────────
# Audit Checks
# ──────────────────────────────────────────────

def check_unused_rules(rules, device_name):
    """Flag rules with zero hits over STALE_RULE_DAYS."""
    findings = []
    cutoff = datetime.utcnow() - timedelta(days=STALE_RULE_DAYS)
    for rule in rules:
        last_hit = rule.get("last_hit")
        hit_count = rule.get("hit_count", 0)
        if hit_count == 0 or (last_hit and datetime.fromisoformat(last_hit) < cutoff):
            findings.append(Finding(
                severity="MEDIUM",
                rule_id=rule["id"],
                description=f"Unused rule (hit_count={hit_count}, last_hit={last_hit}). Consider removal.",
                device=device_name,
                control_refs=map_to_controls("unused_rule")
            ))
    return findings


def check_management_port_exposure(rules, device_name):
    """Flag risky ports (SSH, Telnet, RDP) open on external/WAN interfaces."""
    findings = []
    for rule in rules:
        if rule.get("action", "").upper() != "ALLOW":
            continue
        src_zone = rule.get("src_zone", "").upper()
        dst_port = rule.get("dst_port")
        if src_zone in MANAGEMENT_INTERFACES and dst_port in RISKY_PORTS:
            svc = RISKY_PORTS[dst_port]
            severity = "CRITICAL" if dst_port in (23,) else "HIGH"
            findings.append(Finding(
                severity=severity,
                rule_id=rule["id"],
                description=f"{svc} (port {dst_port}) allowed from {src_zone} zone — management port exposed externally.",
                device=device_name,
                control_refs=map_to_controls("management_port_exposure")
            ))
    return findings


def check_deny_all_default(rules, device_name):
    """Verify a deny-all rule exists at the end of the ACL."""
    if not rules:
        return []
    last_rule = max(rules, key=lambda r: r.get("order", 0))
    is_deny_all = (
        last_rule.get("action", "").upper() == "DENY"
        and last_rule.get("src_ip") in ("any", "0.0.0.0/0", "*")
        and last_rule.get("dst_ip") in ("any", "0.0.0.0/0", "*")
    )
    if not is_deny_all:
        return [Finding(
            severity="CRITICAL",
            rule_id="N/A",
            description="No deny-all (implicit or explicit) found as the final rule. Implicit permit may allow unintended traffic.",
            device=device_name,
            control_refs=map_to_controls("missing_deny_all")
        )]
    return []


def check_overly_permissive_acl(rules, device_name):
    """Flag rules with both src and dst set to 'any'."""
    findings = []
    for rule in rules:
        if rule.get("action", "").upper() != "ALLOW":
            continue
        src = rule.get("src_ip", "").lower()
        dst = rule.get("dst_ip", "").lower()
        if src in ("any", "0.0.0.0/0", "*") and dst in ("any", "0.0.0.0/0", "*"):
            findings.append(Finding(
                severity="HIGH",
                rule_id=rule["id"],
                description="Overly permissive ALLOW rule: src=any dst=any. Violates least-privilege.",
                device=device_name,
                control_refs=map_to_controls("permissive_acl")
            ))
    return findings


# ──────────────────────────────────────────────
# Main Audit Runner
# ──────────────────────────────────────────────

def run_audit(config_path: str) -> list[Finding]:
    with open(config_path, "r") as f:
        config = json.load(f)

    all_findings = []
    device_name = config.get("device_name", "unknown-device")
    rules = config.get("firewall_rules", [])

    print(f"\n[*] Starting audit for device: {device_name}")
    print(f"[*] Total rules loaded: {len(rules)}\n")

    checks = [
        check_unused_rules,
        check_management_port_exposure,
        check_deny_all_default,
        check_overly_permissive_acl,
    ]

    for check_fn in checks:
        findings = check_fn(rules, device_name)
        all_findings.extend(findings)
        for f in findings:
            print(f)

    print(f"\n[*] Audit complete. Total findings: {len(all_findings)}")
    return all_findings


def export_csv(findings: list[Finding], output_path: str):
    if not findings:
        print("[!] No findings to export.")
        return
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=findings[0].to_dict().keys())
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding.to_dict())
    print(f"[+] Report exported to: {output_path}")


# ──────────────────────────────────────────────
# CLI Entry Point
# ──────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Perimeter Security Audit Engine")
    parser.add_argument("--config", required=True, help="Path to firewall config JSON export")
    parser.add_argument("--output", default="reports/audit_report.csv", help="Output CSV path")
    args = parser.parse_args()

    findings = run_audit(args.config)
    export_csv(findings, args.output)
