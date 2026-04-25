"""
drift_detector.py
-----------------
Compares current firewall configuration against a saved baseline.
Identifies added, removed, and modified rules (configuration drift).
"""

import json
import argparse
from datetime import datetime
from compliance_mapper import map_to_controls


class DriftFinding:
    def __init__(self, drift_type, rule_id, device, details):
        self.drift_type = drift_type   # ADDED / REMOVED / MODIFIED
        self.rule_id = rule_id
        self.device = device
        self.details = details
        self.control_refs = map_to_controls("config_drift")
        self.timestamp = datetime.utcnow().isoformat()

    def __str__(self):
        controls = ", ".join(self.control_refs)
        return f"[DRIFT-{self.drift_type}] Rule {self.rule_id} on {self.device}: {self.details} → {controls}"

    def to_dict(self):
        return {
            "timestamp": self.timestamp,
            "type": f"DRIFT-{self.drift_type}",
            "device": self.device,
            "rule_id": self.rule_id,
            "details": self.details,
            "controls": "; ".join(self.control_refs),
        }


def load_rules_by_id(config_path):
    with open(config_path) as f:
        data = json.load(f)
    return {str(r["id"]): r for r in data.get("firewall_rules", [])}, data.get("device_name", "unknown")


def detect_drift(baseline_path: str, current_path: str) -> list:
    baseline_rules, device = load_rules_by_id(baseline_path)
    current_rules, _ = load_rules_by_id(current_path)

    findings = []

    # Rules added since baseline
    for rule_id, rule in current_rules.items():
        if rule_id not in baseline_rules:
            findings.append(DriftFinding("ADDED", rule_id, device,
                f"New rule added: action={rule.get('action')} src={rule.get('src_ip')} dst={rule.get('dst_ip')} port={rule.get('dst_port')}"))

    # Rules removed since baseline
    for rule_id in baseline_rules:
        if rule_id not in current_rules:
            findings.append(DriftFinding("REMOVED", rule_id, device,
                "Rule present in baseline but missing from current config."))

    # Rules modified
    for rule_id, current_rule in current_rules.items():
        if rule_id in baseline_rules:
            baseline_rule = baseline_rules[rule_id]
            diffs = []
            for key in ("action", "src_ip", "dst_ip", "dst_port", "src_zone"):
                if baseline_rule.get(key) != current_rule.get(key):
                    diffs.append(f"{key}: '{baseline_rule.get(key)}' → '{current_rule.get(key)}'")
            if diffs:
                findings.append(DriftFinding("MODIFIED", rule_id, device,
                    "Changes detected: " + " | ".join(diffs)))

    print(f"\n[*] Drift Detection — Device: {device}")
    print(f"[*] Baseline rules: {len(baseline_rules)} | Current rules: {len(current_rules)}")
    print(f"[*] Drift findings: {len(findings)}\n")
    for f in findings:
        print(f)

    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Firewall Configuration Drift Detector")
    parser.add_argument("--baseline", required=True, help="Path to baseline config JSON")
    parser.add_argument("--current", required=True, help="Path to current config JSON")
    args = parser.parse_args()
    detect_drift(args.baseline, args.current)
