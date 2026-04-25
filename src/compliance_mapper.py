"""
compliance_mapper.py
--------------------
Maps audit finding types to NIST SP 800-53 and CIS Benchmark controls.
"""

CONTROL_MAP = {
    "unused_rule": [
        "NIST SP 800-53: CM-7 (Least Functionality)",
        "NIST SP 800-53: CM-6 (Configuration Settings)",
        "CIS Control 12.8 (Deploy NetFlow)",
    ],
    "management_port_exposure": [
        "NIST SP 800-53: SC-7 (Boundary Protection)",
        "NIST SP 800-53: AC-17 (Remote Access)",
        "CIS Control 9.2 (Limit Open Ports)",
        "CIS Control 11.3 (Use Dedicated Admin Systems)",
    ],
    "missing_deny_all": [
        "NIST SP 800-53: SC-7(5) (Deny by Default)",
        "NIST SP 800-53: AC-4 (Information Flow Enforcement)",
        "CIS Control 12.4 (Deny Communications Over Unauthorized Ports)",
    ],
    "permissive_acl": [
        "NIST SP 800-53: AC-6 (Least Privilege)",
        "NIST SP 800-53: SC-7 (Boundary Protection)",
        "CIS Control 12.4 (Deny Communications Over Unauthorized Ports)",
    ],
    "config_drift": [
        "NIST SP 800-53: CM-3 (Configuration Change Control)",
        "NIST SP 800-53: CM-6 (Configuration Settings)",
        "CIS Control 5.2 (Maintain Secure Images)",
    ],
    "unauthorized_service": [
        "NIST SP 800-53: CM-7 (Least Functionality)",
        "NIST SP 800-53: SI-3 (Malicious Code Protection)",
        "CIS Control 9.6 (Disable Unnecessary Ports on Network Devices)",
    ],
}


def map_to_controls(finding_type: str) -> list:
    """Return list of control references for a given finding type."""
    return CONTROL_MAP.get(finding_type, ["NIST SP 800-53: CM-6 (General Configuration)"])
