'helpers for detectors'

SEVERITIES = ("none", "low", "medium", "high")

def make_result(name, severity, reasons):
    if severity not in SEVERITIES:
        raise ValueError(f"Invalid severity: {severity}")
    return {
        "name": name,
        "severity": severity,
        "flagged": severity != "none",
        "reasons": list(reasons),
    }
