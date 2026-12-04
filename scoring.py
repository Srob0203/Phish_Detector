'standardizing andcombining results from all detectors'
from common import make_result
from reply_to_det import check_reply_to
from return_path_det import check_return_path
from sensitive_info_det import check_sensitive_info
from suspicious_address_det import check_suspicious_address
from urgency_det import check_urgency
from link_comparator_det import email_comparator


def _run_urgency(msg):
    phrases = check_urgency(msg)
    if phrases:
        return make_result(
            "Sense of Urgency / Threat",
            "medium",
            [f"Detected urgency/threat phrases: {', '.join(phrases)}."],
        )
    return make_result("Sense of Urgency / Threat", "none", [])


def _run_reply_to(msg):
    info = check_reply_to(msg)
    status = info.get("status")
    if status == "Mismatch":
        return make_result(
            "Reply-To Address",
            "medium",
            [
                f"Reply-To domain ({info['reply_to_domain']}) does not match "
                f"From domain ({info['from_domain']}); replies would go elsewhere."
            ],
        )
    if status == "Invalid email address format":
        return make_result("Reply-To Address", "low", ["From or Reply-To header has an invalid email format."])
    return make_result("Reply-To Address", "none", [])


DETECTORS = [
    check_return_path,
    check_suspicious_address,
    check_sensitive_info,
    _run_urgency,
    _run_reply_to,
    email_comparator
]

SEVERITY_POINTS = {"none": 0, "low": 10, "medium": 20, "high": 40}
MAX_SCORE = 100
# (minimum score, label), checked from highest to lowest
LIKELIHOOD_THRESHOLDS = [(60, "High"), (25, "Medium"), (0, "Low")]


def likelihood_for(score):
    for minimum, label in LIKELIHOOD_THRESHOLDS:
        if score >= minimum:
            return label
    return "Low"

def analyze_email(msg):
    """Runs every detector on an email and returns {"likelihood", "score", "results"}."""
    results = []
    for detector in DETECTORS:
        try:
            results.append(detector(msg))
        except Exception as e:  # one failing detector should not hide the others
            results.append({
                "name": detector.__name__,
                "severity": "none",
                "flagged": False,
                "reasons": [f"Check failed to run: {e}"],
            })
    score = min(MAX_SCORE, sum(SEVERITY_POINTS[r["severity"]] for r in results))
    return {"likelihood": likelihood_for(score), "score": score, "results": results}

def format_report(analysis):
    'formatting the analysis dict as plain text for CLI output'
    lines = [
        f"Phishing likelihood: {analysis['likelihood'].upper()} (score {analysis['score']}/{MAX_SCORE})",
        "",
    ]
    for r in analysis["results"]:
        status = r["severity"].upper() if r["flagged"] else "OK"
        lines.append(f"[{status}] {r['name']}")
        for reason in r["reasons"]:
            lines.append(f"   - {reason}")
        if not r["reasons"]:
            lines.append("   - No issues found.")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
