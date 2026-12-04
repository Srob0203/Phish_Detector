"""Check whether the email's Return-Path domain matches its From domain.

If both headers are present and their root domains match (e.g. mail.example.com
and example.com), the check passes. A mismatch is flagged as high severity;
missing headers are flagged as low severity since the check cannot be completed.
"""
import re

from common import make_result

NAME = "Return Path"

_DOMAIN_RE = re.compile(r"@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})")

# Common second-level suffixes where the registrable domain has three parts (e.g. example.co.uk)
_TWO_PART_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "co.jp", "co.in", "co.za", "co.kr",
    "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk",
}


def check_return_path(email_text):
    """Compare the Return-Path domain with the From domain. Returns a standard result dict."""
    return_header = str(email_text.get("Return-Path") or "")
    from_header = str(email_text.get("From") or "")

    return_match = _DOMAIN_RE.search(return_header)
    address_match = _DOMAIN_RE.search(from_header)

    return_path = get_root_domain(return_match.group()) if return_match else None
    address_path = get_root_domain(address_match.group()) if address_match else None

    if not address_path:
        return make_result(
            NAME,
            "low",
            ["Could not find a sender domain in the From header, so the return path could not be verified."],
        )
    if not return_path:
        return make_result(
            NAME,
            "low",
            ["No usable Return-Path domain found, so it could not be compared with the From address."],
        )
    if return_path == address_path:
        return make_result(NAME, "none", [])
    return make_result(
        NAME,
        "high",
        [f"Return-Path domain ({return_path}) does not match the From domain ({address_path})."],
    )


def get_root_domain(email_domain):
    """Extract the registrable root domain (e.g. 'mail.example.com' -> 'example.com')."""
    domain = email_domain.lstrip("@").lower().strip(".")
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_TLDS:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])
