import re
from email.utils import parseaddr

from common import make_result
from return_path_det import get_root_domain

NAME = "Suspicious Address"

# brand name (lowercase, no spaces) -> (aliases found in display names, legitimate root domains)
BRANDS = {
    "paypal": (["paypal"], {"paypal.com", "paypal.me"}),
    "microsoft": (["microsoft", "office 365", "office365", "outlook", "onedrive", "sharepoint"],
                  {"microsoft.com", "outlook.com", "office.com", "office365.com", "live.com",
                   "microsoftonline.com", "sharepoint.com", "onedrive.com", "hotmail.com", "msn.com"}),
    "apple": (["apple", "icloud", "itunes", "apple id"], {"apple.com", "icloud.com", "me.com"}),
    "amazon": (["amazon", "aws"], {"amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de",
                                   "amazon.in", "amazonaws.com", "amazonses.com"}),
    "google": (["google", "gmail", "youtube"], {"google.com", "youtube.com", "googlemail.com"}),
    "netflix": (["netflix"], {"netflix.com"}),
    "facebook": (["facebook", "meta"], {"facebook.com", "facebookmail.com", "meta.com"}),
    "instagram": (["instagram"], {"instagram.com"}),
    "linkedin": (["linkedin"], {"linkedin.com"}),
    "dropbox": (["dropbox"], {"dropbox.com", "dropboxmail.com"}),
    "docusign": (["docusign"], {"docusign.com", "docusign.net"}),
    "adobe": (["adobe"], {"adobe.com"}),
    "zoom": (["zoom"], {"zoom.us"}),
    "github": (["github"], {"github.com"}),
    "walmart": (["walmart"], {"walmart.com"}),
    "coinbase": (["coinbase"], {"coinbase.com"}),
    "dhl": (["dhl"], {"dhl.com", "dhl.de"}),
    "fedex": (["fedex"], {"fedex.com"}),
    "ups": (["ups", "united parcel service"], {"ups.com"}),
    "usps": (["usps", "postal service"], {"usps.com", "usps.gov"}),
    "irs": (["irs", "internal revenue service"], {"irs.gov"}),
    "chase": (["chase"], {"chase.com", "jpmorgan.com", "jpmorganchase.com"}),
    "wellsfargo": (["wells fargo", "wellsfargo"], {"wellsfargo.com"}),
    "bankofamerica": (["bank of america", "bankofamerica"], {"bankofamerica.com", "bofa.com"}),
    "citibank": (["citibank", "citi bank", "citi"], {"citi.com", "citibank.com"}),
    "americanexpress": (["american express", "amex"], {"americanexpress.com", "aexp.com"}),
}

FREE_MAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "yahoo.com", "ymail.com", "outlook.com", "hotmail.com",
    "live.com", "msn.com", "aol.com", "icloud.com", "me.com", "protonmail.com", "proton.me",
    "mail.com", "gmx.com", "zoho.com", "yandex.com", "yandex.ru",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "click", "link", "tk", "ml", "ga", "cf", "gq", "work", "support",
    "country", "kim", "loan", "review", "men", "download", "stream", "gdn", "racing", "win",
    "bid", "party", "science", "date", "faith", "accountant", "cricket", "icu", "cyou", "rest",
}

# Words in a display name that imply an official/corporate sender
OFFICIAL_WORDS = [
    "support", "security", "admin", "administrator", "billing", "helpdesk", "help desk",
    "service desk", "account team", "accounts", "payroll", "it department", "it team",
    "customer service", "verification", "noreply", "no-reply",
]

# characters commonly swapped to imitate letters
_LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})

_EMAIL_IN_TEXT_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_DOMAIN_IN_TEXT_RE = re.compile(r"\b((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b")
_IPV4_RE = re.compile(r"^\[?(\d{1,3}\.){3}\d{1,3}\]?$")

def levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]

def _normalize_lookalike(text):
    return text.translate(_LEET).replace("rn", "m").replace("vv", "w")

def _split_pieces(label):
    return [p for p in re.split(r"[-_]", label) if p]

def _is_legit_for(brand, root):
    return root in BRANDS[brand][1]

def _any_brand_domain(root):
    return any(root in legit for _, legit in BRANDS.values())

def _brands_in_display_name(display):
    text = display.lower()
    found = []
    for brand, (aliases, _) in BRANDS.items():
        for alias in aliases:
            if re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", text):
                found.append(brand)
                break
    return found

def _brand_in_label(label):
    """Return a brand if `label` is/contains one in an impersonating way (not an exact legit match)."""
    for brand in BRANDS:
        pieces = _split_pieces(label)
        if brand in pieces:
            return brand, "contains"
        if len(brand) >= 6 and (label.startswith(brand) or label.endswith(brand)):
            return brand, "contains"
    return None, None


def _lookalike_of(label):
    """Return a brand that `label` imitates via character swaps or small typos."""
    for piece in _split_pieces(label) + [label]:
        norm = _normalize_lookalike(piece)
        for brand in BRANDS:
            if piece == brand:
                continue
            if norm == brand:
                return brand
            if len(brand) >= 6:
                max_dist = 1 if len(brand) < 9 else 2
                if levenshtein(norm, brand) <= max_dist and abs(len(norm) - len(brand)) <= max_dist:
                    return brand
    return None

def _analyze_domain(domain, label_prefix):
    strong, weak = [], []
    domain = domain.lower().strip(".")
    if not domain:
        return strong, weak

    if _IPV4_RE.match(domain):
        strong.append(f"{label_prefix}address uses a raw IP address ({domain}) instead of a domain name.")
        return strong, weak

    if "xn--" in domain:
        strong.append(f"{label_prefix}domain '{domain}' uses punycode (possible lookalike/homograph domain).")
    elif any(ord(ch) > 127 for ch in domain):
        strong.append(f"{label_prefix}domain '{domain}' contains non-ASCII characters (possible homograph attack).")

    root = get_root_domain(domain)
    root_label = root.split(".")[0]
    sub = domain[: -len(root)].strip(".") if domain.endswith(root) else ""
    sub_labels = [s for s in sub.split(".") if s]
    tld = domain.rsplit(".", 1)[-1]

    if not _any_brand_domain(root):
        # brand name in the registrable label, e.g. paypal-secure.com
        brand, _ = _brand_in_label(root_label)
        lookalike = None if brand else _lookalike_of(root_label)
        if brand:
            strong.append(f"{label_prefix}domain '{root}' includes the brand name '{brand}' but is not an official {brand} domain.")
        elif lookalike:
            strong.append(f"{label_prefix}domain '{root}' looks like a misspelling/imitation of '{lookalike}'.")
        else:
            # brand in a subdomain of an unrelated domain, e.g. paypal.secure-login.example.com
            for s in sub_labels:
                brand, _ = _brand_in_label(s)
                if brand:
                    strong.append(f"{label_prefix}domain '{domain}' uses '{brand}' in a subdomain of unrelated domain '{root}'.")
                    break

    if tld in SUSPICIOUS_TLDS:
        weak.append(f"{label_prefix}domain uses a top-level domain commonly abused for spam/phishing (.{tld}).")
    if len(sub_labels) >= 3:
        weak.append(f"{label_prefix}domain '{domain}' has an unusually large number of subdomains.")
    if domain.count("-") >= 3:
        weak.append(f"{label_prefix}domain '{domain}' contains many hyphens.")
    if sum(ch.isdigit() for ch in root_label) >= 4:
        weak.append(f"{label_prefix}domain '{root}' contains many digits.")
    return strong, weak

def check_suspicious_address(msg):
    'analyzing the From (and Reply-To) addresses'
    strong, weak = [], []

    display, address = parseaddr(str(msg["From"] or ""))
    if not address or "@" not in address:
        return make_result(NAME, "low", ["Could not find a sender address in the From header."])

    local, domain = address.rsplit("@", 1)
    domain = domain.lower()
    root = get_root_domain(domain)

    # --- display-name rules ---
    if display:
        for m in _EMAIL_IN_TEXT_RE.finditer(display):
            shown_root = get_root_domain(m.group(1))
            if shown_root != root:
                strong.append(f"Display name shows the address '{m.group(0)}' but the email actually comes from '{address}'.")
        for m in _DOMAIN_IN_TEXT_RE.finditer(_EMAIL_IN_TEXT_RE.sub("", display)):
            shown_root = get_root_domain(m.group(1))
            if shown_root != root:
                strong.append(f"Display name mentions the domain '{m.group(1)}' but the email comes from '{domain}'.")

        for brand in _brands_in_display_name(display):
            if not _is_legit_for(brand, root):
                if root in FREE_MAIL_DOMAINS:
                    strong.append(f"Display name claims to be '{brand}' but the email was sent from a free email service ({domain}).")
                else:
                    strong.append(f"Display name claims to be '{brand}' but the sender domain '{domain}' is not an official {brand} domain.")

        if root in FREE_MAIL_DOMAINS:
            lowered = display.lower()
            if any(w in lowered for w in OFFICIAL_WORDS):
                weak.append(f"Display name looks like an official/corporate sender ('{display}') but uses a free email service ({domain}).")

    # --- domain rules ---
    s, w = _analyze_domain(domain, "Sender ")
    strong += s
    weak += w

    # --- local part rules ---
    if len(local) > 25:
        weak.append(f"Sender username is unusually long ({len(local)} characters).")
    if sum(ch.isdigit() for ch in local) >= 8:
        weak.append("Sender username contains many digits, which can indicate an auto-generated address.")

    # --- Reply-To domain quality rules (mismatch itself is handled by reply_to_det.py) ---
    _, reply_address = parseaddr(str(msg.get("Reply-To") or ""))
    if reply_address and "@" in reply_address:
        reply_domain = reply_address.rsplit("@", 1)[1].lower()
        if get_root_domain(reply_domain) != root:
            s, w = _analyze_domain(reply_domain, "Reply-To ")
            strong += s
            weak += w

    # de-duplicate while keeping order
    strong = list(dict.fromkeys(strong))
    weak = list(dict.fromkeys(weak))

    if strong:
        return make_result(NAME, "medium", strong + weak)
    if weak:
        return make_result(NAME, "low", weak)
    return make_result(NAME, "none", [])
