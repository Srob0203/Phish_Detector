"""Detection for emails that ask for sensitive information
Flags sentences that contain both a request phrase such as "confirm", "provide", or "enter your" and a sensitive term like "password", 
or specific direct patterns like "verify your account".
"""
import re
from urllib.parse import urlparse
from common import make_result
from email_loader import get_body_text, get_links

NAME = "Requesting Sensitive Information"

SENSITIVE_TERMS = {
    "credentials": [
        r"passwords?", r"pass ?codes?", r"user ?names?", r"log-?in (?:details|credentials|info\w*)",
        r"credentials", r"security questions?", r"security answers?",
    ],
    "financial": [
        r"credit card", r"debit card", r"card number", r"cvv2?", r"cvc", r"card verification",
        r"bank account", r"account number", r"routing number", r"iban", r"swift code",
        r"wire transfer", r"gift cards?", r"payment (?:details|information|info)",
        r"billing (?:details|information|info)", r"bitcoin", r"crypto(?:currency)? wallet", r"seed phrase",
    ],
    "identity": [
        r"ssn", r"social security(?: number)?", r"tax id", r"date of birth", r"dob", r"birth ?date",
        r"passport(?: number)?", r"driver'?s licen[sc]e", r"national id", r"mother'?s maiden name",
    ],
    "codes": [
        r"one[- ]time (?:code|password|passcode)", r"verification code", r"security code",
        r"2fa", r"two[- ]factor", r"mfa", r"otp", r"pin(?: number| code)?",
    ],
}

REQUEST_PHRASES = [
    r"provide", r"confirm", r"verify", r"validate", r"update", r"re-?enter", r"enter",
    r"submit", r"send(?: us| me)?", r"reply with", r"respond with", r"share", r"supply",
    r"give (?:us|me)", r"fill (?:in|out)", r"disclose", r"type in", r"need(?: to see)? your",
    r"require(?:s|d)? your", r"must (?:provide|confirm|verify|update)",
]

DIRECT_PATTERNS = [
    r"verify your (?:account|identity|email|information|details|login)",
    r"confirm your (?:account|identity|email|information|details|login|password)",
    r"(?:update|validate|re-?activate|restore|unlock) your (?:account|billing|payment|password|information)",
    r"your account (?:has been|will be|is) (?:suspended|locked|limited|disabled|closed|compromised)",
    r"log ?in to (?:verify|confirm|restore|unlock|secure)",
    r"sign ?in to (?:verify|confirm|restore|unlock|secure)",
]

# URL keywords suggesting a credential-harvesting page
LOGIN_URL_WORDS = ("login", "log-in", "signin", "sign-in", "verify", "verification", "secure",
                   "account", "update", "confirm", "password", "auth", "webscr", "unlock", "restore")

_TERM_RES = {
    cat: re.compile(r"(?<![a-z0-9])(?:" + "|".join(patterns) + r")(?![a-z0-9])", re.IGNORECASE)
    for cat, patterns in SENSITIVE_TERMS.items()
}
_REQUEST_RE = re.compile(r"(?<![a-z0-9])(?:" + "|".join(REQUEST_PHRASES) + r")(?![a-z0-9])", re.IGNORECASE)
_DIRECT_RE = re.compile("|".join(f"(?:{p})" for p in DIRECT_PATTERNS), re.IGNORECASE)
_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|[\r\n]+")


def _find_terms(sentence):
    found = {}
    for cat, regex in _TERM_RES.items():
        matches = {m.group(0).lower() for m in regex.finditer(sentence)}
        if matches:
            found[cat] = matches
    return found

def _excerpt(sentence, limit=140):
    sentence = " ".join(sentence.split())
    return sentence if len(sentence) <= limit else sentence[: limit - 3] + "..."

def _login_links(links):
    hits = []
    for link in links:
        parsed = urlparse(link if "//" in link else "//" + link)
        text = (parsed.path + "?" + parsed.query).lower()
        if any(word in text for word in LOGIN_URL_WORDS):
            hits.append(link)
    return hits

def check_sensitive_info(msg):
    text = f"{msg['Subject'] or ''}\n{get_body_text(msg)}"
    request_reasons = []
    term_only = {}

    for sentence in filter(None, (s.strip() for s in _SENTENCE_SPLIT_RE.split(text))):
        terms = _find_terms(sentence)
        has_request = bool(_REQUEST_RE.search(sentence))
        direct = _DIRECT_RE.search(sentence)

        if terms and has_request:
            all_terms = sorted(t for ts in terms.values() for t in ts)
            request_reasons.append(f"Asks for sensitive information ({', '.join(all_terms)}): \"{_excerpt(sentence)}\"")
        elif direct:
            request_reasons.append(f"Prompts you to verify/confirm account details: \"{_excerpt(sentence)}\"")
        elif terms:
            for cat, ts in terms.items():
                term_only.setdefault(cat, set()).update(ts)

    login_links = _login_links(get_links(msg))
    link_reason = None
    if login_links:
        link_reason = f"Contains a link that looks like a login/verification page: {login_links[0]}"

    if request_reasons:
        reasons = list(dict.fromkeys(request_reasons))
        if link_reason:
            reasons.append(link_reason)
        return make_result(NAME, "medium", reasons)

    if term_only:
        mentioned = sorted(t for ts in term_only.values() for t in ts)
        reasons = [f"Mentions sensitive terms ({', '.join(mentioned)}) but does not clearly ask for them."]
        if link_reason:
            reasons.append(link_reason)
            return make_result(NAME, "medium", reasons)
        return make_result(NAME, "low", reasons)

    return make_result(NAME, "none", [])
