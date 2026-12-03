def extract_email_body(email_msg):
    body = ""

    if email_msg.is_multipart():
        for part in email_msg.walk():
            if part.get_content_type() == "text/plain":
                payload = part.get_payload(decode=True)

                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    body += payload.decode(charset, errors="replace")

    else:
        payload = email_msg.get_payload(decode=True)

        if payload:
            charset = email_msg.get_content_charset() or "utf-8"
            body = payload.decode(
                email_msg.get_content_charset() or "utf-8",
                errors="replace"
            )

    return body


def check_urgency(email_msg):

    urgency_phrases = [
        "immediately",
        "urgent",
        "action required",
        "act now",
        "within 24 hours",
        "expires today",
        "limited time",
        "account suspended",
        "account terminated",
        "account disabled",
        "unauthorized access",
        "security alert",
        "account compromised",
        "permanently deleted",
        "lose access",
        "service interruption",
        "final warning",
        "failure to comply",
        "mandatory verification"
    ]

    email_body = extract_email_body(email_msg).lower()
    subject = email_msg.get("Subject", "").lower()

    # Check both subject and body
    email_content = subject + " " + email_body

    detected_phrases = []

    for phrase in urgency_phrases:
        if phrase in email_content:
            detected_phrases.append(phrase)

    return detected_phrases