from email.utils import parseaddr

def check_reply_to(email_text):

    from_header = email_text.get("From")
    reply_to_header = email_text.get("Reply-To")

    # Check whether headers exist
    if not from_header:
        return {"status": "From header unavailable"}

    if not reply_to_header:
        return {"status": "Reply-To header unavailable"}

    # Extract email addresses
    from_address = parseaddr(from_header)[1]
    reply_address = parseaddr(reply_to_header)[1]

    if not from_address or not reply_address:
        return {"status": "Invalid email address format"}

    # Extract domains
    from_domain = from_address.split("@")[-1].lower()
    reply_domain = reply_address.split("@")[-1].lower()

    # Compare domains
    if from_domain != reply_domain:
        return {
            "status": "Mismatch",
            "from_domain": from_domain,
            "reply_to_domain": reply_domain
        }

    return {
        "status": "Match",
        "from_domain": from_domain,
        "reply_to_domain": reply_domain
    }
