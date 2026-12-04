import os
import re
import tempfile
from email import message_from_string, policy
from email.message import EmailMessage
from email.parser import BytesParser
from html.parser import HTMLParser

class EmailLoadError(Exception):
    'handling errors when loading emails'


def load_email(path):
    ext = os.path.splitext(path)[1].lower()
    if ext == ".eml":
        return _load_eml(path)
    if ext == ".msg":
        return _load_msg(path)
    raise EmailLoadError(f"Unsupported file type '{ext}'. Please choose a .eml or .msg file.")

def load_email_from_string(raw_text):
    if not raw_text or not raw_text.strip():
        raise EmailLoadError("Email content is empty.")
    return message_from_string(raw_text, policy=policy.default)

def load_email_from_bytes(data, filename):
    ext = os.path.splitext(filename or "")[1].lower()
    if ext == ".eml":
        return BytesParser(policy=policy.default).parsebytes(data)
    if ext == ".msg":
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(suffix=".msg", delete=False) as tmp:
                tmp.write(data)
                tmp_path = tmp.name
            return _load_msg(tmp_path)
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
    raise EmailLoadError(f"Unsupported file type '{ext}'. Please upload a .eml or .msg file.")

def _load_eml(path):
    try:
        with open(path, "rb") as f:
            return BytesParser(policy=policy.default).parse(f)
    except OSError as e:
        raise EmailLoadError(f"Could not read file: {e}") from e

def _clean_header_value(value):
    return re.sub(r"\s*[\r\n]+\s*", " ", str(value)).strip()

def _load_msg(path):
    try:
        import extract_msg
    except ImportError as e:
        raise EmailLoadError(
            "Reading .msg files requires the 'extract-msg' package.\n"
            "Install it with:  pip install extract-msg"
        ) from e

    try:
        msg_file = extract_msg.Message(path)
    except Exception as e:  # extract_msg raises various exception types
        raise EmailLoadError(f"Could not parse .msg file: {e}") from e

    try:
        em = EmailMessage()
        # Copy the transport headers (Return-Path, From, Reply-To, Received, ...) if present.
        header = getattr(msg_file, "header", None)
        if header is not None and hasattr(header, "items"):
            for key, value in header.items():
                try:
                    em[key] = _clean_header_value(value)
                except Exception:
                    continue  # skip headers that can't be represented

        # Fall back to the MAPI properties when headers are missing.
        if "From" not in em and getattr(msg_file, "sender", None):
            em["From"] = _clean_header_value(msg_file.sender)
        if "Subject" not in em and getattr(msg_file, "subject", None):
            em["Subject"] = _clean_header_value(msg_file.subject)
        if "To" not in em and getattr(msg_file, "to", None):
            em["To"] = _clean_header_value(msg_file.to)

        plain = msg_file.body or ""
        html_body = msg_file.htmlBody
        if isinstance(html_body, bytes):
            html_body = html_body.decode("utf-8", errors="replace")
        html_body = html_body or ""

        if plain and html_body:
            em.set_content(plain)
            em.add_alternative(html_body, subtype="html")
        elif html_body:
            em.set_content(html_body, subtype="html")
        else:
            em.set_content(plain)
        return em
    finally:
        try:
            msg_file.close()
        except Exception:
            pass

class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []
        self.links = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "a":
            for name, value in attrs:
                if name == "href" and value:
                    self.links.append(value)
        elif tag in ("br", "p", "div", "tr", "li"):
            self.parts.append(" ")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)

def _html_to_text(html_text):
    parser = _TextExtractor()
    try:
        parser.feed(html_text)
        parser.close()
    except Exception:
        pass
    return re.sub(r"\s+", " ", "".join(parser.parts)).strip(), parser.links

def _part_text(part):
    try:
        return part.get_content()
    except Exception:
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            return payload.decode("utf-8", errors="replace")
        return str(part.get_payload() or "")

def get_body_text(msg):
    plain_part = msg.get_body(preferencelist=("plain",))
    if plain_part is not None:
        text = _part_text(plain_part).strip()
        if text:
            return text
    html_part = msg.get_body(preferencelist=("html",))
    if html_part is not None:
        text, _ = _html_to_text(_part_text(html_part))
        return text
    return ""


_URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)

def get_links(msg):
    """Return all URLs found in the body (plain text and HTML hrefs)."""
    links = []
    for pref in ("plain", "html"):
        part = msg.get_body(preferencelist=(pref,))
        if part is None or part.get_content_type() != f"text/{pref}":
            continue
        content = _part_text(part)
        links.extend(_URL_RE.findall(content))
        if pref == "html":
            _, hrefs = _html_to_text(content)
            links.extend(hrefs)
    seen = set()
    unique = []
    for link in links:
        if link not in seen:
            seen.add(link)
            unique.append(link)
    return unique
