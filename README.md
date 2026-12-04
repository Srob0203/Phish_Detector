# Phish_Detector
Python-based scanner that takes in an email and determines the likelihood of it being a phishing attempt.

## Evaluations & Weights
- Spelling Errors: Low (planned)
- Suspicious Address: Medium
- Requesting Information: Medium
- Suspicious Links/Attachments: High (planned)
- Return Path: High
- Sense of Urgency/Threat: Medium
- Reply-To Mismatch: Medium

## Implemented Checks
- **Return Path** (`return_path_det.py`): compares `Return-Path` root domain against `From` root domain.
- **Suspicious Address** (`suspicious_address_det.py`): display-name spoofing, brand impersonation, lookalike/punycode domains, suspicious TLDs, free-mail spoofing.
- **Requesting Sensitive Information** (`sensitive_info_det.py`): detects requests for passwords, card/bank details, SSN, one-time codes, etc.
- **Sense of Urgency / Threat** (`urgency_det.py`): scans subject and body for urgent/threatening phishing language.
- **Reply-To Address** (`reply_to_det.py`): detects when `Reply-To` domain differs from `From` domain.
- **HTML Anchor** (`link_comparator_det.py`): detects when a text is embedded with a link and the text does not match the link.

`scoring.py` runs all checks and combines them into an overall likelihood (`Low`, `Medium`, or `High`) with a 0–100 score and per-check reasons.

## Usage

### Web Interface (Flask)
```bash
pip install -r requirements.txt
python app.py
```
Then open `http://127.0.0.1:5000` to upload an `.eml`/`.msg` file or paste raw email text.

### Command Line
```bash
python driver.py sample_emails/spoofed_paypal.eml
```

### Tests
```bash
python -m unittest
```
