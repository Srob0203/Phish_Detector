import sys

from email_loader import EmailLoadError, load_email
from scoring import analyze_email, format_report

def print_usage():
    print("To use detector in command line: python driver.py <email_file.eml|email_file.msg>")
    print("Or launch the web interface with: python app.py")

def scan_file(email_path):
    # 1. Load and parse the .eml or .msg file into an EmailMessage object
    try:
        email_msg = load_email(email_path)
    except EmailLoadError as err:
        print(f"Error loading email: {err}")
        return 1

    # 2. Run all detectors (Return-Path, Suspicious Address, Sensitive Info, Urgency, Reply-To)
    analysis = analyze_email(email_msg)

    # 3. Print the combined phishing likelihood score and per-check breakdown
    print(format_report(analysis))
    return 0


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    #if they just ran the driver file this tells a user how to actually run it
    if len(args) != 1:
        print_usage()
        return 1
    return scan_file(args[0])


if __name__ == "__main__":
    sys.exit(main())
