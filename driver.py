import sys
from email import policy
from email.parser import BytesParser
from return_path_det import check_return_path
if __name__ == "__main__":
   

    if len(sys.argv) > 1:
        email_file = sys.argv[1]
        with open(email_file, "rb") as f:
            email_text_raw = BytesParser(policy=policy.default).parse(f)
            email_text = email_text_raw.as_string()
        print("RAW:", email_text_raw.raw_items())
        print("DECODED:", email_text_raw["Return-Path"])
        result = check_return_path(email_text_raw)
        print(result)
    else:
        print("Usage: python driver.py <email_file>")