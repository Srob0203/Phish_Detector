import sys
from email import policy
from email.parser import BytesParser
from return_path_det import check_return_path
from urgency_det import check_urgency
from reply_to_det import check_reply_to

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
        urgency_results = check_urgency(email_text_raw)

        
        if urgency_results:
            print("Urgency indicators detected:")
        for phrase in urgency_results:
            print(f"- {phrase}")
        else:
            print("No urgency indicators detected.")

        reply_to_result = check_reply_to(email_text_raw)

        print("REPLY-TO ANALYSIS:", reply_to_result)
       
    else:
        print("Usage: python driver.py <email_file>")