#take in a processed email text file as input and determine if return path is equal to address path
#For example if email has return path "example.com" and address path "example.com", it is considered OK. Otherwise escalate ranking
#extract from "Return-Path:" @domain.com and compare to the extracted part of address: "@domain.com"
import re

def check_return_path(email_text):
    return_path = None
    address_path = None

    return_path_header = email_text.get("Return-Path")

    if return_path_header:
        return_path_match = re.search(
        r'@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})',
        return_path_header
        )

        if return_path_match:
            return_path = return_path_match.group()
    else:
        return_path = None
        return "NO RETURN PATH"
    address_match = re.search(r'@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', email_text["From"])
    
    address_path=get_root_domain(address_match.group()) if address_match else None
    return_path = get_root_domain(return_path) if return_path else None

    print("ADDRESS PATH:", address_path)
    print("RETURN PATH:", return_path)
    #if address_match:
        #address_path = address_match.group()
    

    if return_path and address_path and return_path == address_path:
        return "OK"
    else:
        return "ESCALATE"

def get_root_domain(email_domain):
    domain = email_domain.lstrip("@").lower()
    parts = domain.split(".")
    return ".".join(parts[-2:])