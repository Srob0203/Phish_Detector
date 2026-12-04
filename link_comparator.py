from re import findall
from common import make_result

"""
Input: Email
Output: Result specifying severity and reasons

Takes in an email and checks for all the HTML anchor types. States a severity based on wether the links are truthful or not
"""
def email_comparator(email_name):
    # Find the html content on the email
    html_content = None

    for part in email_name.walk():
        if part.get_content_type() == "text/html":
            html_content = part.get_content()
            break

    if not html_content:
        return make_result(
            "HTML anchor",
            "low",
            ["No HTML content found."]
        )

    # Find all the anchors in the HTML
    find_anchors = findall(r'<a\b[^>]*(?:originalsrc|href)=["\'][^"\']*["\'][^>]*>.*?</a>', html_content)
    reasons = []
    severities = []
    total = 0

    # For every anchor found
    for anchor in find_anchors:
        # Find the text that is shown to a user on the email
        shown = findall(r'>([^<]*)<', anchor)[0].strip()
        if not shown:
            continue

        # Find what link it the shown text points to.
        shown_links = findall(r'(?:https?://)?(?:www\.)?[\w-]+(?:\.[\w-]+)+(?:[/?#][^\s"<>]*)?', shown)
        original_link = findall(r'originalsrc="([^"\']*)"', anchor)
        new_link = findall(r'href="([^"\']*)"', anchor)

        # Outlook can add originalsrc as protection, but the comparator focuses on the original link that was embedded
        if original_link:
            link_to_compare = original_link[0]

        # Gmail directly add the link as href so it does not have a originalsrc
        elif new_link:
            link_to_compare = new_link[0]

        # If there was not link, move to the next anchor
        else:
            continue

        number_of_shown_links = len(shown_links)

        # If the embedded text does not show a link, show what the link is supposed to show. Links can be low so it is cut off for formatting reasons
        if number_of_shown_links == 0:
            reasons.append(f"{shown[:90] + '...' if len(shown) > 90 else shown} leads to {link_to_compare[:90] + '...' if len(link_to_compare) > 90 else link_to_compare}.")
            severities.append('low')
            total += 0.5

        # If there are multiple links but they are all part of one big link, show what that link is compared to the other links. Links can be low so it is cut off for formatting reasons
        elif number_of_shown_links > 1:
            reasons.append(f"{shown[:90] + '...' if len(shown) > 90 else shown} has multiple links, but it leads to {link_to_compare[:90] + '...' if len(link_to_compare) > 90 else link_to_compare}")
            severities.append('high')
            total += 1.5

        # If there is only one link
        else:
            # If the link leads to where it says it lead to, no flag error is raised
            if shown_links[0] == link_to_compare:
                continue

            # If the link leads somewhere else, raise a flag. Links can be low so it is cut off for formatting reasons
            else:
                reasons.append(f"The shown link is\n\n{shown_links[0][:90] + '...' if len(shown_links[0]) > 90 else shown_links[0]}. It does not match the original link {link_to_compare[:90] + '...' if len(link_to_compare) > 90 else link_to_compare[:90]}")
                severities.append('high')
                total += 1.5

    percentage = 0
    # Calculate the percentage based on the severities found and determine the severity of the whole email
    if severities:
        percentage = total / (len(severities) * 1.5)

    if percentage == 0:
        severity = 'none'
    elif percentage <= 0.33:
        severity = 'low'
    elif percentage <= 0.66:
        severity = 'medium'
    else:
        severity = 'high'

    # Return the results found
    return make_result(
        "HTML anchor",
        severity,
        reasons
    )
