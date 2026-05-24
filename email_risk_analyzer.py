import re

def analyze_email(email_text):
    risk_score = 0
    warnings = []

    # Suspicious urgent phrases
    urgent_keywords = [
        "urgent", "immediately", "act now", "verify now",
        "limited time", "account suspended", "click now",
        "confirm your identity", "final warning"
    ]

    # Sensitive information requests
    sensitive_keywords = [
        "password", "otp", "credit card", "bank account",
        "cvv", "social security", "pin", "login credentials"
    ]

    # Check for urgent language
    for word in urgent_keywords:
        if word.lower() in email_text.lower():
            risk_score += 1
            warnings.append(f"Suspicious urgency detected: '{word}'")

    # Check for sensitive data requests
    for word in sensitive_keywords:
        if word.lower() in email_text.lower():
            risk_score += 2
            warnings.append(f"Sensitive information request detected: '{word}'")

    # Detect URLs
    url_pattern = r"https?://[^\s]+|www\.[^\s]+"
    links = re.findall(url_pattern, email_text)

    if links:
        for link in links:
            risk_score += 1

            # Flag shortened links
            suspicious_domains = [
                "bit.ly", "tinyurl.com", "goo.gl", "t.co"
            ]

            if any(domain in link for domain in suspicious_domains):
                warnings.append(f"Suspicious shortened link found: {link}")
                risk_score += 2
            else:
                warnings.append(f"Link detected: {link}")

    # Risk classification
    if risk_score <= 2:
        risk_level = "Low Risk"
    elif risk_score <= 5:
        risk_level = "Medium Risk"
    else:
        risk_level = "High Risk"

    return risk_level, warnings


# Main program
email_content = input("Paste email content:\n")

risk, issues = analyze_email(email_content)

print("\nEmail Risk Level:", risk)

if issues:
    print("\nWarnings:")
    for issue in issues:
        print("-", issue)
else:
    print("No suspicious patterns detected.")