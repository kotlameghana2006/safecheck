"""Runs the whole scanner on known links. Usage: python check_real.py"""
from app import scan_link

SAFE = [
    "https://github.com/login",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://stackoverflow.com/questions",
    "https://docs.python.org/3/library/sqlite3.html",
    "https://timesofindia.indiatimes.com",
    "https://www.apollotyres.com",
    "https://www.irctc.co.in/nget/train-search",
    "https://www.linkedin.com/feed/",
]
BAD = [
    "http://amaz0n-offer.example/claim-gift",
    "http://flpkart-login.example/verify",
    "https://paytm-kyc-verify.example/login",
    "https://sbi-secure-update.example/account",
    "http://192.0.2.1/login/verify",
]

false_alarms = missed = 0
for url, is_bad in [(u, False) for u in SAFE] + [(u, True) for u in BAD]:
    result = scan_link(url, "ecommerce")
    flagged = result["verdict"] != "Safe"
    false_alarms += flagged and not is_bad
    missed += is_bad and not flagged
    mark = "OK  " if flagged == is_bad else "FAIL"
    print(f"{mark} {result['verdict']:<10} ML={result.get('ml_probability')}  {url}")

print(f"\nFalse alarms: {false_alarms}/{len(SAFE)}   Missed: {missed}/{len(BAD)}")