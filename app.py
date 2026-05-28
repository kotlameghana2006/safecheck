import socket
import ssl
from collections import deque
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from flask import Flask, jsonify, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

SCAN_HISTORY = deque(maxlen=30)

SECTOR_RESOURCES = {
    "ecommerce": [
        {"name": "Amazon India", "domain": "amazon.in", "url": "https://www.amazon.in"},
        {"name": "Flipkart", "domain": "flipkart.com", "url": "https://www.flipkart.com"},
        {"name": "Myntra", "domain": "myntra.com", "url": "https://www.myntra.com"},
        {"name": "Meesho", "domain": "meesho.com", "url": "https://www.meesho.com"},
    ],
    "healthcare": [
        {"name": "Apollo Hospitals", "domain": "apollohospitals.com", "url": "https://www.apollohospitals.com"},
        {"name": "Practo", "domain": "practo.com", "url": "https://www.practo.com"},
        {"name": "Tata 1mg", "domain": "1mg.com", "url": "https://www.1mg.com"},
    ],
    "education": [
        {"name": "NPTEL", "domain": "nptel.ac.in", "url": "https://nptel.ac.in"},
        {"name": "Coursera", "domain": "coursera.org", "url": "https://www.coursera.org"},
        {"name": "Khan Academy", "domain": "khanacademy.org", "url": "https://www.khanacademy.org"},
    ],
    "government": [
        {"name": "India Portal", "domain": "india.gov.in", "url": "https://www.india.gov.in"},
        {"name": "DigiLocker", "domain": "digilocker.gov.in", "url": "https://www.digilocker.gov.in"},
        {"name": "Passport Seva", "domain": "passportindia.gov.in", "url": "https://www.passportindia.gov.in"},
    ],
}

BRAND_KEYWORDS = {
    "amazon.in": ["amazon", "amaz0n", "amzon", "amazonn"],
    "flipkart.com": ["flipkart", "flpkart", "flipkrt", "fiipkart"],
    "myntra.com": ["myntra", "mynttra", "myntrra", "myntraa"],
    "meesho.com": ["meesho", "mesho", "meeshoo", "meesho-shop"],
    "apollohospitals.com": ["apollo", "apollohospital", "apollo-hospital", "apollohospitals"],
    "practo.com": ["practo", "practo-care", "practto"],
    "1mg.com": ["1mg", "tata1mg", "tata-1mg", "onemg"],
    "nptel.ac.in": ["nptel"],
    "coursera.org": ["coursera", "coursera-free"],
    "khanacademy.org": ["khanacademy", "khan-academy"],
    "india.gov.in": ["india-gov", "indiagov", "india"],
    "digilocker.gov.in": ["digilocker", "digi-locker"],
    "passportindia.gov.in": ["passportindia", "passport-seva", "passportindia-gov"],
}

RISKY_TLDS = {
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "country",
    "stream",
    "gq",
    "tk",
    "ml",
    "cf",
    "work",
    "cam",
    "rest",
}

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
}

SUSPICIOUS_WORDS = {
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "password",
    "free",
    "offer",
    "gift",
    "claim",
    "refund",
    "kyc",
    "support",
}

AWARENESS_TIPS = [
    "Check the real domain before entering passwords or OTPs.",
    "Do not trust links only because they contain a brand name.",
    "Avoid shortened links when the final destination is unclear.",
    "Be careful with urgent messages asking for KYC, refunds, rewards, or account verification.",
    "Prefer typing healthcare and government website addresses yourself.",
    "HTTPS is important, but HTTPS alone does not prove a website is genuine.",
]


def normalize_url(raw_url):
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", None
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    return cleaned, urlparse(cleaned)


def host_without_www(host):
    host = (host or "").lower().strip(".")
    return host[4:] if host.startswith("www.") else host


def is_ip_address(host):
    parts = host.split(".")
    return len(parts) == 4 and all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "ac", "gov", "nic", "edu"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def tld_of(host):
    return host.rsplit(".", 1)[-1] if "." in host else ""


def all_known_domains():
    domains = {}
    for resources in SECTOR_RESOURCES.values():
        for item in resources:
            domains[item["domain"]] = item
    return domains


def looks_like_brand(host, brand_terms):
    compact_host = host.replace("-", "").replace(".", "")
    for term in brand_terms:
        compact_term = term.replace("-", "").replace(".", "")
        if compact_term in compact_host:
            return True
        for label in host.split("."):
            similarity = SequenceMatcher(None, label, compact_term).ratio()
            if similarity >= 0.78:
                return True
    return False


def live_site_checks(normalized_url, host):
    checks = {
        "dns_resolved": False,
        "ip_address": None,
        "http_status": None,
        "reachable": False,
        "ssl_valid": None,
        "notes": [],
    }

    try:
        ip_address = socket.gethostbyname(host)
        checks["dns_resolved"] = True
        checks["ip_address"] = ip_address
        checks["notes"].append(f"Live DNS resolved to {ip_address}")
    except OSError:
        checks["notes"].append("Live DNS lookup failed")
        return checks

    parsed = urlparse(normalized_url)
    if parsed.scheme == "https":
        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=4) as sock:
                with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                    secure_sock.getpeercert()
            checks["ssl_valid"] = True
            checks["notes"].append("SSL certificate is valid")
        except OSError:
            checks["ssl_valid"] = False
            checks["notes"].append("SSL certificate check failed")

    try:
        request = Request(
            normalized_url,
            method="HEAD",
            headers={"User-Agent": "SafeCheckScanner/1.0"},
        )
        with urlopen(request, timeout=5) as response:
            checks["http_status"] = response.status
            checks["reachable"] = 200 <= response.status < 400
            checks["notes"].append(f"Website responded with HTTP {response.status}")
    except Exception:
        try:
            request = Request(
                normalized_url,
                headers={"User-Agent": "SafeCheckScanner/1.0"},
            )
            with urlopen(request, timeout=5) as response:
                checks["http_status"] = response.status
                checks["reachable"] = 200 <= response.status < 400
                checks["notes"].append(f"Website responded with HTTP {response.status}")
        except Exception:
            checks["notes"].append("Website did not respond during live check")

    return checks


def scan_link(raw_url, sector):
    normalized, parsed = normalize_url(raw_url)
    resources = SECTOR_RESOURCES.get(sector, [])

    if not parsed or not parsed.netloc:
        return {
            "verdict": "Suspicious",
            "score": 25,
            "reasons": ["Invalid or empty URL", "Heuristic scan flagged domain"],
            "official_url": None,
            "recommendations": resources,
            "checked_url": raw_url,
        }

    host = host_without_www(parsed.hostname or "")
    base_domain = registered_domain(host)
    reasons = []
    risk_score = 0
    official_url = None
    trusted_domains = {item["domain"]: item for item in resources}
    known_domains = all_known_domains()
    live_checks = {}

    if base_domain in known_domains and parsed.scheme == "https":
        item = known_domains[base_domain]
        return {
            "verdict": "Safe",
            "score": 0,
            "reasons": [
                "Domain matches the official trusted website",
                "HTTPS is enabled",
                "No brand impersonation pattern detected",
            ],
            "official_url": item["url"],
            "recommendations": resources,
            "checked_url": normalized,
            "live_checks": {"trusted_match": True},
        }

    if parsed.scheme != "https":
        risk_score += 18
        reasons.append("Website is not using HTTPS")

    if is_ip_address(host):
        risk_score += 30
        reasons.append("Raw IP address used instead of a registered domain")

    if host in SHORTENERS or base_domain in SHORTENERS:
        risk_score += 20
        reasons.append("URL shortener hides the final destination")

    if tld_of(host) in RISKY_TLDS:
        risk_score += 28
        reasons.append(f"High-risk TLD detected .{tld_of(host)}")

    if host.count(".") >= 3:
        risk_score += 12
        reasons.append("Too many subdomains can hide the real website")

    joined_text = f"{host} {parsed.path} {parsed.query}".lower()
    matched_words = sorted(word for word in SUSPICIOUS_WORDS if word in joined_text)
    if matched_words:
        risk_score += min(24, len(matched_words) * 6)
        reasons.append(f"Suspicious words found: {', '.join(matched_words[:4])}")

    for official_domain, item in known_domains.items():
        if base_domain == official_domain:
            continue
        if looks_like_brand(host, BRAND_KEYWORDS.get(official_domain, [])):
            official_url = item["url"]
            risk_score += 55
            reasons.append(f"Possible brand impersonation of {item['name']}")
            break

    if not official_url and not is_ip_address(host):
        live_checks = live_site_checks(normalized, host)
        reasons.extend(live_checks["notes"])
        if not live_checks["dns_resolved"]:
            risk_score += 25
            reasons.append("Domain could not be verified in real time")
        elif parsed.scheme == "https" and live_checks["ssl_valid"] is False:
            risk_score += 20
            reasons.append("Live SSL check failed")
        elif live_checks["reachable"] and risk_score == 0:
            reasons.append("Live checks passed and no phishing pattern was found")

    if not reasons:
        reasons.append("No major phishing signals were found")

    reasons.append("Heuristic scan flagged domain" if risk_score >= 30 else "Heuristic scan passed")

    if official_url:
        verdict = "Phishing"
    elif risk_score >= 45:
        verdict = "Suspicious"
    elif risk_score >= 20:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    return {
        "verdict": verdict,
        "score": min(99, max(1, risk_score)),
        "reasons": reasons,
        "official_url": official_url,
        "recommendations": resources,
        "checked_url": normalized,
        "live_checks": live_checks,
    }


@app.route("/scan", methods=["POST"])
def scan_url():
    data = request.get_json(silent=True) or {}
    sector = (data.get("sector") or "").lower().strip()
    result = scan_link(data.get("url", ""), sector)
    SCAN_HISTORY.appendleft(
        {
            "time": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "sector": sector or "general",
            "url": result.get("checked_url", data.get("url", "")),
            "verdict": result["verdict"],
            "score": result["score"],
        }
    )
    return jsonify(result)


@app.route("/history", methods=["GET"])
def history():
    return jsonify(list(SCAN_HISTORY))


@app.route("/awareness", methods=["GET"])
def awareness():
    return jsonify({"tips": AWARENESS_TIPS})


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    app.run(debug=True, port=5000)
