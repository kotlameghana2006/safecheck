"""URL features shared by train_model.py and app.py."""
import math
import re
from collections import Counter
from urllib.parse import urlparse

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
              "cutt.ly", "rebrand.ly", "shorturl.at"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "stream",
              "gq", "tk", "ml", "cf", "work", "cam", "rest"}
SUSPICIOUS_WORDS = {"login", "verify", "secure", "account", "update", "password",
                    "free", "offer", "gift", "claim", "refund", "kyc", "support"}


def entropy(text):
    if not text:
        return 0.0
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def extract_features(url):
    # Scheme and "www." are removed so the model can't learn dataset formatting.
    url = re.sub(r"^[a-z][a-z0-9+.-]*://", "", str(url).strip(), flags=re.I)
    url = re.sub(r"^www\.", "", url, flags=re.I).rstrip("/")
    url = re.split(r"[/?#]", url)[0]  # website name only: dataset paths are biased
    try:
        parsed = urlparse("//" + url)
        host = (parsed.hostname or "").lower()
    except ValueError:
        parsed, host = urlparse(""), ""
    text = url.lower()
    return [
        len(url),
        len(host),
        len(parsed.path),
        len(parsed.query),
        host.count("."),
        host.count("-"),
        sum(c.isdigit() for c in host),
        sum(c.isdigit() for c in url) / max(len(url), 1),
        url.count("@"),
        url.count("%"),
        url.count("="),
        entropy(host),
        int(bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host))),
        int(host in SHORTENERS),
        int(host.rsplit(".", 1)[-1] in RISKY_TLDS),
        sum(word in text for word in SUSPICIOUS_WORDS),
    ]