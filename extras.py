"""Static pages, domain age, message scanning and wrong-result reports."""
import json
import os
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from urllib.request import Request, urlopen

from flask import jsonify, request, send_from_directory

HERE = os.path.dirname(os.path.abspath(__file__))
PUBLIC = {"index.html", "script.js", "extras.js", "style.css"}  # never serve .py or .db files
LINK = re.compile(r"(?:https?://|www\.)[^\s<>\"']+|\b(?:[a-z0-9-]+\.)+(?:com|in|org|net|xyz|top|ly|co|info)\b(?:/\S*)?", re.I)
URGENT = ["urgent", "immediately", "blocked", "suspended", "expire", "kyc", "otp", "prize", "winner", "refund"]


def domain_age_days(domain):
    """Days since registration, or None if it can't be looked up."""
    try:
        req = Request(f"https://rdap.org/domain/{domain}", headers={"User-Agent": "SafeCheck/1.0"})
        with urlopen(req, timeout=5) as response:
            events = json.load(response).get("events", [])
        created = next(e["eventDate"] for e in events if e["eventAction"] == "registration")
        date = datetime.fromisoformat(created.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - date).days
    except Exception:
        return None


def add_domain_age(result, domain):
    age = domain_age_days(domain)
    if age is None:
        return result
    result["reasons"].append(f"Domain registered {age} days ago")
    if age < 90 and not result.get("live_checks", {}).get("trusted_match"):
        result["score"] = min(99, result["score"] + 20)
        if result["verdict"] == "Safe":
            result["verdict"] = "Suspicious"
    return result


def register_extras(app, scan_link, login_required):
    @app.get("/")
    def home():
        return send_from_directory(HERE, "index.html")

    @app.get("/<name>")
    def public_file(name):
        if name not in PUBLIC:
            return "Not found", 404
        return send_from_directory(HERE, name)

    @app.post("/scan-message")
    @login_required
    def scan_message():
        text = str((request.get_json(silent=True) or {}).get("message", ""))[:3000]
        links = [link.rstrip(".,!?)") for link in LINK.findall(text)][:5]
        results = [scan_link(link, "") for link in links]
        urgent = [w for w in URGENT if re.search(rf"\b{w}", text, re.I)]
        return jsonify({"urgent_words": urgent,
                        "links": [{"url": r["checked_url"], "verdict": r["verdict"]} for r in results]})

    @app.post("/report")
    @login_required
    def report():
        data = request.get_json(silent=True) or {}
        with closing(sqlite3.connect(os.path.join(HERE, "reports.db"))) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS reports (url TEXT, verdict TEXT)")
            db.execute("INSERT INTO reports VALUES (?, ?)",
                       (str(data.get("url", ""))[:500].split("?")[0], str(data.get("verdict", ""))[:20]))
        return jsonify({"ok": True})
