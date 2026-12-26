"""Sign up, sign in and sign out. Passwords are stored only as hashes."""
import os
import secrets
import sqlite3
from contextlib import closing
from functools import wraps

from flask import Blueprint, g, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "users.db")
auth = Blueprint("auth", __name__)


def run(sql, values=()):
    with closing(sqlite3.connect(DB)) as db, db:
        return db.execute(sql, values).fetchall()


run("CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT)")
run("CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, username TEXT)")


def credentials():
    data = request.get_json(silent=True) or {}
    return str(data.get("username", "")).strip().lower(), str(data.get("password", ""))


def start_session(username):
    token = secrets.token_urlsafe(32)
    run("INSERT INTO sessions VALUES (?, ?)", (token, username))
    return jsonify({"token": token, "username": username})


def bearer_token():
    return request.headers.get("Authorization", "").removeprefix("Bearer ")


@auth.post("/signup")
def signup():
    username, password = credentials()
    if len(username) < 3 or len(password) < 8:
        return jsonify({"error": "Username needs 3+ characters and password 8+."}), 400
    try:
        run("INSERT INTO users VALUES (?, ?)", (username, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        return jsonify({"error": "That username is already taken."}), 409
    return start_session(username)


@auth.post("/signin")
def signin():
    username, password = credentials()
    row = run("SELECT password FROM users WHERE username = ?", (username,))
    if not row or not check_password_hash(row[0][0], password):
        return jsonify({"error": "Wrong username or password."}), 401
    return start_session(username)


@auth.post("/signout")
def signout():
    run("DELETE FROM sessions WHERE token = ?", (bearer_token(),))
    return jsonify({"ok": True})


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        row = run("SELECT username FROM sessions WHERE token = ?", (bearer_token(),))
        if not row:
            return jsonify({"error": "Please sign in."}), 401
        g.user = row[0][0]
        return view(*args, **kwargs)

    return wrapper