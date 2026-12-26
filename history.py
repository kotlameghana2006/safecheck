"""Each user's scan history, saved in SQLite."""
import os
import sqlite3
from contextlib import closing

from flask import g

DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "history.db")
FIELDS = ("time", "sector", "url", "verdict", "score")


class History:
    def __init__(self, path=DB):
        self.path = path
        self._run("CREATE TABLE IF NOT EXISTS user_scans (id INTEGER PRIMARY KEY, username TEXT, "
                  "time TEXT, sector TEXT, url TEXT, verdict TEXT, score INTEGER)")

    def _run(self, sql, values=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            return db.execute(sql, values).fetchall()

    def appendleft(self, scan):
        row = dict(scan, url=scan["url"].split("?")[0])  # query strings can hold private tokens
        self._run("INSERT INTO user_scans (username, time, sector, url, verdict, score) VALUES (?,?,?,?,?,?)",
                  [g.user] + [row[f] for f in FIELDS])

    def __iter__(self):
        rows = self._run("SELECT time, sector, url, verdict, score FROM user_scans "
                         "WHERE username = ? ORDER BY id DESC LIMIT 30", (g.user,))
        return iter([dict(zip(FIELDS, r)) for r in rows])