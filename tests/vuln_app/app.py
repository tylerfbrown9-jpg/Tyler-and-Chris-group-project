"""A small, deliberately vulnerable Flask app used ONLY to unit-test the
scanner's own detection logic against known-bad code we wrote ourselves.

Do not deploy this anywhere reachable from outside localhost - every
vulnerability below is intentional and unfixed on purpose.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from flask import Flask, make_response, redirect, request

app = Flask(__name__)
DB_PATH = Path(__file__).parent / "test.db"

_COMMENTS: list[str] = []  # in-memory "stored" data for the stored-XSS fixture


def _init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, name TEXT)")
    conn.execute("DELETE FROM users")
    conn.executemany("INSERT INTO users (name) VALUES (?)", [("alice",), ("bob",)])
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return """
    <html><body>
    <h1>Test App</h1>
    <a href="/search?q=alice">search</a>
    <form method="GET" action="/search"><input name="q" value="alice"></form>
    <form method="POST" action="/comment">
      <input name="comment" value="">
      <input type="submit">
    </form>
    <a href="/go?next=/">redirect test</a>
    <a href="/set-cookie">cookie test</a>
    </body></html>
    """


@app.route("/search")
def search():
    """Intentionally vulnerable: string-concatenated SQL (SQLi) and
    unescaped reflection of the query param (reflected XSS)."""
    q = request.args.get("q", "")
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    # VULNERABLE ON PURPOSE: never do this in real code.
    query = f"SELECT name FROM users WHERE name = '{q}'"
    try:
        cur.execute(query)
        rows = cur.fetchall()
    except sqlite3.OperationalError as exc:
        conn.close()
        return f"<p>sqlite3.OperationalError: {exc}</p>", 500
    conn.close()
    names = ", ".join(r[0] for r in rows)
    # VULNERABLE ON PURPOSE: q is reflected without escaping.
    return f"<p>You searched for: {q}</p><p>Results: {names}</p>"


@app.route("/comment", methods=["POST"])
def comment():
    """Intentionally vulnerable: no CSRF token, stores raw HTML (stored XSS)."""
    text = request.form.get("comment", "")
    _COMMENTS.append(text)
    return redirect("/comments")


@app.route("/comments")
def comments():
    # VULNERABLE ON PURPOSE: stored comments rendered without escaping.
    body = "".join(f"<p>{c}</p>" for c in _COMMENTS)
    return f"<html><body>{body}</body></html>"


@app.route("/go")
def go():
    """Intentionally vulnerable: unvalidated open redirect."""
    target = request.args.get("next", "/")
    return redirect(target)


@app.route("/set-cookie")
def set_cookie():
    """Intentionally vulnerable: session cookie with no protective flags."""
    resp = make_response("cookie set")
    resp.set_cookie("session", "abc123")  # no HttpOnly/Secure/SameSite on purpose
    return resp


if __name__ == "__main__":
    _init_db()
    app.run(host="127.0.0.1", port=5055)
else:
    _init_db()
