# REVIEW-NOTE [fix 3]: whole file added - a practice app that copies DVWA's quirks (no Docker needed).
"""A second deliberately vulnerable Flask app that copies the quirks of DVWA
(Low security) that a scanner has to cope with. Used ONLY to test the scanner.

What it copies from DVWA:
  * Login needs a hidden anti-CSRF token (user_token) taken from the login page.
  * Every page has a Logout link; visiting it ends the session.
  * The SQL injection page only runs its query when the form's submit button
    (Submit=Submit) is sent along with the id field, and shows a MySQL-style
    error on a broken query.
  * The guestbook (stored XSS) needs btnSign plus both txtName and mtxMessage,
    and a second submit button, btnClear, wipes every entry.

Do not deploy this anywhere reachable from outside localhost.
"""

from __future__ import annotations

import secrets
import sqlite3

from flask import Flask, redirect, request, session

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

USERNAME, PASSWORD = "admin", "password"
_GUESTBOOK: list[str] = []
_DB = sqlite3.connect(":memory:", check_same_thread=False)
_DB.execute("CREATE TABLE users (user_id TEXT, first_name TEXT, last_name TEXT)")
_DB.executemany("INSERT INTO users VALUES (?, ?, ?)", [("1", "admin", "admin"), ("2", "Gordon", "Brown")])

MENU = """<ul>
  <li><a href="/index.php">Home</a></li>
  <li><a href="/vulnerabilities/sqli/">SQL Injection</a></li>
  <li><a href="/vulnerabilities/xss_s/">XSS (Stored)</a></li>
  <li><a href="/logout.php">Logout</a></li>
</ul>"""


def _page(body: str) -> str:
    return f"<html><body>{MENU}{body}</body></html>"


@app.before_request
def require_login():
    if request.path != "/login.php" and "user" not in session:
        return redirect("/login.php")


@app.route("/login.php", methods=["GET", "POST"])
def login():
    message = ""
    if request.method == "POST" and "Login" in request.form:
        # Like DVWA: no token issued yet (login page never loaded) also fails.
        expected = session.get("session_token")
        token_ok = bool(expected) and request.form.get("user_token") == expected
        creds_ok = (request.form.get("username"), request.form.get("password")) == (USERNAME, PASSWORD)
        if token_ok and creds_ok:
            session["user"] = USERNAME
            return redirect("/index.php")
        message = "<p>Login failed</p>" if token_ok else "<p>CSRF token is incorrect</p>"
    session["session_token"] = secrets.token_hex(16)
    return f"""<html><body>{message}
    <form action="login.php" method="post">
      <input type="text" name="username"> <input type="password" name="password">
      <input type="submit" value="Login" name="Login">
      <input type="hidden" name="user_token" value="{session['session_token']}">
    </form></body></html>"""


@app.route("/logout.php")
def logout():
    session.clear()
    return redirect("/login.php")


@app.route("/")
@app.route("/index.php")
def index():
    return _page("<h1>Welcome</h1>")


@app.route("/vulnerabilities/sqli/")
def sqli():
    result = ""
    if "Submit" in request.args:                      # same check as DVWA's low.php
        user_id = request.args.get("id", "")
        query = f"SELECT first_name, last_name FROM users WHERE user_id = '{user_id}';"  # VULNERABLE ON PURPOSE
        try:
            rows = _DB.execute(query).fetchall()
        except sqlite3.Error:
            return _page("<pre>You have an error in your SQL syntax; check the manual that "
                         "corresponds to your MySQL server version</pre>")
        result = "".join(f"<pre>ID: {user_id}<br>First name: {f}<br>Surname: {l}</pre>" for f, l in rows)
    return _page(f"""<h1>SQL Injection</h1>
    <form action="#" method="GET">
      User ID: <input type="text" size="15" name="id">
      <input type="submit" name="Submit" value="Submit">
    </form>{result}""")


@app.route("/vulnerabilities/xss_s/", methods=["GET", "POST"])
def xss_stored():
    if request.method == "POST":
        if "btnClear" in request.form:                # wipes everything, like DVWA
            _GUESTBOOK.clear()
        elif "btnSign" in request.form:               # same check as DVWA's low.php
            name = request.form.get("txtName", "").strip()
            message = request.form.get("mtxMessage", "").strip()
            _GUESTBOOK.append(f"Name: {name}<br>Message: {message}")  # VULNERABLE ON PURPOSE: no escaping
    entries = "".join(f"<div>{e}</div>" for e in _GUESTBOOK)
    return _page(f"""<h1>Stored XSS</h1>
    <form method="post" name="guestform">
      <input name="txtName" type="text" size="30" maxlength="10">
      <textarea name="mtxMessage" cols="50" rows="3" maxlength="50"></textarea>
      <input name="btnSign" type="submit" value="Sign Guestbook">
      <input name="btnClear" type="submit" value="Clear Guestbook">
    </form>{entries}""")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5056)
