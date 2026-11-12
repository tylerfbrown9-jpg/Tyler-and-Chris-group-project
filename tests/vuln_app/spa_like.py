# REVIEW-NOTE [fix 5]: whole file added - a practice app that answers every path with the same page.
"""A tiny app that behaves like a single-page app (e.g. OWASP Juice Shop):
every unknown path returns the same HTML page with status 200. One file,
/.env, really is exposed. Used ONLY to test the sensitive-file check:
it must flag /.env and nothing else.
"""

from __future__ import annotations

from flask import Flask

app = Flask(__name__)

SHELL = "<html><body><div id='app'>Loading...</div><script src='/main.js'></script></body></html>"


@app.route("/external")
def external():
    """A page that asks the browser to contact another host (an image and a
    fetch() call to 127.0.0.2). Used to prove the --render-js crawler blocks
    requests outside the allowed scope."""
    return """<html><body><p>third-party content</p>
    <img src="http://127.0.0.2:5058/tracker.gif">
    <script>fetch('http://127.0.0.2:5058/api/beacon?id=1').catch(() => {});</script>
    </body></html>"""


@app.route("/.env")
def exposed_env():
    return "DB_PASSWORD=lab-only-not-a-real-secret\nAPI_KEY=lab-only\n", 200, {"Content-Type": "text/plain"}


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def catch_all(path):
    return SHELL


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5057)
