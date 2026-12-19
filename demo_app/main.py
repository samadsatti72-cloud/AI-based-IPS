"""Deliberately vulnerable demo app used as the protected target in AI-IPS demos.

WARNING: This app contains intentional SQL injection and reflected XSS flaws.
Never expose it to the internet. It must only be reachable through the IPS
(or on localhost for the "unprotected" side of a demo).
"""

from __future__ import annotations

import sqlite3
import threading

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

app = FastAPI(
    title="AI-IPS demo app (deliberately vulnerable)",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_lock = threading.Lock()
_db = sqlite3.connect(":memory:", check_same_thread=False)
_db.executescript(
    """
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT);
    CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL);
    INSERT INTO users (username, password, role) VALUES
        ('admin', 'admin123', 'admin'),
        ('alice', 'alice-pass', 'user');
    INSERT INTO products (name, price) VALUES
        ('Laptop', 899.0), ('Phone', 499.0), ('Headphones', 79.0),
        ('Keyboard', 49.0), ('Monitor', 199.0);
    """
)

_INDEX = """<!doctype html>
<html><head><title>Demo Shop (vulnerable)</title></head>
<body>
<h1>Demo Shop</h1>
<p><b>Deliberately vulnerable test app. Local use only.</b></p>
<h2>Search</h2>
<form action="/search" method="get">
  <input name="q" placeholder="product name"><button>Search</button>
</form>
<h2>Login</h2>
<form action="/login" method="post">
  <input name="username" placeholder="username">
  <input name="password" type="password" placeholder="password">
  <button>Login</button>
</form>
</body></html>"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return _INDEX


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/search", response_class=HTMLResponse)
def search(q: str = "") -> HTMLResponse:
    # VULNERABLE (SQL injection): user input concatenated into the query.
    sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
    try:
        with _lock:
            rows = _db.execute(sql).fetchall()
    except sqlite3.Error as exc:
        # VULNERABLE: leaks the error and the query (error-based SQLi).
        return HTMLResponse(
            f"<h1>Search error</h1><pre>{exc}</pre><p>Query: {sql}</p>", status_code=500
        )
    items = "".join(f"<li>{name} (${price})</li>" for _id, name, price in rows)
    # VULNERABLE (reflected XSS): q is echoed without escaping.
    return HTMLResponse(f"<h1>Results for {q}</h1><ul>{items}</ul>")


@app.post("/login")
def login(username: str = Form(""), password: str = Form("")) -> JSONResponse:
    # VULNERABLE (SQL injection / auth bypass).
    sql = (
        "SELECT id, username, role FROM users "
        f"WHERE username='{username}' AND password='{password}'"
    )
    try:
        with _lock:
            row = _db.execute(sql).fetchone()
    except sqlite3.Error as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=500)
    if row is None:
        return JSONResponse({"ok": False}, status_code=401)
    return JSONResponse({"ok": True, "user": row[1], "role": row[2]})


@app.api_route("/api/echo", methods=["GET", "POST", "PUT", "DELETE"])
async def echo(request: Request) -> JSONResponse:
    """Test helper: reflects what the app received, so proxy behavior can be verified."""
    body = (await request.body()).decode("utf-8", errors="replace")
    return JSONResponse(
        {
            "method": request.method,
            "path": request.url.path,
            "query": request.url.query,
            "headers": {k: v for k, v in request.headers.items()},
            "body": body,
        }
    )
