"""
Security Headers Checker
------------------------
A tiny web app: you give it a URL, it fetches that site and reports which
important security headers are present or missing, then gives a grade.

Routes:
  GET /                 -> HTML page with a form (and results if ?url= is given)
  GET /api/check?url=   -> the same check, returned as JSON
  GET /health           -> {"status": "ok"}, used by Docker/AWS to check the app is alive
"""

import html
import ipaddress
import os
import socket
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

app = FastAPI(title="Security Headers Checker")

# The headers we check, with a one-line explanation of what each one protects against.
SECURITY_HEADERS = {
    "Strict-Transport-Security": "Forces browsers to only use HTTPS for this site.",
    "Content-Security-Policy": "Limits where scripts/styles can load from, which blocks most XSS.",
    "X-Frame-Options": "Stops other sites putting this page in an iframe (clickjacking).",
    "X-Content-Type-Options": "Stops browsers guessing file types (MIME sniffing).",
    "Referrer-Policy": "Controls how much of the URL is leaked to other sites you link to.",
    "Permissions-Policy": "Controls access to browser features like camera, mic and location.",
}


# ---------------------------------------------------------------------------
# SSRF protection
# ---------------------------------------------------------------------------
def is_safe_url(url: str) -> bool:
    """Return True only if the URL is http(s) and every IP it resolves to is public.

    Without this, a user could make our server fetch internal addresses such as
    127.0.0.1 or the AWS metadata endpoint at 169.254.169.254 (SSRF).
    """
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False

    try:
        # Turn the hostname into IP address(es), e.g. example.com -> 93.184.215.14
        results = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return False  # hostname doesn't exist

    for result in results:
        ip = ipaddress.ip_address(result[4][0])
        # is_global is False for private, loopback, link-local and reserved ranges
        if not ip.is_global:
            return False
    return True


# ---------------------------------------------------------------------------
# The actual check
# ---------------------------------------------------------------------------
def grade(present_count: int) -> str:
    """Turn 'how many headers were present' into a letter grade."""
    return {6: "A", 5: "B", 4: "C", 3: "D"}.get(present_count, "F")


def check_url(url: str) -> dict:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if not is_safe_url(url):
        raise HTTPException(status_code=400, detail="URL is invalid or points to a private address.")

    try:
        # follow_redirects=False: a redirect could point to a private address and skip our check
        response = httpx.get(url, timeout=5, follow_redirects=False)
    except httpx.HTTPError as error:
        raise HTTPException(status_code=502, detail=f"Could not fetch URL: {error}")

    # Header names are case-insensitive, and httpx handles that for us
    results = []
    for name, explanation in SECURITY_HEADERS.items():
        results.append({
            "header": name,
            "present": name in response.headers,
            "value": response.headers.get(name),
            "explanation": explanation,
        })

    present_count = sum(1 for r in results if r["present"])
    return {
        "url": url,
        "status_code": response.status_code,
        "grade": grade(present_count),
        "headers": results,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/check")
def api_check(url: str):
    return check_url(url)


@app.get("/", response_class=HTMLResponse)
def index(url: str | None = None):
    results_html = ""
    if url:
        try:
            data = check_url(url)
            rows = ""
            for h in data["headers"]:
                status = "✅ Present" if h["present"] else "❌ Missing"
                # html.escape stops a malicious site's header values injecting HTML/JS into our page (XSS)
                value = html.escape(h["value"] or "")
                rows += (
                    f"<tr><td>{h['header']}</td><td>{status}</td>"
                    f"<td><code>{value}</code></td><td>{h['explanation']}</td></tr>"
                )
            results_html = (
                f"<h2>Grade: {data['grade']}</h2>"
                f"<p>{html.escape(data['url'])} returned HTTP {data['status_code']}</p>"
                f"<table><tr><th>Header</th><th>Status</th><th>Value</th><th>Why it matters</th></tr>{rows}</table>"
            )
        except HTTPException as error:
            results_html = f"<p class='error'>{html.escape(error.detail)}</p>"

    return f"""<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Security Headers Checker</title>
  <style>
    body {{ font-family: sans-serif; max-width: 900px; margin: 40px auto; padding: 0 16px; }}
    input {{ width: 70%; padding: 8px; }} button {{ padding: 8px 16px; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 16px; }}
    td, th {{ border: 1px solid #ccc; padding: 6px; text-align: left; vertical-align: top; }}
    code {{ word-break: break-all; }} .error {{ color: #b00; }}
  </style>
</head>
<body>
  <h1>Security Headers Checker</h1>
  <form method="get" action="/">
    <input name="url" placeholder="example.com" value="{html.escape(url or '')}">
    <button type="submit">Check</button>
  </form>
  {results_html}
</body>
</html>"""


# Lets you run it with `python main.py` as well as with `uvicorn main:app`
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))
