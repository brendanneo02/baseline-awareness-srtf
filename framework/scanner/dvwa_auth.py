"""Authenticate to DVWA and return a valid session cookie string.

Uses explicit session pinning: fetch the login page for a CSRF token and its
PHPSESSID, post credentials with that exact session pinned, and return the
authenticated PHPSESSID plus security=low as a cookie header value for Nuclei.
"""

import re
import sys
import requests


def get_cookie(base="http://localhost:8080", user="admin", password="password"):
    """Log in to DVWA and return a 'PHPSESSID security=low' cookie string."""
    # 1. GET the login page (plain request) for the token and its PHPSESSID.
    r1 = requests.get(f"{base}/login.php")
    match = re.search(
        r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]",
        r1.text,
    )
    if not match:
        raise RuntimeError("Could not find user_token on DVWA login page.")
    token = match.group(1)
    phpsessid = r1.cookies.get("PHPSESSID")
    if not phpsessid:
        raise RuntimeError("No PHPSESSID issued by DVWA login page.")

    # 2. POST login with the token and its matching PHPSESSID pinned explicitly.
    r2 = requests.post(
        f"{base}/login.php",
        data={
            "username": user,
            "password": password,
            "Login": "Login",
            "user_token": token,
        },
        cookies={"PHPSESSID": phpsessid},
        allow_redirects=False,
    )

    location = r2.headers.get("Location", "")
    if "index.php" not in location:
        raise RuntimeError("DVWA login failed; not redirected to index.php.")

    # 3. DVWA may regenerate the session on login; use the new one if issued.
    auth_sessid = r2.cookies.get("PHPSESSID") or phpsessid

    return f"PHPSESSID={auth_sessid}; security=low"


if __name__ == "__main__":
    try:
        print(get_cookie())
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)