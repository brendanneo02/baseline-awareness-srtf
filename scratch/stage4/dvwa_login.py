"""Obtain an authenticated DVWA session (pinned login + redirect follow)."""

import re
import sys
import requests

BASE = "http://localhost:8080"
USER = "admin"
PASSWORD = "password"


def get_session():
    session = requests.Session()

    # 1. GET login page within the session (establishes PHPSESSID + token).
    r1 = session.get(f"{BASE}/login.php")
    print(f"[1] GET /login.php -> {r1.status_code}")

    match = re.search(
        r"name=['\"]user_token['\"]\s+value=['\"]([0-9a-f]+)['\"]",
        r1.text,
    )
    if not match:
        print("[!] Could not find user_token.")
        sys.exit(1)
    token = match.group(1)
    print(f"[2] token={token[:16]}...  "
          f"PHPSESSID={session.cookies.get('PHPSESSID')}")

    # 2. Set security=low on the session BEFORE login, then POST and follow
    #    the redirect within the same session so it settles on the
    #    authenticated session state at index.php.
    session.cookies.set("security", "low", domain="localhost")
    r2 = session.post(
        f"{BASE}/login.php",
        data={
            "username": USER,
            "password": PASSWORD,
            "Login": "Login",
            "user_token": token,
        },
        allow_redirects=True,
    )
    print(f"[3] POST /login.php -> final URL: {r2.url}")

    # 3. Verify by fetching a protected page and checking we are NOT bounced.
    check = session.get(f"{BASE}/index.php")
    if "login.php" in check.url or "Login ::" in check.text:
        print("[!] Session is not authenticated after login.")
        sys.exit(1)

    print("[4] Authenticated. Session cookies:")
    for name, value in session.cookies.get_dict().items():
        print(f"      {name}={value}")
    return session


if __name__ == "__main__":
    get_session()