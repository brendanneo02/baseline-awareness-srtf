import re
import sys
import requests


def get_cookie(base="http://localhost:8080", user="admin", password="password", security="low"):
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

    return f"PHPSESSID={auth_sessid}; security={security}"


if __name__ == "__main__":
    import sys
    level = sys.argv[1] if len(sys.argv) > 1 else "low"
    try:
        print(get_cookie(security=level))
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)