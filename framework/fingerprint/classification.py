"Maps scanner-specific vulnerability names to the framework's four classes."

# The four vulnerability classes in scope for the project.
SQLI = "sqli"
XSS = "xss"
BAC = "broken_access_control"
AUTH = "auth_weakness"
UNKNOWN = "unknown"

# Keyword fragments found in scanner alert names, mapped to our classes.
# Matching is case-insensitive and substring-based.
_KEYWORD_MAP = {
    "sql injection": SQLI,
    "sqli": SQLI,
    "cross site scripting": XSS,
    "cross-site scripting": XSS,
    "xss": XSS,
    "access control": BAC,
    "authorization": BAC,
    "idor": BAC,
    "insecure direct object": BAC,
    "authentication": AUTH,
    "broken auth": AUTH,
    "session": AUTH,
}


def classify(alert_name: str) -> str:
    """Return the framework vulnerability class for a scanner alert name."""
    if not alert_name:
        return UNKNOWN
    name = alert_name.lower()
    for keyword, vuln_class in _KEYWORD_MAP.items():
        if keyword in name:
            return vuln_class
    return UNKNOWN