# Security Regression Report

- **Target:** dvwa
- **Scanner:** nuclei
- **Generated:** 2026-12-03 02:48:37 GMT+8

> No security regressions detected.

## Summary

| Classification | Count |
| --- | --- |
| Security Regressions | 0 |
| New Vulnerabilities | 0 |
| Still Open | 1 |
| Persistent Fixes | 0 |
| Disappeared | 3 |

## Still Open (1)

- **sqli** — `http://localhost:8080/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit`  
  id: `VULN-DVWA-SQLI-46941D6B`  
  Known vulnerability still present.

## Disappeared (3)

- **auth_weakness** — `http://localhost:8080/vulnerabilities/brute/?username=admin&password=password&Login=Login`  
  id: `VULN-DVWA-AUTH_WEAKNESS-F10F48DE`  
  Previously open vulnerability not detected this scan.
- **broken_access_control** — `http://localhost:8080/vulnerabilities/fi/?page=/etc/passwd`  
  id: `VULN-DVWA-BROKEN_ACCESS_CONTROL-B73C6919`  
  Previously open vulnerability not detected this scan.
- **xss** — `http://localhost:8080/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E`  
  id: `VULN-DVWA-XSS-DDF98341`  
  Previously open vulnerability not detected this scan.
