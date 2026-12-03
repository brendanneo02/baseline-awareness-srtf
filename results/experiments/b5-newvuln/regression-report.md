# Security Regression Report

- **Target:** dvwa
- **Scanner:** nuclei
- **Generated:** 2026-12-03 02:48:32 GMT+8

> No security regressions detected.

## Summary

| Classification | Count |
| --- | --- |
| Security Regressions | 0 |
| New Vulnerabilities | 1 |
| Still Open | 0 |
| Persistent Fixes | 0 |
| Disappeared | 3 |

## New Vulnerabilities (1)

- **auth_weakness** — `http://localhost:8080/vulnerabilities/brute/?username=admin&password=password&Login=Login`  
  id: `VULN-DVWA-AUTH_WEAKNESS-F10F48DE`  
  Not present in baseline.

## Disappeared (3)

- **broken_access_control** — `http://localhost:8080/vulnerabilities/fi/?page=/etc/passwd`  
  id: `VULN-DVWA-BROKEN_ACCESS_CONTROL-B73C6919`  
  Previously open vulnerability not detected this scan.
- **sqli** — `http://localhost:8080/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit`  
  id: `VULN-DVWA-SQLI-46941D6B`  
  Previously open vulnerability not detected this scan.
- **xss** — `http://localhost:8080/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E`  
  id: `VULN-DVWA-XSS-DDF98341`  
  Previously open vulnerability not detected this scan.
