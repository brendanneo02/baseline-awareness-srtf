# Security Regression Report

- **Target:** dvwa
- **Scanner:** nuclei
- **Generated:** 2026-12-03 02:48:31 GMT+8

> **1 security regression(s) detected.**

## Summary

| Classification | Count |
| --- | --- |
| Security Regressions | 1 |
| New Vulnerabilities | 0 |
| Still Open | 0 |
| Persistent Fixes | 0 |
| Disappeared | 2 |

## Security Regressions (1)

- **broken_access_control** — `http://localhost:8080/vulnerabilities/fi/?page=/etc/passwd`  
  id: `VULN-DVWA-BROKEN_ACCESS_CONTROL-B73C6919`  
  Previously remediated vulnerability has reappeared.

## Disappeared (2)

- **sqli** — `http://localhost:8080/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit`  
  id: `VULN-DVWA-SQLI-46941D6B`  
  Previously open vulnerability not detected this scan.
- **xss** — `http://localhost:8080/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E`  
  id: `VULN-DVWA-XSS-DDF98341`  
  Previously open vulnerability not detected this scan.
