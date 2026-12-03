# Security Regression Report

- **Target:** dvwa
- **Scanner:** nuclei
- **Generated:** 2026-12-03 02:48:24 GMT+8

> **1 security regression(s) detected.**

## Summary

| Classification | Count |
| --- | --- |
| Security Regressions | 1 |
| New Vulnerabilities | 0 |
| Still Open | 0 |
| Persistent Fixes | 0 |
| Disappeared | 1 |

## Security Regressions (1)

- **xss** — `http://localhost:8080/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E`  
  id: `VULN-DVWA-XSS-DDF98341`  
  Previously remediated vulnerability has reappeared.

## Disappeared (1)

- **sqli** — `http://localhost:8080/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit`  
  id: `VULN-DVWA-SQLI-46941D6B`  
  Previously open vulnerability not detected this scan.
