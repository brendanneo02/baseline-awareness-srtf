# Security Regression Report

- **Target:** dvwa
- **Scanner:** nuclei
- **Generated:** 2026-12-03 02:48:18 GMT+8

> No security regressions detected.

## Summary

| Classification | Count |
| --- | --- |
| Security Regressions | 0 |
| New Vulnerabilities | 1 |
| Still Open | 0 |
| Persistent Fixes | 0 |
| Disappeared | 1 |

## New Vulnerabilities (1)

- **xss** — `http://localhost:8080/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C%2Fscript%3E`  
  id: `VULN-DVWA-XSS-DDF98341`  
  Not present in baseline.

## Disappeared (1)

- **sqli** — `http://localhost:8080/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit`  
  id: `VULN-DVWA-SQLI-46941D6B`  
  Previously open vulnerability not detected this scan.
