# Security Regression Report

- **Target:** dvwa
- **Scanner:** nuclei
- **Generated:** 2026-12-03 02:48:17 GMT+8

> **1 security regression(s) detected.**

## Summary

| Classification | Count |
| --- | --- |
| Security Regressions | 1 |
| New Vulnerabilities | 0 |
| Still Open | 0 |
| Persistent Fixes | 0 |
| Disappeared | 0 |

## Security Regressions (1)

- **sqli** — `http://localhost:8080/vulnerabilities/sqli/?id=1'+OR+'1'%3D'1&Submit=Submit`  
  id: `VULN-DVWA-SQLI-46941D6B`  
  Previously remediated vulnerability has reappeared.
