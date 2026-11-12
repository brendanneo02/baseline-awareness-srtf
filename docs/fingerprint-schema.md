# Vulnerability Fingerprint Schema v1

A fingerprint uniquely identifies a specific vulnerability instance so that
it can be re-detected on every subsequent release. Each fingerprint captures
the endpoint, the request that triggers the vulnerability, the indicator that
confirms it, and metadata describing its class, severity, and current status.

## Fields

| Field | Type | Description |
| --- | --- | --- |
| `id` | string | Stable unique identifier, e.g. "VULN-DVWA-SQLI-001" |
| `target` | string | Identifier of the application under test, e.g. "dvwa" |
| `endpoint` | string | Path on the target where the vulnerability is reachable |
| `method` | string | HTTP method (GET, POST, etc.) |
| `vulnerability_class` | string | One of: sqli, xss, broken_access_control, auth_weakness |
| `severity` | string | One of: low, medium, high, critical |
| `payload` | string | The request body or parameter value that triggers the issue |
| `detection.type` | string | One of: response_contains, status_code, timing |
| `detection.value` | string | The expected marker: a string, a status code, or a timing threshold in milliseconds |
| `status` | string | One of: open, remediated, regressed |
| `source_scanner` | string | Which tool produced this: zap, nuclei, or manual |
| `created_at` | string | ISO-8601 timestamp of first capture |
| `last_verified_at` | string | ISO-8601 timestamp of the most recent scan that checked this fingerprint |

## Status lifecycle

- **open** — the vulnerability has been detected and is not yet fixed.
- **remediated** — the vulnerability was fixed and a scan has confirmed it no
  longer reproduces. This is the state a regression is measured against.
- **regressed** — a fingerprint previously marked remediated has reappeared in
  a later scan. This is the core signal the framework exists to produce.

## Detection types

- **response_contains** — the response body contains a specific string that
  indicates successful exploitation (e.g. leaked data, an injected marker).
- **status_code** — the response returns a specific HTTP status that indicates
  the vulnerability (e.g. an access-control check that should return 403 but
  returns 200).
- **timing** — the response is delayed beyond a threshold, used for time-based
  blind injection where no visible output is returned. 