# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security bugs (SSRF bypasses, XSS, path traversal, or auth bypasses).

Instead, use GitHub's **Private Vulnerability Reporting** feature on the repository **Security** tab, including:

- Affected file and endpoint
- Minimal steps or payload to reproduce
- Impact assessment

We aim to acknowledge reports within 72 hours and ship a fix as quickly as possible.

## Security Boundaries

- **Default bind:** `127.0.0.1:5007` (loopback only).
- **Non-loopback bind:** Requires `SPIDERX_OSS_API_TOKEN` to be set.
- **Outbound requests:** Blocked from reaching private, loopback, link-local, and metadata IP ranges.
- **Exports:** CSV/XLSX cells neutralize spreadsheet formulas (`CWE-1236`).
- **XML:** Parsed through `engine.server_security.safe_parse_xml()`.
