Directory Traversal
- Typical signs: ../, ..%2f, %2e%2e%2f, attempts to access /etc/passwd, /proc/self/environ
- Example: GET /../../etc/passwd
- Risk: read sensitive files, configuration leaks.
- Remediation: normalize paths, strict allowlist for file access, block traversal patterns at edge/WAF.