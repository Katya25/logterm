SSRF (Server-Side Request Forgery)
- Typical signs: user-controlled URL fetch like /fetch?url=http://...
- High-risk targets: 169.254.169.254 (cloud metadata), localhost, internal IP ranges.
- Risk: internal network access, secret leakage (cloud creds).
- Remediation: allowlist domains, block link-local/internal IPs, disable redirects, validate URL scheme and DNS.