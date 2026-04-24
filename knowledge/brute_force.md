Brute Force Login
- Typical signs: many 401/403 on /login, repeated failed password events, same IP across attempts.
- Risk: account takeover.
- Remediation: rate limiting, lockout/backoff, MFA, detect repeated failures, block abusive IPs.