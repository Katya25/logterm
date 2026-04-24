SQL Injection (SQLi)
- Typical signs: ' OR 1=1, UNION SELECT, information_schema, sleep(), benchmark(), --, /* */, ; DROP
- Appears in URL parameters like ?id=1 OR 1=1 or in POST bodies.
- Risk: attacker can read/modify database data.
- Remediation: parameterized queries, input validation, least-privilege DB user, WAF rules, log and block repeated attempts.