# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **chris@acroidea.com** (PGP available on request).

- **Acknowledgement SLA**: 3 business days
- **Triage**: within 7 business days
- **Fix target**: 30 business days for high-severity issues; 90 days for medium/low

Do **not** open a public GitHub issue for security bugs.

## Scope

In-scope:
- Authentication / authorization bypass
- Information leakage (PII, scope membership, secrets)
- Cryptographic weaknesses
- Denial-of-service amplification

Out-of-scope:
- Self-hosted dev defaults intended to be overridden in production
- Theoretical issues without practical exploitation

## Security Invariants

- Session-bound account, registration, and email verification endpoints verify caller ownership server-side via authenticated session or encrypted registration-session cookies before returning or mutating protected contact details.
- External HTTP error responses and policy denial payloads emit stable, sanitized messages without exposing internal error cause chains, internal identifiers, or policy engine diagnostics; full diagnostics are logged server-side with `x-arkret-request-id` correlation and without secrets.
- Cedar policy evaluation fails closed on runtime evaluation errors and on missing required dynamic policy data (`context.data.*`).
- Coauth maintains strict runtime isolation from Coland and communicates with Stations only over configured network endpoints and authenticated channels.

Violations of these invariants are treated as security issues.

## Disclosure

Coordinated disclosure preferred; we will credit reporters in CHANGELOG unless anonymity is requested.
