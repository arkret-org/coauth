# Authorization and sessions

`coauth` authenticates users and clients, then issues OAuth/OIDC tokens or
Arkret session grants that downstream services can validate.

## Session Types

### Browser sessions

When a user signs in through the web UI, `coauth` creates a browser session and
stores it in an encrypted cookie.

### OAuth sessions

OAuth sessions are created after a client completes an authorization flow. They
bind together:

- the authorized user, when the grant is user-backed
- the requesting client
- the granted scopes
- access and refresh tokens

### Arkret session grants

Stations send the complete opaque credential and their audience to
`POST /_coauth/internal/session-grants/introspect` over the authenticated
[internal channel](../setup/station.md). An ID lookup is for management only.
The signed response reports activity, status and non-secret metadata including
the account, holder, scopes, audience, validity window and `session_anchor_at`.

Initial issuance fixes the anchor at `not_before`. The issuer preserves it
when a standard grant rotates. Recovery grants cannot rotate. Configure the
grant lifetime with `arkret.session_grant_ttl`. A later expiry cannot extend
a session duration limit measured from the original anchor.

## Grant Types

### Authorization code

Use this for interactive clients where the user can sign in through a browser.
The client redirects the user to `coauth`, receives an authorization code, and
exchanges that code for tokens.

### Device authorization

Use this for devices or CLI tools that cannot comfortably host a browser
redirect. The device displays a code, the user confirms it on another device,
and the client polls until tokens are issued.

### Client credentials

Use this for service-to-service automation. The client authenticates as itself
and receives a token without a user-backed browser session.

## Access Tokens

Access tokens are opaque to clients. `coauth` stores the token metadata server
side:

- subject
- client
- granted scopes
- expiry
- revocation state

Tokens can be revoked by the user, an administrator, or an authorized client
through the revocation endpoint.

## Personal Sessions

Personal access tokens can be issued by administrators for automation or
delegated user operations. They carry predefined scopes and an expiry time, and
can be regenerated or revoked through the admin API.

[Admin API]: ./admin-api.md
