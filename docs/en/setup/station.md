# Station configuration

coauth runs as the deployment-private account-authentication component behind
the owning Station's Account Authority surface. Downstream Stations such as
Coland consume OAuth/OIDC tokens and Arkret session grants; they do not discover
coauth as a separate Arkret service role.

## Configure Coland as a Station

Declare each trusted Station in the `arkret.stations`
section:

```yaml
arkret:
  stations:
    - name: coland
      endpoint: https://coland.example.com/
      trust_domain: ak:trust_domain:coland.example.com
      internal_authority_shared_secret_file: /run/secrets/coland_internal_authority_shared_secret
```

- `name`: operator-facing identifier for the Station.
- `endpoint`: base URL advertised through Arkret/OIDC discovery.
- `trust_domain` and `internal_authority_shared_secret{_file}`: explicit
  deployment boundaries for the fixed internal channel. A file is read only
  once during startup.

The optional `embedded_webvh_registration_bearer` may accompany a forwarded client-signed DID operation. The private calls below use the internal channel credential.

## Automatic verified durable binding

First startup requires neither advance knowledge of the Station service ID nor
an administrator initialization command. Coauth performs full online
verification from the configured exact endpoint (WebVH history,
service-identity binding, authenticated resolution, role and endpoint
bindings), then atomically persists the pin, anti-rollback floor and audit
entry. A bare `/_arkret/describe` response or shared secret alone cannot
establish identity; concurrent replicas converge only on an identical verified
tuple.

The Coauth HTTP server does not wait for this verification before binding. It
publishes OIDC discovery, its public JWKS and health endpoints first so a fresh
Station can obtain the Account Authority key. Business routes remain
fail-closed with `503`, and `/readyz` remains unavailable, until background
verification succeeds. Task workers still require the synchronous preflight
before processing jobs.

After a legitimate identity genesis (new SCID), replace the pin explicitly:

```console
$ coauth station trust replace --name coland \
    --expect-old ak:did_core:webvh:<old-scid> \
    --accept-new ak:did_core:webvh:<new-scid>
```

Replacement revokes session grants bound to the old audience in the same
transaction. `coauth station trust revoke --name coland` removes the
pin entirely; the server then refuses to serve until the next full automatic
verification establishes a binding again.

## Deployment-private Account Authority signer

Coauth is an internal Account Authority process of the owning Station. Its
signing credential is deployment-private: it is not an Arkret service kind, is
not entered in public service registration, and is not exposed through a
role-local Describe or peer discovery. Clients discover only the owning
Station's `authentication_metadata.account_authority` URL.

The signer and any process-local identifier are implementation details. They
must not be entered into public service registration, advertised as a service
DID, or used as a peer/federation identity. Restore and rotate this key through
the Station deployment's private key-management procedure.

## Device pairing

Route `POST /_arkret/gate/account/device-pairings` and its `/claim-code`, `/propose`, `/confirm` and `/approve` commands to Coauth. The approving device freezes a proposal with `/propose`. The candidate signs that proposal and sends its request ID, pairing code, proposal digest and signature to `/confirm` without an existing session. Both commands require an `Idempotency-Key`. The approving device verifies the signed proposal before calling `/approve`.

Coland serves the read-only `/_arkret/open/device-pairings/resolve` and `/status` endpoints. Keep pairing codes in JSON request bodies.

## Private service calls

Both directions use the same `Authorization: Bearer` credential for this Station. Set Coland's `COLAND_INTERNAL_AUTHORITY_SHARED_SECRET` to the secret on the corresponding Station entry. Coland derives the fixed paths from `COLAND_ACCOUNT_AUTHORITY_URL`. Coauth uses the verified Station endpoint. Loading the configuration does not wait for the other process.

| Caller → receiver | POST path | Purpose |
| --- | --- | --- |
| Coland → Coauth | `/_coauth/internal/session-grants/introspect` | Inspect a session grant |
| Coland → Coauth | `/_coauth/internal/auth-sessions/logout` | Terminate the authentication session |
| Coland → Coauth | `/_coauth/internal/controller-gate-attestations` | Issue a controller account attestation |
| Coland → Coauth | `/_coauth/internal/device-pairing/resolutions` | Resolve a pairing token |
| Coland → Coauth | `/_coauth/internal/device-pairing/status-queries` | Read pairing status |
| Coauth → Coland | `/_coland/account-authority/principal-genesis/admit` | Admit principal genesis |
| Coauth → Coland | `/_coland/account-authority/events/admit` | Admit the device authorization event at pairing completion |
| Coauth → Coland | `/_coland/account-authority/current-device/check` | Check current device authorization, generation and possession |
| Coauth → Coland | `/_coland/account-authority/agent-participation/read` | Read Agent participation |
| Coauth → Coland | `/_coland/account-authority/agent-session-authority/read` | Qualify Agent scope using the reserved session start on issue and the original session start on refresh |
| Coauth → Coland | `/_coland/gate/account/project` | Project the verified account and primary localpart atomically |

The internal Bearer identifies the calling Station binding. Each operation retains its grant audience, device possession and signed-object checks where applicable. For introspection, Coauth also verifies a Station signature with the current WebVH-authorized `#station-signing` key. Coland verifies the signed HTTP 200 body with the delegated `#account-authority` key before using any metadata. Keep the method, path, authorization, signature headers and exact body bytes intact through proxies. Allow at most 30 seconds of clock skew. A retry needs a new delivery signature. PostgreSQL retains the signed nonce digest for 90 seconds.

Admission uses the exact credential and its audience. An ID lookup cannot authorize a request. The signed metadata carries `session_anchor_at` unchanged through every rotation. Refresh cannot extend a time-limited authorization by starting a new session clock.

Keep Coauth’s existing encryption key across restarts. It protects exact credentials, reservations, intents and responses in the issuer and recovery ledgers. A missing or mismatched key prevents recovery of the originals. The updated initial schema requires a fresh pre-release database. Keep each process’s keys and database separate.

Upgrade the two components together so both ends of account projection and primary localpart writes switch to the existing internal credential. Device refresh uses current-device/check. Coland separately exposes a device signing-key directory. The previously documented capability fanout has no production route.

## Discovery

coauth publishes only its standard OpenID Provider discovery document at
`/.well-known/openid-configuration`. The owning Station publishes the Arkret
Describe document and its `authentication_metadata.account_authority` entry; coauth does
not expose a role-local `/_arkret/describe` endpoint.

When first binding a published DID, Coauth independently retrieves the log and witness records. It checks every version with an active witness policy and requires a witnessed terminal entry. Each applicable version must meet the higher of its method threshold and the deployment minimum.

- `personal_node` and `small_team` require one approval. Self-witnessing on the owning Station provides degraded assurance.
- The default `organization` profile and higher profiles require at least two approvals from at least two independently verified controlling organizations.
- For an external host, only configured Ed25519 `did:key` signers in `arkret.registration_trusted_witnesses` distinct from the active update keys count at the terminal entry. An empty list disables external registration.

Independently verify control of each trusted key and map its `did:key` to the controlling organization's `did:webvh` in `arkret.registration_witness_organizations`. Multiple keys and relocated DIDs with the same stable organization ID count once. Never rely on bindings asserted by the applicant. Update the mapping when control changes or is revoked. Insufficient independent bindings block registrations that require them. This check does not apply to new DID publication, replay of accepted evidence or ordinary PCR operations.
