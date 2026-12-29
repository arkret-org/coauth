-- Squashed initial migration (coauth).

CREATE TABLE public.account_claims (
    id uuid NOT NULL,
    account_id uuid,
    claim_kind text NOT NULL,
    subject text NOT NULL,
    issuer text NOT NULL,
    verifier_did text NOT NULL,
    represented_organization text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    issued_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    revoked_reason text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT account_claims_claim_kind_non_empty CHECK ((btrim(claim_kind) <> ''::text)),
    CONSTRAINT account_claims_issuer_non_empty CHECK ((btrim(issuer) <> ''::text)),
    CONSTRAINT account_claims_represented_organization_non_empty CHECK ((btrim(represented_organization) <> ''::text)),
    CONSTRAINT account_claims_subject_non_empty CHECK ((btrim(subject) <> ''::text)),
    CONSTRAINT account_claims_verifier_did_non_empty CHECK ((btrim(verifier_did) <> ''::text))
);

-- Account security events recorded independently of administrative actions.
CREATE TABLE public.account_security_events (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    event_type text NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    ip_address inet,
    user_agent text,
    created_at timestamp with time zone NOT NULL
);

-- AKP-0008 Â§4.5: durable accepted agent key authorizations. Column order
-- tracks event-payload.schema.json#/$defs/agent_key_authorize_payload
-- (agent_id, key_id, verification_method, accountable_principal_id,
-- audience, issued_at, expires_at) so the fan-out payload coland writes as
-- `ak.agent.key.authorize` stays field-aligned with the spec. `expires_at`
-- is nullable: absent means the authorization never expires by time and is
-- governed solely by the revocation chain (key-management Â§3.6.1).
-- AKP-0008 Â§4.6: single-consumption replay table for agent_key_proof session
-- grants. Each accepted proof challenge and nonce is consumed exactly once;
-- rows survive past the proof `expires_at` by a grace window so a replay
-- inside the window is still rejected. A sweeper prunes rows past `prune_after`.
CREATE TABLE public.agent_session_proof_replay (
    id uuid NOT NULL,
    agent_id text NOT NULL,
    authorization_ref text NOT NULL,
    verification_method text NOT NULL,
    challenge text NOT NULL,
    request_canonical_digest text NOT NULL,
    audience_id text NOT NULL,
    consumed_at timestamp with time zone NOT NULL,
    proof_expires_at timestamp with time zone NOT NULL,
    prune_after timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

-- Accepted DID bindings (`did-usage-and-verification.md` Â§5). One row is one
-- acceptance: a verified binding plus the DID document it pins, stored in
-- `accepted` as the canonical serialization of the shared SDK value object.
--
-- The primary key is the full six-dimension store key. `verification_method`
-- and `version_id` are optional dimensions, but a PostgreSQL primary key
-- cannot contain NULL, so "absent" is encoded as the empty string â€” neither a
-- DID URL nor a method version identifier can be empty, so this is
-- unambiguous.
--
-- `history_head` is not a key dimension but *is* a Â§5 invalidation dimension
-- (witness fork), so it gets its own index. `expires_at` bounds how long an
-- acceptance is readable; expired rows are filtered out on read and dropped
-- by the periodic authentication-state cleanup job.
CREATE TABLE public.verified_did_bindings (
    did text NOT NULL,
    trust_domain text NOT NULL,
    purpose text NOT NULL,
    policy_digest text NOT NULL,
    verification_method text NOT NULL,
    history_head text,
    expires_at timestamp with time zone,
    accepted jsonb NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.account_status_ledger_heads (
    account_authority_id text NOT NULL,
    local_account_id text NOT NULL,
    current_status_sequence bigint,
    current_record_id text,
    PRIMARY KEY (account_authority_id, local_account_id),
    CHECK ((current_status_sequence IS NULL) = (current_record_id IS NULL))
);

CREATE TABLE public.account_status_records (
    account_authority_id text NOT NULL,
    local_account_id text NOT NULL,
    status_sequence bigint NOT NULL CHECK (status_sequence >= 1),
    record_id text NOT NULL,
    record jsonb NOT NULL,
    issuer_source jsonb,
    issued_at timestamp with time zone NOT NULL,
    PRIMARY KEY (account_authority_id, local_account_id, status_sequence),
    UNIQUE (record_id)
);

-- Receiver evidence is independent of the scheduling row, including gap repair.
CREATE TABLE public.account_status_delivery_receipts (
    record_id text NOT NULL REFERENCES public.account_status_records(record_id),
    destination_id text NOT NULL,
    receipt jsonb NOT NULL,
    affected_peer_snapshot jsonb,
    PRIMARY KEY (record_id, destination_id),
    CHECK (affected_peer_snapshot IS NULL OR (
        jsonb_typeof(affected_peer_snapshot) = 'object'
        AND affected_peer_snapshot ?& ARRAY['manifest', 'peers']
        AND jsonb_typeof(affected_peer_snapshot->'peers') = 'array'
        AND (affected_peer_snapshot #>> '{manifest,account_status_record_id}') IS NOT DISTINCT FROM record_id
        AND (affected_peer_snapshot #>> '{manifest,account_id,station_id}') IS NOT DISTINCT FROM destination_id
    )),
    CHECK (jsonb_typeof(receipt) = 'object'
        AND receipt ?& ARRAY['account_status_record_id', 'receiver_id', 'receipt_id']
        AND receipt->>'account_status_record_id' = record_id
        AND receipt->>'receiver_id' = destination_id)
);

CREATE UNIQUE INDEX account_status_delivery_receipt_identity_idx
    ON public.account_status_delivery_receipts (destination_id, (receipt->>'receipt_id'));

-- Fork evidence outlives queue cleanup. Only an explicit operator decision
-- can release the affected issuer/account/destination for further delivery.
CREATE TABLE public.account_status_quarantines (
    record_id text NOT NULL REFERENCES public.account_status_records(record_id),
    destination_id text NOT NULL,
    problem jsonb NOT NULL,
    detected_at timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz,
    PRIMARY KEY (record_id, destination_id, detected_at),
    CHECK (problem->>'reason_code' IS NOT DISTINCT FROM 'account_status_record_fork'),
    CHECK (released_at IS NULL OR released_at >= detected_at)
);

CREATE UNIQUE INDEX account_status_quarantines_open_idx
    ON public.account_status_quarantines (destination_id, record_id)
    WHERE released_at IS NULL;

CREATE INDEX account_status_records_range_idx
    ON public.account_status_records (account_authority_id, local_account_id, status_sequence);

-- RFC 9449 DPoP proof replay cache. `jti_digest` is a SHA-256 digest of
-- the caller-supplied `jti`, bounded for storage and safe for audit logs.
CREATE TABLE public.dpop_jti_replay (
    jti_digest text NOT NULL,
    seen_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

-- Durable self-service erasure intents
-- (`ak.gate.account.command.request_erasure.v1`, account-lifecycle.md Â§8.1).
-- One row per accepted request_id; `canonical_outcome` carries the exact
-- acceptance bytes for byte-identical replays, and the partial unique index
-- below enforces at most one live (record not yet signed) intent per user.
CREATE TABLE public.user_erasure_requests (
    request_id text NOT NULL,
    user_id uuid NOT NULL,
    request_digest text NOT NULL,
    canonical_outcome bytea NOT NULL,
    recorded_at timestamp with time zone NOT NULL,
    withdrawal_window_ends_at timestamp with time zone,
    record_issued_at timestamp with time zone,
    account_status_record_id text,
    PRIMARY KEY (request_id),
    CONSTRAINT erasure_outcome_sealed CHECK (substring(canonical_outcome FROM 1 FOR 4) = convert_to('sg1:', 'UTF8'))
);

CREATE UNIQUE INDEX user_erasure_requests_live_intent_idx
    ON public.user_erasure_requests (user_id) WHERE record_issued_at IS NULL;

-- Per-issuance state for stream continuations of a holder's erasure evidence.
-- Request deletion removes only auxiliary state. No public holder credential
-- or request contents are duplicated in this table.
CREATE TABLE public.erasure_page_handles (
    handle text COLLATE "C" PRIMARY KEY CHECK (
        octet_length(handle) BETWEEN 22 AND 256 AND handle ~ '^[A-Za-z0-9_-]+$'),
    request_id text NOT NULL REFERENCES public.user_erasure_requests (request_id) ON DELETE CASCADE,
    binding_digest bytea NOT NULL CHECK (octet_length(binding_digest) = 32),
    snapshot_digest bytea NOT NULL CHECK (octet_length(snapshot_digest) = 32),
    item_offset bigint NOT NULL CHECK (item_offset > 0),
    issued_at timestamptz NOT NULL CHECK (isfinite(issued_at) AND date_trunc('milliseconds',issued_at) = issued_at),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at) AND date_trunc('milliseconds',expires_at) = expires_at),
    CHECK (issued_at < expires_at AND expires_at - issued_at <= interval '168 hours')
);
CREATE INDEX erasure_page_handles_request_idx ON public.erasure_page_handles (request_id);
CREATE INDEX erasure_page_handles_expiry_idx ON public.erasure_page_handles (expires_at, handle);

CREATE TABLE public.recovery_completion_grant_issuances (
    issuer_id text NOT NULL,
    principal_id text NOT NULL,
    account_station_id text NOT NULL,
    transaction_id text NOT NULL,
    terminal_receipt_digest text NOT NULL CHECK (terminal_receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
    local_account_id uuid NOT NULL,
    reanchor_ref jsonb NOT NULL,
    device_authorization_ref jsonb NOT NULL,
    new_device_generation bigint NOT NULL CHECK (new_device_generation > 0),
    canonical_request_digest text NOT NULL,
    canonical_request bytea NOT NULL,
    session_grant_operation_id uuid NOT NULL,
    canonical_outcome bytea NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    CONSTRAINT recovery_completion_grant_issuances_canonical_request_sealed CHECK (substring(canonical_request FROM 1 FOR 4) = convert_to('sg1:', 'UTF8')),
    CONSTRAINT recovery_completion_grant_issuances_canonical_outcome_sealed CHECK (substring(canonical_outcome FROM 1 FOR 4) = convert_to('sg1:', 'UTF8')),
    CONSTRAINT recovery_completion_grant_issuances_principal_core_valid CHECK (principal_id ~ '^ak:did_core:[a-z0-9]+:[^[:space:]/?#]+$')
    -- Recovery completes as one atomic unit: both Events land on one PCR Realm
    -- stream at strictly consecutive positions. One StreamCommit carries exactly
    -- one Event, so the pair names two distinct commit ids and two distinct
    -- Event ids. The ledger refuses to record any other shape.
    ,CONSTRAINT recovery_completion_grant_issuances_consecutive_pcr_commit CHECK (
        reanchor_ref->'stream_ref' = device_authorization_ref->'stream_ref'
        AND reanchor_ref->'stream_ref'->>'kind' = 'realm'
        AND reanchor_ref->>'commit_id' <> device_authorization_ref->>'commit_id'
        AND reanchor_ref->>'event_id' <> device_authorization_ref->>'event_id'
        AND (device_authorization_ref->>'stream_position')::bigint
            = (reanchor_ref->>'stream_position')::bigint + 1
    )
);

COMMENT ON COLUMN public.recovery_completion_grant_issuances.reanchor_ref IS 'Closed CommittedEventRef of the accepted recovery re-anchor Event.';
COMMENT ON COLUMN public.recovery_completion_grant_issuances.device_authorization_ref IS 'Closed CommittedEventRef of the replacement-device authorization Event committed immediately after the re-anchor on the same PCR Realm stream. One StreamCommit carries exactly one Event, so the pair always names two distinct commit ids.';

CREATE TABLE public.admin_operation_logs (
    id uuid NOT NULL,
    admin_user_id uuid NOT NULL,
    operation text NOT NULL,
    resource_type text NOT NULL,
    resource_id uuid,
    details jsonb DEFAULT '{}'::jsonb NOT NULL,
    ip_address inet,
    user_agent text,
    audit_signature text,
    created_at timestamp with time zone NOT NULL
);

COMMENT ON COLUMN public.admin_operation_logs.audit_signature IS 'Detached signature (base64url-unpadded) over canonical JSON of the row, signed with the coauth service key. NULL during rollout.';

CREATE TABLE public.organization_principal_controls (
    id uuid NOT NULL,
    organization_id text NOT NULL,
    organization_did text NOT NULL,
    principal_control_realm_id text NOT NULL,
    control_stream_ref text NOT NULL,
    pcr_commit_ref text,
    bootstrap_authorization text NOT NULL,
    bootstrap_delegation_ref text,
    executed_by text,
    bootstrap_proof_digest text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT organization_principal_controls_pcr_commit_ref_shape CHECK (pcr_commit_ref IS NULL OR pcr_commit_ref ~ '^ak:stream_commit:[A-Za-z0-9_-]{44}$'::text)
);

COMMENT ON COLUMN public.organization_principal_controls.pcr_commit_ref IS 'Authority-signed StreamCommit of the PCR Realm stream the control state was evaluated at. NULL means the control state carries no authority commit yet.';

COMMENT ON TABLE public.organization_principal_controls IS 'Organization principal control state (identity-did.md Â§7). One row per stable organization identity, retaining the exact bootstrap DID evidence. There is intentionally no shared-credential/password column: an organization principal is controlled by DID keys + delegations only, never a shared human login.';

CREATE TABLE public.organization_delegations (
    id uuid NOT NULL,
    delegation_ref text NOT NULL,
    organization_id text NOT NULL,
    delegate_id text NOT NULL,
    issuer_role text NOT NULL,
    purposes text[] DEFAULT '{}'::text[] NOT NULL,
    covered_relationships text[] DEFAULT '{}'::text[] NOT NULL,
    covered_control_scopes text[] DEFAULT '{}'::text[] NOT NULL,
    status text NOT NULL,
    valid_from timestamp with time zone NOT NULL,
    valid_until timestamp with time zone,
    created_by text NOT NULL,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

COMMENT ON TABLE public.organization_delegations IS 'Stable organization identity delegations to Account Authority / governance service principals. Backs the SDK RealmOrganizationDelegationResolver and the ak.realm.organization issuance + audit API.';

CREATE TABLE public.admin_invite_review_queue (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    peer_principal_id text NOT NULL,
    target_holder_principal_id text NOT NULL,
    request_reference text NOT NULL,
    scope text NOT NULL,
    requesting_admin_localpart text,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    resolved_at timestamp with time zone,
    resolution_note text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT admin_invite_review_queue_request_reference_non_empty CHECK ((btrim(request_reference) <> ''::text)),
    CONSTRAINT admin_invite_review_queue_peer_principal_id_shape CHECK ((peer_principal_id LIKE 'ak:did_core:%'::text)),
    CONSTRAINT admin_invite_review_queue_scope_non_empty CHECK ((btrim(scope) <> ''::text)),
    CONSTRAINT admin_invite_review_queue_status_known CHECK ((status = ANY (ARRAY['pending'::text, 'approved'::text, 'rejected'::text]))),
    CONSTRAINT admin_invite_review_queue_target_holder_principal_id_shape CHECK ((target_holder_principal_id LIKE 'ak:did_core:%'::text))
);

CREATE TABLE public.notification_deliveries (
    id uuid NOT NULL,
    notification_request_id uuid NOT NULL,
    channel text NOT NULL,
    destination jsonb NOT NULL,
    provider_binding_key text,
    provider_message_id text,
    attempt_count integer NOT NULL,
    status text NOT NULL,
    last_failure jsonb,
    reserved_at timestamp with time zone,
    sent_at timestamp with time zone,
    delivered_at timestamp with time zone,
    failed_at timestamp with time zone,
    next_retry_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.notification_event_logs (
    id uuid NOT NULL,
    notification_request_id uuid NOT NULL,
    notification_delivery_id uuid,
    kind text NOT NULL,
    actor jsonb NOT NULL,
    summary text,
    audit_context jsonb NOT NULL,
    occurred_at timestamp with time zone NOT NULL
);

CREATE TABLE public.notification_preferences (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    channel text NOT NULL,
    enabled boolean NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.notification_requests (
    id uuid NOT NULL,
    template_key text NOT NULL,
    locale text NOT NULL,
    source jsonb NOT NULL,
    payload jsonb NOT NULL,
    status text NOT NULL,
    dedupe_key text,
    correlation_key text,
    scheduled_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    cancelled_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.notification_template_versions (
    id uuid NOT NULL,
    template_key text NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    channel text NOT NULL,
    locale text DEFAULT 'en'::text NOT NULL,
    subject_template text,
    body_template text NOT NULL,
    published_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.oauth_access_tokens (
    id uuid NOT NULL,
    oauth_session_id uuid NOT NULL,
    access_token text NOT NULL,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    first_used_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.oauth_authorization_grants (
    id uuid NOT NULL,
    oauth_client_id uuid NOT NULL,
    oauth_session_id uuid,
    authorization_code text,
    redirect_uri text NOT NULL,
    scope text NOT NULL,
    state text,
    nonce text,
    response_mode text DEFAULT 'query'::text NOT NULL,
    code_challenge_method text,
    code_challenge text,
    response_type_code boolean NOT NULL,
    response_type_id_token boolean NOT NULL,
    consent_required boolean DEFAULT false NOT NULL,
    fulfilled_at timestamp with time zone,
    cancelled_at timestamp with time zone,
    exchanged_at timestamp with time zone,
    login_hint text,
    locale text,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.oauth_client_localized_metadata (
    client_id uuid NOT NULL,
    locale text NOT NULL,
    field text NOT NULL,
    value text NOT NULL,
    CONSTRAINT oauth_client_localized_metadata_field_check CHECK ((field = ANY (ARRAY['client_name'::text, 'logo_uri'::text, 'client_uri'::text, 'policy_uri'::text, 'tos_uri'::text])))
);

CREATE TABLE public.oauth_clients (
    id uuid NOT NULL,
    encrypted_client_secret text,
    grant_type_authorization_code boolean NOT NULL,
    grant_type_refresh_token boolean NOT NULL,
    grant_type_client_credentials boolean DEFAULT false NOT NULL,
    grant_type_device_code boolean,
    client_name text,
    logo_uri text,
    client_uri text,
    policy_uri text,
    tos_uri text,
    jwks_uri text,
    jwks jsonb,
    id_token_signed_response_alg text,
    token_endpoint_auth_method text,
    token_endpoint_auth_signing_alg text,
    initiate_login_uri text,
    userinfo_signed_response_alg text,
    redirect_uris text[] DEFAULT '{}'::text[] NOT NULL,
    application_type text,
    contacts text[] DEFAULT '{}'::text[] NOT NULL,
    is_static boolean,
    metadata_digest text,
    i18n jsonb DEFAULT '{}'::jsonb NOT NULL,
    created_at timestamp with time zone
);

CREATE TABLE public.oauth_device_code_grant (
    CONSTRAINT device_code_grant_state CHECK (
        num_nonnulls(fulfilled_at, rejected_at) = num_nonnulls(user_session_id)
        AND (exchanged_at IS NULL) = (oauth_session_id IS NULL)
        AND (exchanged_at IS NULL OR fulfilled_at IS NOT NULL)
    ),
    id uuid NOT NULL,
    oauth_client_id uuid NOT NULL,
    scope text NOT NULL,
    user_code text NOT NULL,
    device_code text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    fulfilled_at timestamp with time zone,
    rejected_at timestamp with time zone,
    exchanged_at timestamp with time zone,
    oauth_session_id uuid,
    user_session_id uuid,
    ip_address inet,
    user_agent text,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.oauth_refresh_tokens (
    id uuid NOT NULL,
    oauth_session_id uuid NOT NULL,
    oauth_access_token_id uuid,
    refresh_token text NOT NULL,
    consumed_at timestamp with time zone,
    revoked_at timestamp with time zone,
    next_oauth_refresh_token_id uuid,
    chain_root_oauth_refresh_token_id uuid NOT NULL,
    chain_created_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.oauth_session_grant_operations (
    id uuid NOT NULL,
    issuer_id text NOT NULL,
    operation_kind text NOT NULL,
    proof_kind text,
    request_identity text NOT NULL,
    canonical_intent_digest bytea NOT NULL,
    canonical_intent bytea,
    operation_selector jsonb,
    reserved_grant_id uuid,
    reserved_credential_digest bytea,
    reserved_session_grant text,
    session_chain_handle text,
    grant_not_before timestamp with time zone,
    grant_expires_at timestamp with time zone,
    state text NOT NULL,
    proof_authorization_ref text,
    proof_authorization_checkpoint jsonb,
    proof_expires_at timestamp with time zone,
    outcome_digest bytea,
    canonical_outcome bytea,
    target_session_grant_id uuid,
    result_grant_id uuid,
    affected_grant_ids uuid[] DEFAULT '{}'::uuid[] NOT NULL,
    retained_until timestamp with time zone NOT NULL,
    committed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT oauth_session_grant_operations_canonical_intent_sealed CHECK (substring(canonical_intent FROM 1 FOR 4) = convert_to('sg1:', 'UTF8')),
    CONSTRAINT oauth_session_grant_operations_canonical_outcome_sealed CHECK (substring(canonical_outcome FROM 1 FOR 4) = convert_to('sg1:', 'UTF8')),
    CONSTRAINT oauth_session_grant_operations_issuer_id_nonempty CHECK ((btrim(issuer_id) <> ''::text)),
    CONSTRAINT oauth_session_grant_operations_request_identity_nonempty CHECK ((btrim(request_identity) <> ''::text)),
    CONSTRAINT oauth_session_grant_operations_kind_valid CHECK ((operation_kind = ANY (ARRAY['issue'::text, 'refresh'::text, 'revoke'::text]))),
    CONSTRAINT oauth_session_grant_operations_proof_kind_shape CHECK ((((operation_kind = 'issue'::text) AND (proof_kind IS NOT NULL)) OR ((operation_kind <> 'issue'::text) AND (proof_kind IS NULL)))),
    CONSTRAINT oauth_session_grant_operations_digest_length CHECK ((octet_length(canonical_intent_digest) = 32)),
    CONSTRAINT oauth_session_grant_operations_seed_shape CHECK (
        (operation_kind = 'revoke' AND reserved_grant_id IS NULL AND reserved_credential_digest IS NULL AND reserved_session_grant IS NULL AND session_chain_handle IS NULL AND grant_not_before IS NULL AND grant_expires_at IS NULL)
        OR (operation_kind <> 'revoke' AND reserved_grant_id IS NOT NULL AND reserved_credential_digest IS NOT NULL
            AND octet_length(reserved_credential_digest) = 32
            AND substring(reserved_grant_id::text from 15 for 1) = '7'
            AND substring(reserved_grant_id::text from 20 for 1) IN ('8','9','a','b')
            AND ((state = 'evicted' AND reserved_session_grant IS NULL AND session_chain_handle IS NULL AND grant_not_before IS NULL AND grant_expires_at IS NULL)
            OR (state <> 'evicted' AND reserved_session_grant IS NOT NULL AND session_chain_handle IS NOT NULL AND grant_not_before IS NOT NULL AND grant_expires_at IS NOT NULL
            AND reserved_session_grant ~ '^sg1:[A-Za-z0-9+/]+={0,2}$'
            AND btrim(session_chain_handle) <> '' AND grant_expires_at > grant_not_before)))),
    CONSTRAINT oauth_session_grant_operations_outcome_digest_length CHECK (((outcome_digest IS NULL) OR (octet_length(outcome_digest) = 32))),
    CONSTRAINT oauth_session_grant_operations_record_id_shape CHECK (
        (target_session_grant_id IS NULL OR (substring(target_session_grant_id::text from 15 for 1) = '7' AND substring(target_session_grant_id::text from 20 for 1) IN ('8','9','a','b')))
        AND (result_grant_id IS NULL OR (substring(result_grant_id::text from 15 for 1) = '7' AND substring(result_grant_id::text from 20 for 1) IN ('8','9','a','b')))),
    CONSTRAINT oauth_session_grant_operations_state_valid CHECK ((state = ANY (ARRAY['reserved'::text, 'authorized'::text, 'committed'::text, 'evicted'::text]))),
    CONSTRAINT oauth_session_grant_operations_retention_valid CHECK ((retained_until > created_at)),
    CONSTRAINT oauth_session_grant_operations_authorization_shape CHECK ((((state = 'reserved'::text) AND (proof_authorization_ref IS NULL) AND (proof_authorization_checkpoint IS NULL) AND (proof_expires_at IS NULL)) OR ((state = ANY (ARRAY['authorized'::text, 'committed'::text])) AND (proof_authorization_ref IS NOT NULL) AND (proof_authorization_checkpoint IS NOT NULL) AND (proof_expires_at IS NOT NULL) AND (retained_until >= proof_expires_at)) OR ((state = 'evicted'::text) AND (proof_authorization_ref IS NULL) AND (proof_authorization_checkpoint IS NULL) AND (proof_expires_at IS NULL)))),
    CONSTRAINT oauth_session_grant_operations_outcome_shape CHECK ((((state = ANY (ARRAY['reserved'::text, 'authorized'::text])) AND (result_grant_id IS NULL) AND (cardinality(affected_grant_ids) = 0) AND (outcome_digest IS NULL) AND (canonical_outcome IS NULL) AND (committed_at IS NULL)) OR ((state = 'committed'::text) AND (outcome_digest IS NOT NULL) AND (canonical_outcome IS NOT NULL) AND (committed_at IS NOT NULL) AND (((operation_kind = 'issue'::text) AND (target_session_grant_id IS NULL) AND (result_grant_id IS NOT NULL) AND (cardinality(affected_grant_ids) = 0)) OR ((operation_kind = 'refresh'::text) AND (target_session_grant_id IS NOT NULL) AND (result_grant_id IS NOT NULL) AND (cardinality(affected_grant_ids) = 0)) OR ((operation_kind = 'revoke'::text) AND (result_grant_id IS NULL)))) OR ((state = 'evicted'::text) AND (canonical_intent IS NULL) AND (proof_authorization_ref IS NULL) AND (proof_authorization_checkpoint IS NULL) AND (proof_expires_at IS NULL) AND (outcome_digest IS NULL) AND (canonical_outcome IS NULL))))
);

CREATE TABLE public.device_revocations (
    local_account_id text NOT NULL,
    device_id text NOT NULL,
    registered_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone NOT NULL,
    PRIMARY KEY (local_account_id, device_id)
);

CREATE TABLE public.oauth_session_grants (
    id uuid NOT NULL,
    grant_id uuid NOT NULL CHECK (substring(grant_id::text from 15 for 1) = '7' AND substring(grant_id::text from 20 for 1) IN ('8','9','a','b')),
    issuance_operation_id uuid NOT NULL,
    user_session_id uuid,
    issuer_id text NOT NULL,
    subject_id text NOT NULL,
    local_account_id text NOT NULL,
    device_id text,
    audience_id text NOT NULL,
    scope_list text[] NOT NULL,
    session_grant text NOT NULL,
    credential_digest bytea NOT NULL,
    canonical_metadata bytea NOT NULL,
    session_chain_handle text NOT NULL,
    session_public_key text NOT NULL,
    credential_class text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    lifecycle_state text NOT NULL,
    revoked_at timestamp with time zone,
    superseded_at timestamp with time zone,
    successor_grant_id uuid,
    created_at timestamp with time zone NOT NULL
    ,CONSTRAINT oauth_session_grants_credential_digest_valid CHECK (octet_length(credential_digest) = 32)
    ,CONSTRAINT oauth_session_grants_secret_valid CHECK (session_grant ~ '^sg1:[A-Za-z0-9+/]+={0,2}$')
    ,CONSTRAINT oauth_session_grants_session_chain_handle_nonempty CHECK ((btrim(session_chain_handle) <> ''::text))
    ,CONSTRAINT oauth_session_grants_local_account_id_valid CHECK ((btrim(local_account_id) <> ''::text) AND (length(local_account_id) <= 255) AND (local_account_id !~ '^(ak|did):'::text))
    ,CONSTRAINT oauth_session_grants_lifecycle_valid CHECK ((lifecycle_state = ANY (ARRAY['active'::text, 'revoked'::text, 'superseded'::text])) AND (((lifecycle_state = 'active'::text) AND (revoked_at IS NULL) AND (superseded_at IS NULL) AND (successor_grant_id IS NULL)) OR ((lifecycle_state = 'revoked'::text) AND (revoked_at IS NOT NULL) AND (superseded_at IS NULL) AND (successor_grant_id IS NULL)) OR ((lifecycle_state = 'superseded'::text) AND (revoked_at IS NULL) AND (superseded_at IS NOT NULL) AND (successor_grant_id IS NOT NULL))))
    ,CONSTRAINT oauth_session_grants_successor_id_valid CHECK (successor_grant_id IS NULL OR (substring(successor_grant_id::text from 15 for 1) = '7' AND substring(successor_grant_id::text from 20 for 1) IN ('8','9','a','b')))
    ,CONSTRAINT oauth_session_grants_expiry_valid CHECK ((expires_at > created_at))
);


CREATE TABLE public.oauth_sessions (
    id uuid NOT NULL,
    user_session_id uuid,
    oauth_client_id uuid NOT NULL,
    user_id uuid NOT NULL,
    scope_list text[] NOT NULL,
    finished_at timestamp with time zone,
    user_agent text,
    last_active_at timestamp with time zone,
    last_active_ip inet,
    human_name text,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.personal_access_tokens (
    id uuid NOT NULL,
    personal_session_id uuid NOT NULL,
    access_token_sha256 bytea NOT NULL,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT personal_access_tokens_access_token_sha256_check CHECK ((length(access_token_sha256) = 32))
);

CREATE TABLE public.personal_sessions (
    id uuid NOT NULL,
    owner_user_id uuid,
    owner_oauth_client_id uuid,
    actor_user_id uuid NOT NULL,
    human_name text NOT NULL,
    scope_list text[] NOT NULL,
    revoked_at timestamp with time zone,
    last_active_at timestamp with time zone,
    last_active_ip inet,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.policy_data (
    id uuid NOT NULL,
    data jsonb NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.principal_did_owners (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    principal_id text NOT NULL,
    key_log_head text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
);

CREATE TABLE public.principal_did_bindings (
    id uuid NOT NULL,
    principal_did_owner_id uuid NOT NULL,
    user_id uuid NOT NULL,
    audience_id text NOT NULL,
    verified_did text NOT NULL,
    verified_version_id text NOT NULL,
    binding_receipt jsonb NOT NULL,
    accepted_id text NOT NULL,
    binding_revision bigint NOT NULL,
    binding_receipt_digest text NOT NULL,
    account_id jsonb NOT NULL,
    principal_control_realm_id text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL
    ,CONSTRAINT principal_did_binding_basis_shape CHECK (audience_id = accepted_id AND audience_id LIKE 'ak:did_core:%' AND binding_revision >= 1 AND binding_receipt_digest ~ '^sha256:[0-9a-f]{64}$'::text AND principal_control_realm_id LIKE 'ak:realm:%')
    ,CONSTRAINT principal_did_binding_resolution_snapshot_shape CHECK (verified_did ~ '^did:[a-z0-9]+:[^[:space:]/?#]+$'::text AND btrim(verified_version_id) <> ''::text AND jsonb_typeof(binding_receipt) = 'object'::text AND jsonb_typeof(account_id) = 'object'::text)
);

-- Durable exact-replay ledger for short-lived Account Authority controller
-- lifecycle gate attestations. A reserved row without canonical_outcome is an
-- indeterminate issuance fence and is never re-signed on retry.
CREATE TABLE public.controller_gate_attestation_issuances (
    request_id uuid PRIMARY KEY,
    canonical_intent_digest text NOT NULL,
    principal_id text NOT NULL,
    agent_authority_id text NOT NULL,
    canonical_outcome bytea,
    outcome_digest text,
    attestation_expires_at timestamp with time zone,
    retained_until timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    committed_at timestamp with time zone,
    CONSTRAINT controller_gate_principal_core_valid CHECK (principal_id ~ '^ak:did_core:[a-z0-9]+:[^[:space:]/?#]+$'),
    CONSTRAINT controller_gate_intent_digest_valid CHECK (canonical_intent_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT controller_gate_outcome_shape CHECK ((canonical_outcome IS NULL AND outcome_digest IS NULL AND attestation_expires_at IS NULL AND committed_at IS NULL) OR (canonical_outcome IS NOT NULL AND outcome_digest ~ '^sha256:[0-9a-f]{64}$' AND attestation_expires_at IS NOT NULL AND committed_at IS NOT NULL)),
    CONSTRAINT controller_gate_retention_valid CHECK (retained_until > created_at)
);

CREATE TABLE public.account_handoff_creation_attempts (
    request_id uuid NOT NULL,
    request_digest text NOT NULL,
    canonical_intent_digest text NOT NULL,
    canonical_intent bytea NOT NULL,
    holder_jkt text NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    authorization_code_digest text NOT NULL,
    dpop_jti_digest text NOT NULL,
    state text NOT NULL,
    authorization_checkpoint jsonb,
    canonical_outcome bytea,
    outcome_digest text,
    retained_until timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    authorized_at timestamp with time zone,
    committed_at timestamp with time zone,
    CONSTRAINT account_handoff_creation_attempts_request_digest_valid CHECK ((request_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT account_handoff_creation_attempts_intent_digest_valid CHECK ((canonical_intent_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT account_handoff_creation_attempts_code_digest_valid CHECK ((authorization_code_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT account_handoff_creation_attempts_jti_digest_valid CHECK ((dpop_jti_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT account_handoff_creation_attempts_holder_jkt_valid CHECK ((holder_jkt ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'::text)),
    CONSTRAINT account_handoff_creation_attempts_state_closed CHECK ((state = ANY (ARRAY['reserved'::text, 'authorized'::text, 'committed'::text]))),
    CONSTRAINT account_handoff_creation_attempts_outcome_digest_valid CHECK (((outcome_digest IS NULL) OR (outcome_digest ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT account_handoff_creation_attempts_state_shape CHECK (((state = 'reserved'::text AND authorization_checkpoint IS NULL AND canonical_outcome IS NULL AND outcome_digest IS NULL AND authorized_at IS NULL AND committed_at IS NULL) OR (state = 'authorized'::text AND authorization_checkpoint IS NOT NULL AND canonical_outcome IS NULL AND outcome_digest IS NULL AND authorized_at IS NOT NULL AND committed_at IS NULL) OR (state = 'committed'::text AND authorization_checkpoint IS NOT NULL AND canonical_outcome IS NOT NULL AND outcome_digest IS NOT NULL AND authorized_at IS NOT NULL AND committed_at IS NOT NULL))),
    CONSTRAINT account_handoff_creation_attempts_retention_valid CHECK ((retained_until > created_at))
);

CREATE TABLE public.account_handoff_grants (
    id uuid NOT NULL,
    request_id uuid NOT NULL,
    request_digest text NOT NULL,
    local_account_id uuid NOT NULL,
    browser_session_id uuid,
    audience_id text NOT NULL,
    cnf_jkt text NOT NULL,
    allowed_operations text[] NOT NULL,
    account_handoff_grant text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    revoked_at timestamp with time zone,
    consumed_at timestamp with time zone,
    CONSTRAINT account_handoff_grants_request_digest_valid CHECK ((request_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT account_handoff_grants_audience_id_nonempty CHECK ((btrim(audience_id) <> ''::text)),
    CONSTRAINT account_handoff_grants_cnf_jkt_valid CHECK ((cnf_jkt ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'::text)),
    CONSTRAINT account_handoff_grants_allowed_operations_closed CHECK ((allowed_operations = ARRAY[
        'ak.gate.account.read.onboarding.v1'::text,
        'ak.gate.account.identity_creation.command.abandon.v1'::text,
        'ak.gate.account.command.register.v1'::text,
        'ak.gate.account.device_pairing.command.create.v1'::text,
        'ak.gate.account.session_grant.command.issue.v1'::text,
        'ak.gate.account.recovery_completion_grant.command.issue.v1'::text,
        'ak.gate.account.erasure_request.command.create.v1'::text
    ])),
    CONSTRAINT account_handoff_grants_token_nonempty CHECK ((length(account_handoff_grant) >= 32)),
    CONSTRAINT account_handoff_grants_expiry_valid CHECK ((expires_at > issued_at))
);

-- Account Authority-owned device-pairing pending ledger.  The anonymous
-- stage is deliberately account-less; finalize installs the signed AccountId
-- and target proof in the same transaction that supersedes every other
-- unaccepted ready_for_claim row for that AccountId.
CREATE TABLE public.device_pairing_pending (
    device_pairing_request_id text PRIMARY KEY,
    stage_idempotency_key text NOT NULL UNIQUE,
    stage_request_digest text NOT NULL,
    stage_outcome bytea NOT NULL,
    pairing_code text NOT NULL UNIQUE,
    new_device_public_key jsonb NOT NULL,
    client_nonce text NOT NULL,
    display_name text,
    device_metadata jsonb,
    gate_audience_uri text NOT NULL,
    server_nonce text NOT NULL,
    state text NOT NULL,
    account_id jsonb,
    target_proof jsonb,
    candidate_pop jsonb,
    finalize_request_digest text,
    finalize_outcome bytea,
    claimed_by_device_id text,
    expires_at timestamp with time zone NOT NULL,
    retained_until timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    finalized_at timestamp with time zone,
    superseded_at timestamp with time zone,
    code_consumed_at timestamp with time zone,
    abuse_locked_at timestamp with time zone,
    admission_state text,
    admission_approving_account_id jsonb,
    admission_approving_device_id text,
    admission_request_digest text,
    admission_request_bytes bytea,
    admission_authorize_event_bytes bytea,
    admission_authorize_event_id text,
    admission_recorded_commit_bytes bytea,
    admission_recorded_commit_digest text,
    admission_terminal_outcome_bytes bytea,
    admission_submission_started_at timestamp with time zone,
    admission_commit_recorded_at timestamp with time zone,
    admission_completed_at timestamp with time zone,
    authorized_device_id text,
    authorized_event_ref jsonb,
    CONSTRAINT device_pairing_request_id_valid CHECK (device_pairing_request_id ~ '^ak:device_pairing_request:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
    CONSTRAINT device_pairing_stage_idempotency_key_valid CHECK (stage_idempotency_key ~ '^[A-Za-z0-9._~:-]{1,128}$'),
    CONSTRAINT device_pairing_stage_request_digest_valid CHECK (stage_request_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT device_pairing_stage_outcome_nonempty CHECK (octet_length(stage_outcome) > 0),
    CONSTRAINT device_pairing_code_valid CHECK (pairing_code ~ '^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$'),
    CONSTRAINT device_pairing_nonce_valid CHECK (client_nonce ~ '^[A-Za-z0-9_-]{22,86}$' AND server_nonce ~ '^[A-Za-z0-9_-]{22,86}$'),
    CONSTRAINT device_pairing_gate_audience_nonempty CHECK (btrim(gate_audience_uri) <> ''),
    CONSTRAINT device_pairing_state_closed CHECK (state = ANY (ARRAY['staged'::text, 'ready_for_claim'::text, 'authorized'::text, 'expired'::text])),
    CONSTRAINT device_pairing_finalize_digest_valid CHECK (finalize_request_digest IS NULL OR finalize_request_digest ~ '^sha256:[0-9a-f]{64}$'),
    CONSTRAINT device_pairing_admission_state_closed CHECK (admission_state IS NULL OR admission_state = ANY (ARRAY['submission_pending'::text, 'commit_recorded'::text, 'completed'::text])),
    CONSTRAINT device_pairing_admission_digest_valid CHECK ((admission_request_digest IS NULL OR admission_request_digest ~ '^sha256:[0-9a-f]{64}$') AND (admission_recorded_commit_digest IS NULL OR admission_recorded_commit_digest ~ '^sha256:[0-9a-f]{64}$')),
    CONSTRAINT device_pairing_admission_shape CHECK (
        (admission_state IS NULL AND admission_approving_account_id IS NULL AND admission_approving_device_id IS NULL AND admission_request_digest IS NULL AND admission_request_bytes IS NULL AND admission_authorize_event_bytes IS NULL AND admission_authorize_event_id IS NULL AND admission_recorded_commit_bytes IS NULL AND admission_recorded_commit_digest IS NULL AND admission_terminal_outcome_bytes IS NULL AND admission_submission_started_at IS NULL AND admission_commit_recorded_at IS NULL AND admission_completed_at IS NULL AND authorized_device_id IS NULL AND authorized_event_ref IS NULL)
        OR
        (admission_state = 'submission_pending' AND admission_approving_account_id IS NOT NULL AND admission_approving_device_id IS NOT NULL AND admission_request_digest IS NOT NULL AND admission_request_bytes IS NOT NULL AND admission_authorize_event_bytes IS NOT NULL AND admission_authorize_event_id IS NOT NULL AND admission_recorded_commit_bytes IS NULL AND admission_recorded_commit_digest IS NULL AND admission_terminal_outcome_bytes IS NULL AND admission_submission_started_at IS NOT NULL AND admission_commit_recorded_at IS NULL AND admission_completed_at IS NULL AND authorized_device_id IS NULL AND authorized_event_ref IS NULL)
        OR
        (admission_state = 'commit_recorded' AND admission_approving_account_id IS NOT NULL AND admission_approving_device_id IS NOT NULL AND admission_request_digest IS NOT NULL AND admission_request_bytes IS NOT NULL AND admission_authorize_event_bytes IS NOT NULL AND admission_authorize_event_id IS NOT NULL AND admission_recorded_commit_bytes IS NOT NULL AND admission_recorded_commit_digest IS NOT NULL AND admission_terminal_outcome_bytes IS NULL AND admission_submission_started_at IS NOT NULL AND admission_commit_recorded_at IS NOT NULL AND admission_completed_at IS NULL AND authorized_device_id IS NULL AND authorized_event_ref IS NULL)
        OR
        (admission_state = 'completed' AND admission_approving_account_id IS NOT NULL AND admission_approving_device_id IS NOT NULL AND admission_request_digest IS NOT NULL AND admission_request_bytes IS NOT NULL AND admission_authorize_event_bytes IS NOT NULL AND admission_authorize_event_id IS NOT NULL AND admission_recorded_commit_bytes IS NOT NULL AND admission_recorded_commit_digest IS NOT NULL AND admission_terminal_outcome_bytes IS NOT NULL AND admission_submission_started_at IS NOT NULL AND admission_commit_recorded_at IS NOT NULL AND admission_completed_at IS NOT NULL AND authorized_device_id IS NOT NULL AND authorized_event_ref IS NOT NULL)
    ),
    CONSTRAINT device_pairing_retention_valid CHECK (expires_at > created_at AND retained_until > expires_at),
    CONSTRAINT device_pairing_finalize_shape CHECK (
        (state = 'staged' AND account_id IS NULL AND target_proof IS NULL AND finalize_request_digest IS NULL AND finalize_outcome IS NULL AND finalized_at IS NULL AND superseded_at IS NULL AND code_consumed_at IS NULL AND abuse_locked_at IS NULL)
        OR
        (state = 'ready_for_claim' AND account_id IS NOT NULL AND target_proof IS NOT NULL AND finalize_request_digest IS NOT NULL AND finalize_outcome IS NOT NULL AND finalized_at IS NOT NULL AND superseded_at IS NULL AND code_consumed_at IS NULL AND abuse_locked_at IS NULL)
        OR
        (state = 'authorized' AND account_id IS NOT NULL AND target_proof IS NOT NULL AND finalize_request_digest IS NOT NULL AND finalize_outcome IS NOT NULL AND finalized_at IS NOT NULL AND superseded_at IS NULL AND code_consumed_at IS NOT NULL AND abuse_locked_at IS NULL AND admission_state = 'completed')
        OR
        (state = 'expired' AND code_consumed_at IS NOT NULL AND ((account_id IS NULL AND target_proof IS NULL AND finalize_request_digest IS NULL AND finalize_outcome IS NULL AND finalized_at IS NULL) OR (account_id IS NOT NULL AND target_proof IS NOT NULL AND finalize_request_digest IS NOT NULL AND finalize_outcome IS NOT NULL AND finalized_at IS NOT NULL)))
    )
);

-- Private per-request failure budget.  No row is created for an unknown id;
-- the foreign key also removes the counter with its bounded pairing tombstone.
CREATE TABLE public.device_pairing_claim_receipts (
    account_id jsonb NOT NULL,
    approving_device_id text NOT NULL,
    claim_request_id text NOT NULL,
    authorization_event_id text NOT NULL,
    intent_digest text NOT NULL,
    device_pairing_request_id text NOT NULL,
    PRIMARY KEY (account_id, approving_device_id, claim_request_id)
);

CREATE TABLE public.device_pairing_abuse_ledger (
    device_pairing_request_id text PRIMARY KEY REFERENCES public.device_pairing_pending(device_pairing_request_id) ON DELETE CASCADE,
    failure_count smallint NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT device_pairing_failure_count_bounded CHECK (failure_count BETWEEN 1 AND 10)
);

CREATE TABLE public.identity_creation_leases (
    local_account_id uuid NOT NULL,
    audience_id text NOT NULL,
    lease_id text NOT NULL,
    holder_jkt text NOT NULL,
    fence bigint NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    reserved_principal_id text,
    reserved_registration_anchor_digest text,
    principal_registration_anchor jsonb,
    registration_did_evidence jsonb,
    state text NOT NULL,
    hosting_receipt jsonb,
    log_head_digest text,
    pcr_dispatch_request_digest text CHECK (pcr_dispatch_request_digest IS NULL OR pcr_dispatch_request_digest ~ '^sha256:[0-9a-f]{64}$'),
    pcr_genesis_request_digest text,
    pcr_genesis_outcome jsonb,
    binding_receipt jsonb,
    register_handoff_grant_id uuid,
    register_challenge_id text,
    register_request_digest text,
    register_outcome jsonb CHECK (register_outcome IS NULL OR (
        register_outcome ?& ARRAY['sealed', 'outcome_digest']
        AND register_outcome - 'sealed' - 'outcome_digest' = '{}'::jsonb
        AND (register_outcome ->> 'sealed') ~ '^sg1:[A-Za-z0-9+/]+={0,2}$'
        AND (register_outcome ->> 'outcome_digest') ~ '^sha256:[0-9a-f]{64}$'
    )),
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT identity_creation_leases_audience_id_nonempty CHECK ((btrim(audience_id) <> ''::text)),
    CONSTRAINT identity_creation_leases_lease_id_valid CHECK ((lease_id ~ '^[A-Za-z0-9_-]{22,128}$'::text)),
    CONSTRAINT identity_creation_leases_holder_jkt_valid CHECK ((holder_jkt ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'::text)),
    CONSTRAINT identity_creation_leases_fence_positive CHECK ((fence >= 1)),
    CONSTRAINT identity_creation_leases_registration_anchor_digest_valid CHECK (((reserved_registration_anchor_digest IS NULL) OR (reserved_registration_anchor_digest ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT identity_creation_leases_registration_evidence_object CHECK (((registration_did_evidence IS NULL) OR (jsonb_typeof(registration_did_evidence) = 'object'::text))),
    CONSTRAINT identity_creation_leases_head_digest_valid CHECK (((log_head_digest IS NULL) OR (log_head_digest ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT identity_creation_leases_pcr_request_digest_valid CHECK (((pcr_genesis_request_digest IS NULL) OR (pcr_genesis_request_digest ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT identity_creation_leases_pcr_outcome_object CHECK (((pcr_genesis_outcome IS NULL) OR (jsonb_typeof(pcr_genesis_outcome) = 'object'::text))),
    CONSTRAINT identity_creation_leases_register_challenge_id_valid CHECK (((register_challenge_id IS NULL) OR (register_challenge_id ~ '^[A-Za-z0-9_-]{22,128}$'::text))),
    CONSTRAINT identity_creation_leases_register_request_digest_valid CHECK (((register_request_digest IS NULL) OR (register_request_digest ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT identity_creation_leases_register_outcome_object CHECK (((register_outcome IS NULL) OR (jsonb_typeof(register_outcome) = 'object'::text))),
    CONSTRAINT identity_creation_leases_state_valid CHECK ((state = ANY (ARRAY['active'::text, 'reserved'::text, 'did_published'::text, 'pcr_accepted'::text, 'account_bound'::text, 'completed'::text]))),
    CONSTRAINT identity_creation_leases_reservation_complete CHECK ((((state = 'active'::text) AND (reserved_principal_id IS NULL) AND (reserved_registration_anchor_digest IS NULL) AND (principal_registration_anchor IS NULL)) OR ((state <> 'active'::text) AND (reserved_principal_id IS NOT NULL) AND (reserved_registration_anchor_digest IS NOT NULL) AND (principal_registration_anchor IS NOT NULL)))),
    CONSTRAINT identity_creation_leases_hosting_complete CHECK (
        (state IN ('active','reserved') AND hosting_receipt IS NULL AND log_head_digest IS NULL AND registration_did_evidence IS NULL) OR
        (state IN ('did_published','pcr_accepted','account_bound','completed')
            AND log_head_digest IS NOT NULL AND registration_did_evidence IS NOT NULL
            AND hosting_receipt IS NOT NULL AND jsonb_typeof(hosting_receipt)='object'
            AND hosting_receipt ? 'anchor' AND hosting_receipt->'anchor' = principal_registration_anchor
            AND hosting_receipt ? 'accepted_at' AND registration_did_evidence ? 'accepted_at'
            AND hosting_receipt->'accepted_at' = registration_did_evidence->'accepted_at')
    ),
    CONSTRAINT identity_creation_leases_pcr_complete CHECK ((((state = ANY (ARRAY['active'::text, 'reserved'::text, 'did_published'::text])) AND (pcr_genesis_request_digest IS NULL) AND (pcr_genesis_outcome IS NULL)) OR ((state = ANY (ARRAY['pcr_accepted'::text, 'account_bound'::text, 'completed'::text])) AND (pcr_genesis_request_digest IS NOT NULL) AND (pcr_genesis_outcome IS NOT NULL)))),
    CONSTRAINT identity_creation_leases_binding_complete CHECK ((((state <> ALL (ARRAY['account_bound'::text, 'completed'::text])) AND (binding_receipt IS NULL)) OR ((state = ANY (ARRAY['account_bound'::text, 'completed'::text])) AND (binding_receipt IS NOT NULL)))),
    CONSTRAINT identity_creation_leases_register_ledger_complete CHECK (((register_handoff_grant_id IS NULL) AND (register_challenge_id IS NULL) AND (register_request_digest IS NULL) AND (register_outcome IS NULL)) OR ((state <> 'active'::text) AND (register_handoff_grant_id IS NOT NULL) AND (register_challenge_id IS NOT NULL) AND (register_request_digest IS NOT NULL) AND (((state <> 'completed'::text) AND (register_outcome IS NULL)) OR ((state = 'completed'::text) AND (register_outcome IS NOT NULL)))))
);

-- Durable, append-only quota consumption.  The subject is the service's
-- salted account-subject digest, never the raw upstream OIDC `sub`.
CREATE TABLE public.identity_creation_rate_limit_events (
    id bigserial NOT NULL,
    request_id uuid NOT NULL,
    account_subject text NOT NULL,
    audience_id text NOT NULL,
    holder_jkt text NOT NULL,
    action text NOT NULL,
    occurred_at timestamp with time zone NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT identity_creation_rate_subject_valid CHECK ((account_subject ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_creation_rate_audience_id_nonempty CHECK ((btrim(audience_id) <> ''::text)),
    CONSTRAINT identity_creation_rate_holder_jkt_nonempty CHECK ((btrim(holder_jkt) <> ''::text)),
    CONSTRAINT identity_creation_rate_action_closed CHECK ((action = ANY (ARRAY['acquisition'::text, 'renewal'::text, 'challenge_issuance'::text])))
);

CREATE TABLE public.identity_binding_challenges (
    request_id uuid NOT NULL,
    request_digest text NOT NULL,
    local_account_id uuid NOT NULL,
    challenge_id text NOT NULL,
    account_subject text NOT NULL,
    principal_id text NOT NULL,
    did text NOT NULL,
    registration_anchor_digest text NOT NULL,
    did_version_id text NOT NULL,
    method_history_head text NOT NULL,
    control_key_digest text NOT NULL,
    pcr_realm_id text NOT NULL,
    realm_create_payload_digest text NOT NULL,
    founding_authorize_payload_digest text NOT NULL,
    initial_session_request_digest text NOT NULL,
    lease_id text NOT NULL,
    lease_fence bigint NOT NULL,
    dpop_jkt text NOT NULL,
    audience_id text NOT NULL,
    origin text NOT NULL,
    trust_domain text NOT NULL,
    issued_at timestamp with time zone NOT NULL,
    consumed_at timestamp with time zone,
    replaced_at timestamp with time zone,
    CONSTRAINT identity_binding_challenges_request_digest_valid CHECK ((request_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_challenge_id_valid CHECK ((challenge_id ~ '^[A-Za-z0-9_-]{22,128}$'::text)),
    CONSTRAINT identity_binding_challenges_registration_anchor_digest_valid CHECK ((registration_anchor_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_account_subject_valid CHECK ((account_subject ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_principal_core_valid CHECK ((principal_id ~ '^ak:did_core:[a-z0-9]+:[^[:space:]/?#]+$'::text)),
    CONSTRAINT identity_binding_challenges_did_bare CHECK ((did ~ '^did:[a-z0-9]+:[^[:space:]/?#]+$'::text)),
    CONSTRAINT identity_binding_challenges_did_version_nonempty CHECK ((btrim(did_version_id) <> ''::text)),
    CONSTRAINT identity_binding_challenges_method_history_head_valid CHECK ((method_history_head ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_control_key_digest_valid CHECK ((control_key_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_pcr_realm_id_nonempty CHECK ((btrim(pcr_realm_id) <> ''::text)),
    CONSTRAINT identity_binding_challenges_realm_create_digest_valid CHECK ((realm_create_payload_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_founding_authorize_digest_valid CHECK ((founding_authorize_payload_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_initial_session_digest_valid CHECK ((initial_session_request_digest ~ '^sha256:[0-9a-f]{64}$'::text)),
    CONSTRAINT identity_binding_challenges_lease_id_valid CHECK ((lease_id ~ '^[A-Za-z0-9_-]{22,128}$'::text)),
    CONSTRAINT identity_binding_challenges_lease_fence_positive CHECK ((lease_fence >= 1)),
    CONSTRAINT identity_binding_challenges_dpop_jkt_valid CHECK ((dpop_jkt ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'::text))
);

-- Exact terminal replay ledger for explicit provisional-identity abandonment.
CREATE TABLE public.identity_abandonments (
    request_id uuid PRIMARY KEY,
    request_digest text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
    local_account_id uuid NOT NULL,
    audience_id text NOT NULL,
    holder_jkt text NOT NULL CHECK (holder_jkt ~ '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'),
    outcome jsonb NOT NULL CHECK (jsonb_typeof(outcome) = 'object')
);

-- Append-only reservation preventing a published entry-0 orphan anchor from
-- ever being reused as a live identity root.
CREATE TABLE public.identity_orphan_anchor_tombstones (
    principal_id text PRIMARY KEY,
    did_version_id text NOT NULL,
    account_subject text NOT NULL,
    abandonment_request_id uuid NOT NULL UNIQUE,
    abandoned_at timestamp with time zone NOT NULL,
    CONSTRAINT identity_orphan_anchor_principal_core_valid CHECK ((principal_id ~ '^ak:did_core:[a-z0-9]+:[^[:space:]/?#]+$'::text)),
    CONSTRAINT identity_orphan_anchor_version_nonempty CHECK ((btrim(did_version_id) <> ''::text)),
    CONSTRAINT identity_orphan_anchor_account_subject_valid CHECK ((account_subject ~ '^sha256:[0-9a-f]{64}$'::text))
);

CREATE TABLE public.queue_jobs (
    id uuid NOT NULL,
    status text DEFAULT 'available'::text NOT NULL,
    started_at timestamp with time zone,
    started_by uuid,
    completed_at timestamp with time zone,
    queue_name text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    metadata jsonb DEFAULT '{}'::jsonb NOT NULL,
    failed_at timestamp with time zone,
    failed_reason text,
    attempt integer DEFAULT 0 NOT NULL,
    next_attempt_id uuid,
    scheduled_at timestamp with time zone,
    schedule_name text,
    created_at timestamp with time zone NOT NULL
);

CREATE UNLOGGED TABLE public.queue_leader (
    active boolean DEFAULT true NOT NULL,
    elected_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    queue_worker_id uuid NOT NULL
);

CREATE TABLE public.queue_schedules (
    schedule_name text NOT NULL,
    last_scheduled_at timestamp with time zone,
    last_scheduled_job_id uuid
);

CREATE TABLE public.queue_workers (
    id uuid NOT NULL,
    registered_at timestamp with time zone NOT NULL,
    last_seen_at timestamp with time zone NOT NULL,
    shutdown_at timestamp with time zone
);

CREATE TABLE public.risk_action_proposals (
    id uuid NOT NULL,
    account_id uuid NOT NULL,
    action text NOT NULL,
    proposer_id text NOT NULL,
    reason text NOT NULL,
    ticket text,
    state text DEFAULT 'draft'::text NOT NULL,
    approval_proofs jsonb DEFAULT '[]'::jsonb NOT NULL,
    required_approvals integer NOT NULL,
    approved_at timestamp with time zone,
    executed_at timestamp with time zone,
    cancelled_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT risk_action_proposals_action_non_empty CHECK ((btrim(action) <> ''::text)),
    CONSTRAINT risk_action_proposals_proposer_id_format CHECK ((proposer_id ~ '^ak:did_core:[A-Za-z0-9._:%-]+$'::text)),
    CONSTRAINT risk_action_proposals_reason_non_empty CHECK ((btrim(reason) <> ''::text)),
    CONSTRAINT risk_action_proposals_required_approvals_positive CHECK ((required_approvals >= 1)),
    CONSTRAINT risk_action_proposals_state_valid CHECK ((state = ANY (ARRAY['draft'::text, 'approved'::text, 'executed'::text, 'cancelled'::text, 'rejected'::text])))
);

CREATE TABLE public.station_trust_enrollments (
    name text NOT NULL,
    canonical_endpoint text NOT NULL,
    service_id text NOT NULL,
    service_kind text NOT NULL,
    did text NOT NULL,
    method_history_head text NOT NULL,
    version_id text NOT NULL,
    source text NOT NULL,
    enrolled_at timestamp with time zone DEFAULT now() NOT NULL,
    last_verified_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT station_trust_enrollments_name_non_empty CHECK ((btrim(name) <> ''::text)),
    CONSTRAINT station_trust_enrollments_canonical_endpoint_non_empty CHECK ((btrim(canonical_endpoint) <> ''::text)),
    CONSTRAINT station_trust_enrollments_service_id_non_empty CHECK ((btrim(service_id) <> ''::text)),
    CONSTRAINT station_trust_enrollments_service_kind_valid CHECK ((service_kind = 'station'::text)),
    CONSTRAINT station_trust_enrollments_did_non_empty CHECK ((btrim(did) <> ''::text)),
    CONSTRAINT station_trust_enrollments_method_history_head_non_empty CHECK ((btrim(method_history_head) <> ''::text)),
    CONSTRAINT station_trust_enrollments_version_id_non_empty CHECK ((btrim(version_id) <> ''::text)),
    CONSTRAINT station_trust_enrollments_source_valid CHECK ((source = ANY (ARRAY['automatic_verified'::text, 'operator_replacement'::text])))
);

COMMENT ON TABLE public.station_trust_enrollments IS 'Deployment-local Station trust binding established by full method-native verification, with explicit operator replacement reserved for recovery.';

CREATE TABLE public.station_trust_audits (
    id uuid NOT NULL,
    enrollment_name text NOT NULL,
    action text NOT NULL,
    service_id text,
    previous_service_id text,
    detail text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT station_trust_audits_action_valid CHECK ((action = ANY (ARRAY['enrolled'::text, 'verification_failed'::text, 'replaced'::text, 'endpoint_relocated'::text, 'revoked'::text])))
);

COMMENT ON TABLE public.station_trust_audits IS 'Append-only audit log covering automatic trust enrollment, verification failures, verified endpoint relocation, explicit identity replacement and revocation.';

CREATE TABLE public.upstream_oauth_authorization_sessions (
    id uuid NOT NULL,
    upstream_oauth_provider_id uuid CONSTRAINT upstream_oauth_authorizatio_upstream_oauth_provider_id_not_null NOT NULL,
    upstream_oauth_link_id uuid,
    id_token text,
    state text NOT NULL,
    code_challenge_verifier text,
    nonce text,
    completed_at timestamp with time zone,
    consumed_at timestamp with time zone,
    id_token_claims jsonb,
    userinfo jsonb,
    extra_callback_parameters jsonb,
    unlinked_at timestamp with time zone,
    user_session_id uuid,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.upstream_oauth_links (
    id uuid NOT NULL,
    upstream_oauth_provider_id uuid NOT NULL,
    user_id uuid,
    subject text NOT NULL,
    human_account_name text,
    unlinked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.upstream_oauth_providers (
    id uuid NOT NULL,
    oidc_issuer_uri text,
    scope text NOT NULL,
    client_id text NOT NULL,
    encrypted_client_secret text,
    token_endpoint_signing_alg text,
    token_endpoint_auth_method text NOT NULL,
    jwks_uri_override text,
    authorization_endpoint_override text,
    token_endpoint_override text,
    discovery_mode text DEFAULT 'oidc'::text NOT NULL,
    pkce_mode text DEFAULT 'auto'::text NOT NULL,
    human_name text,
    brand_name text,
    claims_imports jsonb,
    disabled_at timestamp with time zone,
    additional_parameters jsonb,
    fetch_userinfo boolean DEFAULT false NOT NULL,
    userinfo_endpoint_override text,
    response_mode text,
    extra_callback_parameters jsonb,
    ui_order integer DEFAULT 0 NOT NULL,
    id_token_signed_response_alg text DEFAULT 'RS256'::text NOT NULL,
    userinfo_signed_response_alg text,
    on_backchannel_logout text,
    forward_login_hint boolean DEFAULT false NOT NULL,
    source text DEFAULT 'config'::text NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_email_authentication_codes (
    id uuid NOT NULL,
    user_email_authentication_id uuid CONSTRAINT user_email_authentication_c_user_email_authentication__not_null NOT NULL,
    code text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_email_authentications (
    id uuid NOT NULL,
    user_session_id uuid,
    user_registration_id uuid,
    email text NOT NULL,
    completed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_emails (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    email text NOT NULL,
    confirmed_at timestamp with time zone,
    is_primary boolean DEFAULT false NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.user_passwords (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    hashed_password text NOT NULL,
    version integer NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_phone_authentication_codes (
    id uuid NOT NULL,
    user_phone_authentication_id uuid CONSTRAINT user_phone_authentication_c_user_phone_authentication__not_null NOT NULL,
    code text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_phone_authentications (
    id uuid NOT NULL,
    user_registration_id uuid,
    phone text NOT NULL,
    completed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_phones (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    phone text NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_recovery_sessions (
    id uuid NOT NULL,
    email text NOT NULL,
    user_agent text NOT NULL,
    ip_address inet,
    locale text NOT NULL,
    consumed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_recovery_tickets (
    id uuid NOT NULL,
    user_recovery_session_id uuid NOT NULL,
    user_email_id uuid NOT NULL,
    ticket text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_registration_tokens (
    id uuid NOT NULL,
    token text NOT NULL,
    usage_limit integer,
    times_used integer DEFAULT 0 NOT NULL,
    last_used_at timestamp with time zone,
    expires_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_registrations (
    id uuid NOT NULL,
    ip_address inet,
    user_agent text,
    post_auth_action jsonb,
    localpart text NOT NULL,
    display_name text,
    avatar_url text,
    terms_url text,
    email_authentication_id uuid,
    hashed_password text,
    hashed_password_version integer,
    user_registration_token_id uuid,
    upstream_oauth_authorization_session_id uuid,
    phone_authentication_id uuid,
    completed_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_session_authentications (
    id uuid NOT NULL,
    user_session_id uuid NOT NULL,
    user_password_id uuid,
    upstream_oauth_authorization_session_id uuid,
    webauthn_credential_id uuid,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT user_session_authentications_single_method_check CHECK (
        num_nonnulls(
            user_password_id,
            upstream_oauth_authorization_session_id,
            webauthn_credential_id
        ) <= 1
    )
);

CREATE TABLE public.user_sessions (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    finished_at timestamp with time zone,
    user_agent text,
    last_active_at timestamp with time zone,
    last_active_ip inet,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.user_terms (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    terms_url text NOT NULL,
    created_at timestamp with time zone NOT NULL
);

CREATE TABLE public.users (
    id uuid NOT NULL,
    localpart text NOT NULL CHECK ((char_length(localpart) BETWEEN 1 AND 128) AND (octet_length(localpart) <= 512) AND (localpart !~ '[[:space:][:cntrl:]:@/#?]'::text) AND (POSITION(('\\'::text) IN (localpart)) = 0)),
    status text DEFAULT 'active'::text NOT NULL CHECK (status = ANY (ARRAY['active'::text, 'soft_logged_out'::text, 'locked'::text, 'suspended'::text, 'deactivated'::text, 'erasure_pending'::text])),
    locked_at timestamp with time zone,
    deactivated_at timestamp with time zone,
    can_request_admin boolean DEFAULT false NOT NULL,
    display_name text,
    avatar_url text,
    preferred_locale text CHECK (preferred_locale = ANY (ARRAY['en'::text, 'zh'::text])),
    handle_aliases text[] DEFAULT ARRAY[]::text[] NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.webauthn_credentials (
    id uuid NOT NULL,
    account_id uuid NOT NULL,
    credential_id bytea NOT NULL,
    public_key jsonb NOT NULL,
    sign_count bigint DEFAULT 0 NOT NULL CHECK (sign_count BETWEEN 0 AND 4294967295),
    transports text[] DEFAULT ARRAY[]::text[] NOT NULL,
    aaguid uuid,
    backup_eligible boolean DEFAULT false NOT NULL,
    backup_state boolean DEFAULT false NOT NULL,
    user_verified boolean DEFAULT false NOT NULL,
    label text,
    last_used_at timestamp with time zone,
    revoked_at timestamp with time zone,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

CREATE TABLE public.webauthn_ceremonies (
    id uuid NOT NULL,
    account_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind = ANY (ARRAY['registration'::text, 'authentication'::text])),
    binding_id text NOT NULL,
    state jsonb NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT webauthn_ceremonies_expiry_check CHECK (expires_at > created_at)
);

ALTER TABLE ONLY public.account_claims
    ADD CONSTRAINT account_claims_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.account_security_events
    ADD CONSTRAINT account_security_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_session_proof_replay
    ADD CONSTRAINT agent_session_proof_replay_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.agent_session_proof_replay
    ADD CONSTRAINT agent_session_proof_replay_challenge_key UNIQUE (agent_id, authorization_ref, verification_method, challenge);


ALTER TABLE ONLY public.dpop_jti_replay
    ADD CONSTRAINT dpop_jti_replay_pkey PRIMARY KEY (jti_digest);

ALTER TABLE ONLY public.verified_did_bindings
    ADD CONSTRAINT verified_did_bindings_pkey PRIMARY KEY (did, trust_domain, purpose, policy_digest, verification_method);

ALTER TABLE ONLY public.recovery_completion_grant_issuances
    ADD CONSTRAINT recovery_completion_grant_issuances_pkey PRIMARY KEY (issuer_id, principal_id, account_station_id, transaction_id);

ALTER TABLE ONLY public.recovery_completion_grant_issuances
    ADD CONSTRAINT recovery_completion_grant_issuances_operation_key UNIQUE (session_grant_operation_id);

ALTER TABLE ONLY public.admin_operation_logs
    ADD CONSTRAINT admin_operation_logs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.organization_principal_controls
    ADD CONSTRAINT organization_principal_controls_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.organization_delegations
    ADD CONSTRAINT organization_delegations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.admin_invite_review_queue
    ADD CONSTRAINT admin_invite_review_queue_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.notification_event_logs
    ADD CONSTRAINT notification_event_logs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.notification_preferences
    ADD CONSTRAINT notification_preferences_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.notification_requests
    ADD CONSTRAINT notification_requests_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.notification_template_versions
    ADD CONSTRAINT notification_template_versions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_access_tokens
    ADD CONSTRAINT oauth_access_tokens_access_token_key UNIQUE (access_token);

ALTER TABLE ONLY public.oauth_access_tokens
    ADD CONSTRAINT oauth_access_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_authorization_grants
    ADD CONSTRAINT oauth_authorization_grants_authorization_code_key UNIQUE (authorization_code);

ALTER TABLE ONLY public.oauth_authorization_grants
    ADD CONSTRAINT oauth_authorization_grants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_client_localized_metadata
    ADD CONSTRAINT oauth_client_localized_metadata_pkey PRIMARY KEY (client_id, locale, field);

ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT oauth_clients_metadata_digest_key UNIQUE (metadata_digest);

ALTER TABLE ONLY public.oauth_clients
    ADD CONSTRAINT oauth_clients_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_device_code_grant
    ADD CONSTRAINT oauth_device_code_grant_device_code_key UNIQUE (device_code);

ALTER TABLE ONLY public.oauth_device_code_grant
    ADD CONSTRAINT oauth_device_code_grant_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_device_code_grant
    ADD CONSTRAINT oauth_device_code_grant_user_code_key UNIQUE (user_code);

ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT oauth_refresh_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT oauth_refresh_tokens_refresh_token_key UNIQUE (refresh_token);

ALTER TABLE ONLY public.oauth_session_grants
    ADD CONSTRAINT oauth_session_grants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_session_grant_operations
    ADD CONSTRAINT oauth_session_grant_operations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.oauth_sessions
    ADD CONSTRAINT oauth_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.personal_access_tokens
    ADD CONSTRAINT personal_access_tokens_access_token_sha256_key UNIQUE (access_token_sha256);

ALTER TABLE ONLY public.personal_access_tokens
    ADD CONSTRAINT personal_access_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.personal_sessions
    ADD CONSTRAINT personal_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.policy_data
    ADD CONSTRAINT policy_data_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.principal_did_bindings
    ADD CONSTRAINT principal_did_bindings_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.principal_did_bindings
    ADD CONSTRAINT principal_did_bindings_owner_audience_id_unique UNIQUE (principal_did_owner_id, audience_id);

ALTER TABLE ONLY public.principal_did_bindings
    ADD CONSTRAINT principal_did_bindings_user_audience_id_unique UNIQUE (user_id, audience_id);

ALTER TABLE ONLY public.principal_did_bindings
    ADD CONSTRAINT principal_did_bindings_audience_id_nonempty CHECK (btrim(audience_id) <> '');

ALTER TABLE ONLY public.principal_did_owners
    ADD CONSTRAINT principal_did_owners_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.principal_did_owners
    ADD CONSTRAINT principal_did_owners_id_user_unique UNIQUE (id, user_id);

ALTER TABLE ONLY public.principal_did_owners
    ADD CONSTRAINT principal_did_owners_principal_id_unique UNIQUE (principal_id);

ALTER TABLE ONLY public.principal_did_owners
    ADD CONSTRAINT principal_did_owners_fields_nonempty CHECK (
        principal_id LIKE 'ak:did_core:%' AND
        btrim(key_log_head) <> ''
    );

ALTER TABLE ONLY public.account_handoff_grants
    ADD CONSTRAINT account_handoff_grants_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.account_handoff_creation_attempts
    ADD CONSTRAINT account_handoff_creation_attempts_pkey PRIMARY KEY (request_id);

ALTER TABLE ONLY public.account_handoff_grants
    ADD CONSTRAINT account_handoff_grants_request_id_unique UNIQUE (request_id);

ALTER TABLE ONLY public.account_handoff_grants
    ADD CONSTRAINT account_handoff_grants_token_unique UNIQUE (account_handoff_grant);

ALTER TABLE ONLY public.identity_creation_leases
    ADD CONSTRAINT identity_creation_leases_pkey PRIMARY KEY (local_account_id, audience_id);

ALTER TABLE ONLY public.identity_creation_leases
    ADD CONSTRAINT identity_creation_leases_lease_id_unique UNIQUE (lease_id);

ALTER TABLE ONLY public.identity_creation_rate_limit_events
    ADD CONSTRAINT identity_creation_rate_limit_events_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.identity_creation_rate_limit_events
    ADD CONSTRAINT identity_creation_rate_request_action_unique UNIQUE (request_id, action);

ALTER TABLE ONLY public.identity_binding_challenges
    ADD CONSTRAINT identity_binding_challenges_pkey PRIMARY KEY (request_id);

ALTER TABLE ONLY public.identity_binding_challenges
    ADD CONSTRAINT identity_binding_challenges_challenge_id_unique UNIQUE (challenge_id);

ALTER TABLE ONLY public.queue_jobs
    ADD CONSTRAINT queue_jobs_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.queue_leader
    ADD CONSTRAINT queue_leader_active_key UNIQUE (active);

ALTER TABLE ONLY public.queue_schedules
    ADD CONSTRAINT queue_schedules_pkey PRIMARY KEY (schedule_name);

ALTER TABLE ONLY public.queue_workers
    ADD CONSTRAINT queue_workers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.risk_action_proposals
    ADD CONSTRAINT risk_action_proposals_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.station_trust_enrollments
    ADD CONSTRAINT station_trust_enrollments_pkey PRIMARY KEY (name);

ALTER TABLE ONLY public.station_trust_enrollments
    ADD CONSTRAINT station_trust_enrollments_canonical_endpoint_key UNIQUE (canonical_endpoint);

ALTER TABLE ONLY public.station_trust_audits
    ADD CONSTRAINT station_trust_audits_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.upstream_oauth_authorization_sessions
    ADD CONSTRAINT upstream_oauth_authorization_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.upstream_oauth_authorization_sessions
    ADD CONSTRAINT upstream_oauth_authorization_sessions_state_key UNIQUE (state);

ALTER TABLE ONLY public.upstream_oauth_links
    ADD CONSTRAINT upstream_oauth_links_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.upstream_oauth_links
    ADD CONSTRAINT upstream_oauth_links_upstream_oauth_provider_id_subject_key UNIQUE (upstream_oauth_provider_id, subject);

ALTER TABLE ONLY public.upstream_oauth_providers
    ADD CONSTRAINT upstream_oauth_providers_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_email_authentication_codes
    ADD CONSTRAINT user_email_authentication_cod_user_email_authentication_id__key UNIQUE (user_email_authentication_id, code);

ALTER TABLE ONLY public.user_email_authentication_codes
    ADD CONSTRAINT user_email_authentication_codes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_email_authentications
    ADD CONSTRAINT user_email_authentications_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_emails
    ADD CONSTRAINT user_emails_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_passwords
    ADD CONSTRAINT user_passwords_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_phone_authentication_codes
    ADD CONSTRAINT user_phone_authentication_codes_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_phone_authentications
    ADD CONSTRAINT user_phone_authentications_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_phones
    ADD CONSTRAINT user_phones_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_recovery_sessions
    ADD CONSTRAINT user_recovery_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_recovery_tickets
    ADD CONSTRAINT user_recovery_tickets_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_registration_tokens
    ADD CONSTRAINT user_registration_tokens_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_registration_tokens
    ADD CONSTRAINT user_registration_tokens_token_key UNIQUE (token);

ALTER TABLE ONLY public.user_registrations
    ADD CONSTRAINT user_registrations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_session_authentications
    ADD CONSTRAINT user_session_authentications_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_terms
    ADD CONSTRAINT user_terms_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.user_terms
    ADD CONSTRAINT user_terms_user_id_terms_url_key UNIQUE (user_id, terms_url);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_localpart_key UNIQUE (localpart);

ALTER TABLE ONLY public.users
    ADD CONSTRAINT users_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.webauthn_ceremonies
    ADD CONSTRAINT webauthn_ceremonies_pkey PRIMARY KEY (id);

CREATE INDEX account_claims_account_id_issued_idx ON public.account_claims USING btree (account_id, issued_at DESC) WHERE (account_id IS NOT NULL);

CREATE INDEX account_claims_lifecycle_idx ON public.account_claims USING btree (revoked_at, expires_at);

CREATE INDEX account_claims_represented_organization_idx ON public.account_claims USING btree (represented_organization);

CREATE INDEX account_claims_subject_idx ON public.account_claims USING btree (subject);

CREATE INDEX account_claims_verifier_did_idx ON public.account_claims USING btree (verifier_did);

CREATE INDEX account_security_events_type_created_idx ON public.account_security_events USING btree (event_type, created_at);

CREATE INDEX account_security_events_user_created_idx ON public.account_security_events USING btree (user_id, created_at);

CREATE INDEX agent_session_proof_replay_prune_idx ON public.agent_session_proof_replay USING btree (prune_after);

CREATE INDEX dpop_jti_replay_expires_at_idx ON public.dpop_jti_replay USING btree (expires_at);

-- One index per Â§5 invalidation dimension that the primary key does not
-- already serve as a leading prefix. The PK covers `did` (and every prefix of
-- did, trust_domain, purpose, policy_digest), so only the remaining dimensions
-- need their own index.
CREATE INDEX verified_did_bindings_verification_method_idx ON public.verified_did_bindings USING btree (verification_method) WHERE (verification_method <> '');

CREATE INDEX verified_did_bindings_history_head_idx ON public.verified_did_bindings USING btree (history_head) WHERE (history_head IS NOT NULL);

CREATE INDEX verified_did_bindings_trust_domain_idx ON public.verified_did_bindings USING btree (trust_domain);

CREATE INDEX verified_did_bindings_purpose_idx ON public.verified_did_bindings USING btree (purpose);

CREATE INDEX verified_did_bindings_policy_digest_idx ON public.verified_did_bindings USING btree (policy_digest);

CREATE INDEX verified_did_bindings_expires_at_idx ON public.verified_did_bindings USING btree (expires_at) WHERE (expires_at IS NOT NULL);

CREATE INDEX admin_operation_logs_created_idx ON public.admin_operation_logs USING btree (created_at, id);

CREATE INDEX admin_operation_logs_type_created_idx ON public.admin_operation_logs USING btree (resource_type, created_at, id);

CREATE INDEX admin_operation_logs_resource_idx ON public.admin_operation_logs USING btree (resource_type, resource_id) WHERE (resource_id IS NOT NULL);

CREATE INDEX admin_operation_logs_user_created_idx ON public.admin_operation_logs USING btree (admin_user_id, created_at, id);

CREATE UNIQUE INDEX organization_principal_controls_org_id_idx ON public.organization_principal_controls USING btree (organization_id);

CREATE UNIQUE INDEX organization_delegations_ref_idx ON public.organization_delegations USING btree (delegation_ref);

CREATE INDEX organization_delegations_org_id_idx ON public.organization_delegations USING btree (organization_id, created_at);

CREATE INDEX organization_delegations_active_idx ON public.organization_delegations USING btree (organization_id) WHERE (revoked_at IS NULL);







CREATE INDEX idx_principal_did_bindings_user_id ON public.principal_did_bindings USING btree (user_id);

CREATE INDEX idx_principal_did_owners_user_id ON public.principal_did_owners USING btree (user_id);

CREATE INDEX idx_account_handoff_grants_account_audience_id ON public.account_handoff_grants USING btree (local_account_id, audience_id);

CREATE INDEX idx_account_handoff_creation_attempts_retention ON public.account_handoff_creation_attempts USING btree (retained_until);

CREATE INDEX idx_account_handoff_grants_expiry ON public.account_handoff_grants USING btree (expires_at) WHERE ((revoked_at IS NULL) AND (consumed_at IS NULL));

CREATE INDEX idx_identity_creation_leases_expiry ON public.identity_creation_leases USING btree (expires_at) WHERE (state <> 'completed'::text);

CREATE INDEX idx_identity_creation_rate_acquisition ON public.identity_creation_rate_limit_events USING btree (account_subject, audience_id, occurred_at DESC) WHERE (action = 'acquisition'::text);

CREATE INDEX idx_identity_creation_rate_holder ON public.identity_creation_rate_limit_events USING btree (account_subject, audience_id, holder_jkt, action, occurred_at DESC);

CREATE INDEX idx_identity_binding_challenges_reservation ON public.identity_binding_challenges USING btree (local_account_id, audience_id, lease_id, lease_fence, registration_anchor_digest);


CREATE INDEX admin_invite_review_queue_request_reference_idx ON public.admin_invite_review_queue USING btree (request_reference);

CREATE INDEX admin_invite_review_queue_holder_principal_id_idx ON public.admin_invite_review_queue USING btree (target_holder_principal_id);

CREATE INDEX admin_invite_review_queue_status_created_idx ON public.admin_invite_review_queue USING btree (status, created_at DESC);

CREATE INDEX queue_jobs_available_idx ON public.queue_jobs (queue_name, id) WHERE status = 'available';
CREATE INDEX queue_jobs_schedule_idx ON public.queue_jobs (scheduled_at) WHERE status = 'scheduled';
CREATE INDEX queue_jobs_worker_idx ON public.queue_jobs (started_by) WHERE status = 'running';
CREATE INDEX user_emails_lookup_idx ON public.user_emails (lower(email));
CREATE INDEX user_emails_user_idx ON public.user_emails (user_id, is_primary);
CREATE INDEX user_passwords_user_idx ON public.user_passwords (user_id, created_at DESC);
CREATE INDEX user_session_authentications_latest_idx ON public.user_session_authentications (user_session_id, created_at DESC);
CREATE INDEX user_session_authentications_upstream_idx ON public.user_session_authentications (upstream_oauth_authorization_session_id) WHERE upstream_oauth_authorization_session_id IS NOT NULL;
CREATE INDEX personal_sessions_user_idx ON public.personal_sessions (owner_user_id) WHERE owner_user_id IS NOT NULL;
CREATE INDEX personal_sessions_client_idx ON public.personal_sessions (owner_oauth_client_id) WHERE owner_oauth_client_id IS NOT NULL;
CREATE INDEX personal_access_tokens_session_idx ON public.personal_access_tokens (personal_session_id);
CREATE INDEX oauth_authorization_grants_session_idx ON public.oauth_authorization_grants (oauth_session_id) WHERE oauth_session_id IS NOT NULL;
CREATE INDEX oauth_authorization_grants_client_idx ON public.oauth_authorization_grants (oauth_client_id);
CREATE INDEX oauth_device_grants_session_idx ON public.oauth_device_code_grant (oauth_session_id) WHERE oauth_session_id IS NOT NULL;
CREATE INDEX oauth_device_grants_browser_idx ON public.oauth_device_code_grant (user_session_id) WHERE user_session_id IS NOT NULL;
CREATE INDEX oauth_device_grants_client_idx ON public.oauth_device_code_grant (oauth_client_id);
CREATE INDEX account_handoff_grants_session_idx ON public.account_handoff_grants (browser_session_id);
CREATE INDEX queue_jobs_next_attempt_idx ON public.queue_jobs (next_attempt_id) WHERE next_attempt_id IS NOT NULL;
CREATE INDEX upstream_oauth_links_user_idx ON public.upstream_oauth_links (user_id);
CREATE INDEX upstream_oauth_sessions_link_idx ON public.upstream_oauth_authorization_sessions (upstream_oauth_link_id);
CREATE INDEX upstream_oauth_sessions_provider_idx ON public.upstream_oauth_authorization_sessions (upstream_oauth_provider_id);
CREATE INDEX upstream_oauth_sessions_browser_idx ON public.upstream_oauth_authorization_sessions (user_session_id) WHERE user_session_id IS NOT NULL;
CREATE INDEX user_recovery_tickets_session_idx ON public.user_recovery_tickets (user_recovery_session_id);
CREATE INDEX user_recovery_tickets_email_idx ON public.user_recovery_tickets (user_email_id);
CREATE INDEX user_phones_user_idx ON public.user_phones (user_id);
CREATE INDEX user_phone_codes_auth_idx ON public.user_phone_authentication_codes (user_phone_authentication_id);
CREATE INDEX user_email_authentications_session_idx ON public.user_email_authentications (user_session_id) WHERE user_session_id IS NOT NULL;
CREATE INDEX webauthn_ceremonies_account_idx ON public.webauthn_ceremonies (account_id);

CREATE INDEX user_sessions_user_idx ON public.user_sessions (user_id, finished_at);
CREATE INDEX user_sessions_activity_idx ON public.user_sessions (last_active_at);
CREATE INDEX oauth_sessions_user_idx ON public.oauth_sessions (user_id, finished_at);
CREATE INDEX oauth_sessions_browser_idx ON public.oauth_sessions (user_session_id);
CREATE INDEX oauth_sessions_client_idx ON public.oauth_sessions (oauth_client_id);
CREATE INDEX oauth_sessions_activity_idx ON public.oauth_sessions (last_active_at);
CREATE INDEX oauth_access_tokens_session_idx ON public.oauth_access_tokens (oauth_session_id);
CREATE INDEX oauth_access_tokens_expiration_idx ON public.oauth_access_tokens (expires_at);
CREATE INDEX oauth_refresh_tokens_session_idx ON public.oauth_refresh_tokens (oauth_session_id);
CREATE INDEX oauth_refresh_tokens_access_idx ON public.oauth_refresh_tokens (oauth_access_token_id);
CREATE INDEX oauth_refresh_tokens_successor_idx ON public.oauth_refresh_tokens (next_oauth_refresh_token_id);
CREATE INDEX device_pairing_account_idx ON public.device_pairing_pending (account_id, state);
CREATE INDEX device_pairing_expiry_idx ON public.device_pairing_pending (state, expires_at);

CREATE INDEX queue_jobs_account_status_lane_idx ON public.queue_jobs (
    (payload #>> '{body,record,account_authority_id}'),
    (payload #> '{body,record,account_id}'),
    ((payload #>> '{body,record,status_sequence}')::bigint)
) WHERE queue_name = 'account-status-publication' AND status IN ('available','running','scheduled');

CREATE UNIQUE INDEX queue_jobs_account_status_pending_target_event_idx
    ON public.queue_jobs USING btree (
        (payload ->> 'destination_name'::text),
        (payload ->> 'record_id'::text)
    )
    WHERE queue_name = 'account-status-publication'::text
      AND status = ANY (ARRAY['available'::text, 'running'::text, 'scheduled'::text]);

CREATE INDEX notification_deliveries_provider_binding_idx ON public.notification_deliveries USING btree (provider_binding_key) WHERE (provider_binding_key IS NOT NULL);

CREATE UNIQUE INDEX notification_deliveries_provider_message_lookup ON public.notification_deliveries USING btree (provider_binding_key, provider_message_id) WHERE ((provider_binding_key IS NOT NULL) AND (provider_message_id IS NOT NULL));

CREATE INDEX notification_deliveries_request_idx ON public.notification_deliveries USING btree (notification_request_id, id);

CREATE INDEX notification_deliveries_inflight_idx ON public.notification_deliveries (status, reserved_at, id) WHERE status IN ('reserved', 'sending');

CREATE INDEX notification_deliveries_status_retry_idx ON public.notification_deliveries USING btree (status, next_retry_at, created_at, id);

CREATE INDEX notification_event_logs_delivery_idx ON public.notification_event_logs USING btree (notification_delivery_id, id) WHERE (notification_delivery_id IS NOT NULL);

CREATE INDEX notification_event_logs_request_idx ON public.notification_event_logs USING btree (notification_request_id, id);

CREATE UNIQUE INDEX notification_preferences_user_channel_idx ON public.notification_preferences USING btree (user_id, channel);

CREATE UNIQUE INDEX notification_requests_dedupe_key_idx ON public.notification_requests USING btree (dedupe_key) WHERE (dedupe_key IS NOT NULL);

CREATE INDEX notification_requests_status_scheduled_idx ON public.notification_requests USING btree (status, scheduled_at, id);

CREATE INDEX notification_template_versions_key_channel_idx ON public.notification_template_versions USING btree (template_key, channel);

CREATE UNIQUE INDEX notification_template_versions_key_version_channel_idx ON public.notification_template_versions USING btree (template_key, version, channel);

CREATE INDEX oauth_client_localized_metadata_client_idx ON public.oauth_client_localized_metadata USING btree (client_id);

CREATE INDEX oauth_refresh_tokens_chain_root_idx ON public.oauth_refresh_tokens USING btree (chain_root_oauth_refresh_token_id);

CREATE INDEX oauth_refresh_tokens_last_seen_idx ON public.oauth_refresh_tokens USING btree (last_seen_at);

CREATE INDEX oauth_session_grants_active_idx ON public.oauth_session_grants USING btree (expires_at) WHERE (lifecycle_state = 'active'::text);

CREATE UNIQUE INDEX oauth_session_grant_operations_identity_idx ON public.oauth_session_grant_operations USING btree (issuer_id, operation_kind, COALESCE(proof_kind, ''::text), request_identity);

-- The operation ledger is the single issuer-scoped allocation authority.
-- These non-secret fences survive eviction of secrets and replay originals.
CREATE UNIQUE INDEX oauth_session_grant_operations_reserved_grant_idx ON public.oauth_session_grant_operations USING btree (issuer_id, reserved_grant_id);

CREATE UNIQUE INDEX oauth_session_grant_operations_reserved_credential_idx ON public.oauth_session_grant_operations USING btree (issuer_id, reserved_credential_digest);

CREATE INDEX oauth_session_grant_operations_retention_idx ON public.oauth_session_grant_operations USING btree (retained_until) WHERE (state <> 'evicted'::text);

CREATE INDEX oauth_session_grants_owner_device_idx ON public.oauth_session_grants (local_account_id,device_id);
CREATE INDEX oauth_session_grants_device_id_idx ON public.oauth_session_grants (device_id, local_account_id) WHERE device_id IS NOT NULL;
CREATE INDEX device_revocations_device_owner_idx ON public.device_revocations (device_id, local_account_id);

-- Opaque credentials have canonical 43-byte ASCII form. Issuer-scoped digest
-- lookup always rechecks the exact credential; the operation ledger owns the
-- durable allocation fences even after grant records and replay originals age out.
CREATE UNIQUE INDEX oauth_session_grants_credential_digest_idx ON public.oauth_session_grants USING btree (issuer_id, credential_digest);


CREATE UNIQUE INDEX oauth_session_grants_grant_id_idx ON public.oauth_session_grants USING btree (issuer_id, grant_id);

CREATE UNIQUE INDEX oauth_session_grants_issuance_operation_idx ON public.oauth_session_grants USING btree (issuance_operation_id);

CREATE INDEX oauth_session_grants_subject_id_idx ON public.oauth_session_grants USING btree (subject_id);

CREATE INDEX oauth_session_grants_user_session_idx ON public.oauth_session_grants USING btree (user_session_id);

CREATE INDEX risk_action_proposals_account_idx ON public.risk_action_proposals USING btree (account_id, updated_at DESC, id DESC);

CREATE INDEX risk_action_proposals_state_idx ON public.risk_action_proposals USING btree (state);

CREATE INDEX webauthn_credentials_account_idx ON public.webauthn_credentials USING btree (account_id, created_at DESC) WHERE (revoked_at IS NULL);

CREATE UNIQUE INDEX webauthn_credentials_credential_idx ON public.webauthn_credentials USING btree (credential_id);

CREATE INDEX webauthn_ceremonies_expiry_idx ON public.webauthn_ceremonies USING btree (expires_at);

ALTER TABLE ONLY public.account_claims
    ADD CONSTRAINT account_claims_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.users(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.user_email_authentications
    ADD CONSTRAINT fk_email_auth_registration FOREIGN KEY (user_registration_id) REFERENCES public.user_registrations(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_phone_authentications
    ADD CONSTRAINT fk_phone_auth_registration FOREIGN KEY (user_registration_id) REFERENCES public.user_registrations(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.queue_schedules
    ADD CONSTRAINT fk_schedule_last_job FOREIGN KEY (last_scheduled_job_id) REFERENCES public.queue_jobs(id);

ALTER TABLE ONLY public.notification_deliveries
    ADD CONSTRAINT notification_deliveries_notification_request_id_fkey FOREIGN KEY (notification_request_id) REFERENCES public.notification_requests(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.notification_event_logs
    ADD CONSTRAINT notification_event_logs_notification_delivery_id_fkey FOREIGN KEY (notification_delivery_id) REFERENCES public.notification_deliveries(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.notification_event_logs
    ADD CONSTRAINT notification_event_logs_notification_request_id_fkey FOREIGN KEY (notification_request_id) REFERENCES public.notification_requests(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.notification_preferences
    ADD CONSTRAINT notification_preferences_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_access_tokens
    ADD CONSTRAINT oauth_access_tokens_oauth_session_id_fkey FOREIGN KEY (oauth_session_id) REFERENCES public.oauth_sessions(id);

ALTER TABLE ONLY public.oauth_authorization_grants
    ADD CONSTRAINT oauth_authorization_grants_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES public.oauth_clients(id);

ALTER TABLE ONLY public.oauth_authorization_grants
    ADD CONSTRAINT oauth_authorization_grants_oauth_session_id_fkey FOREIGN KEY (oauth_session_id) REFERENCES public.oauth_sessions(id);

ALTER TABLE ONLY public.oauth_client_localized_metadata
    ADD CONSTRAINT oauth_client_localized_metadata_client_id_fkey FOREIGN KEY (client_id) REFERENCES public.oauth_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_device_code_grant
    ADD CONSTRAINT oauth_device_code_grant_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES public.oauth_clients(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_device_code_grant
    ADD CONSTRAINT oauth_device_code_grant_oauth_session_id_fkey FOREIGN KEY (oauth_session_id) REFERENCES public.oauth_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_device_code_grant
    ADD CONSTRAINT oauth_device_code_grant_user_session_id_fkey FOREIGN KEY (user_session_id) REFERENCES public.user_sessions(id);

ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT oauth_refresh_tokens_next_oauth_refresh_token_id_fkey FOREIGN KEY (next_oauth_refresh_token_id) REFERENCES public.oauth_refresh_tokens(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT oauth_refresh_tokens_oauth_access_token_id_fkey FOREIGN KEY (oauth_access_token_id) REFERENCES public.oauth_access_tokens(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.oauth_refresh_tokens
    ADD CONSTRAINT oauth_refresh_tokens_oauth_session_id_fkey FOREIGN KEY (oauth_session_id) REFERENCES public.oauth_sessions(id);

ALTER TABLE ONLY public.oauth_session_grants
    ADD CONSTRAINT oauth_session_grants_user_session_id_fkey FOREIGN KEY (user_session_id) REFERENCES public.user_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.oauth_session_grants
    ADD CONSTRAINT oauth_session_grants_issuance_operation_id_fkey FOREIGN KEY (issuance_operation_id) REFERENCES public.oauth_session_grant_operations(id);

ALTER TABLE ONLY public.recovery_completion_grant_issuances
    ADD CONSTRAINT recovery_completion_grant_issuances_account_id_fkey FOREIGN KEY (local_account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.recovery_completion_grant_issuances
    ADD CONSTRAINT recovery_completion_grant_issuances_operation_id_fkey FOREIGN KEY (session_grant_operation_id) REFERENCES public.oauth_session_grant_operations(id);

ALTER TABLE ONLY public.oauth_sessions
    ADD CONSTRAINT oauth_sessions_oauth_client_id_fkey FOREIGN KEY (oauth_client_id) REFERENCES public.oauth_clients(id);

ALTER TABLE ONLY public.oauth_sessions
    ADD CONSTRAINT oauth_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.oauth_sessions
    ADD CONSTRAINT oauth_sessions_user_session_id_fkey FOREIGN KEY (user_session_id) REFERENCES public.user_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.personal_access_tokens
    ADD CONSTRAINT personal_access_tokens_personal_session_id_fkey FOREIGN KEY (personal_session_id) REFERENCES public.personal_sessions(id);

ALTER TABLE ONLY public.personal_sessions
    ADD CONSTRAINT personal_sessions_actor_user_id_fkey FOREIGN KEY (actor_user_id) REFERENCES public.users(id);

ALTER TABLE ONLY public.personal_sessions
    ADD CONSTRAINT personal_sessions_owner_oauth_client_id_fkey FOREIGN KEY (owner_oauth_client_id) REFERENCES public.oauth_clients(id);

ALTER TABLE ONLY public.personal_sessions
    ADD CONSTRAINT personal_sessions_owner_user_id_fkey FOREIGN KEY (owner_user_id) REFERENCES public.users(id);

ALTER TABLE ONLY public.principal_did_bindings
    ADD CONSTRAINT principal_did_bindings_owner_user_fkey FOREIGN KEY (principal_did_owner_id, user_id) REFERENCES public.principal_did_owners(id, user_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.principal_did_owners
    ADD CONSTRAINT principal_did_owners_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.account_handoff_grants
    ADD CONSTRAINT account_handoff_grants_local_account_id_fkey FOREIGN KEY (local_account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.account_handoff_grants
    ADD CONSTRAINT account_handoff_grants_browser_session_id_fkey FOREIGN KEY (browser_session_id) REFERENCES public.user_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.identity_creation_leases
    ADD CONSTRAINT identity_creation_leases_local_account_id_fkey FOREIGN KEY (local_account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.identity_binding_challenges
    ADD CONSTRAINT identity_binding_challenges_local_account_id_fkey FOREIGN KEY (local_account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.queue_jobs
    ADD CONSTRAINT queue_jobs_next_attempt_id_fkey FOREIGN KEY (next_attempt_id) REFERENCES public.queue_jobs(id);

ALTER TABLE ONLY public.queue_jobs
    ADD CONSTRAINT queue_jobs_schedule_name_fkey FOREIGN KEY (schedule_name) REFERENCES public.queue_schedules(schedule_name);

ALTER TABLE ONLY public.queue_jobs
    ADD CONSTRAINT queue_jobs_started_by_fkey FOREIGN KEY (started_by) REFERENCES public.queue_workers(id);

ALTER TABLE ONLY public.queue_leader
    ADD CONSTRAINT queue_leader_queue_worker_id_fkey FOREIGN KEY (queue_worker_id) REFERENCES public.queue_workers(id);

ALTER TABLE ONLY public.risk_action_proposals
    ADD CONSTRAINT risk_action_proposals_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.upstream_oauth_authorization_sessions
    ADD CONSTRAINT upstream_oauth_authorization_se_upstream_oauth_provider_id_fkey FOREIGN KEY (upstream_oauth_provider_id) REFERENCES public.upstream_oauth_providers(id);

ALTER TABLE ONLY public.upstream_oauth_authorization_sessions
    ADD CONSTRAINT upstream_oauth_authorization_sessio_upstream_oauth_link_id_fkey FOREIGN KEY (upstream_oauth_link_id) REFERENCES public.upstream_oauth_links(id);

ALTER TABLE ONLY public.upstream_oauth_authorization_sessions
    ADD CONSTRAINT upstream_oauth_authorization_sessions_user_session_id_fkey FOREIGN KEY (user_session_id) REFERENCES public.user_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.upstream_oauth_links
    ADD CONSTRAINT upstream_oauth_links_upstream_oauth_provider_id_fkey FOREIGN KEY (upstream_oauth_provider_id) REFERENCES public.upstream_oauth_providers(id);

ALTER TABLE ONLY public.upstream_oauth_links
    ADD CONSTRAINT upstream_oauth_links_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);

ALTER TABLE ONLY public.user_email_authentication_codes
    ADD CONSTRAINT user_email_authentication_cod_user_email_authentication_id_fkey FOREIGN KEY (user_email_authentication_id) REFERENCES public.user_email_authentications(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_email_authentications
    ADD CONSTRAINT user_email_authentications_user_session_id_fkey FOREIGN KEY (user_session_id) REFERENCES public.user_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.user_emails
    ADD CONSTRAINT user_emails_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_passwords
    ADD CONSTRAINT user_passwords_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);

ALTER TABLE ONLY public.user_phone_authentication_codes
    ADD CONSTRAINT user_phone_authentication_cod_user_phone_authentication_id_fkey FOREIGN KEY (user_phone_authentication_id) REFERENCES public.user_phone_authentications(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_phones
    ADD CONSTRAINT user_phones_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_recovery_tickets
    ADD CONSTRAINT user_recovery_tickets_user_email_id_fkey FOREIGN KEY (user_email_id) REFERENCES public.user_emails(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_recovery_tickets
    ADD CONSTRAINT user_recovery_tickets_user_recovery_session_id_fkey FOREIGN KEY (user_recovery_session_id) REFERENCES public.user_recovery_sessions(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_registrations
    ADD CONSTRAINT user_registrations_email_authentication_id_fkey FOREIGN KEY (email_authentication_id) REFERENCES public.user_email_authentications(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.user_registrations
    ADD CONSTRAINT user_registrations_phone_authentication_id_fkey FOREIGN KEY (phone_authentication_id) REFERENCES public.user_phone_authentications(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.user_registrations
    ADD CONSTRAINT user_registrations_upstream_oauth_authorization_session_id_fkey FOREIGN KEY (upstream_oauth_authorization_session_id) REFERENCES public.upstream_oauth_authorization_sessions(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.user_registrations
    ADD CONSTRAINT user_registrations_user_registration_token_id_fkey FOREIGN KEY (user_registration_token_id) REFERENCES public.user_registration_tokens(id) ON DELETE SET NULL;

ALTER TABLE ONLY public.user_session_authentications
    ADD CONSTRAINT user_session_authentications_upstream_oauth_authorization__fkey FOREIGN KEY (upstream_oauth_authorization_session_id) REFERENCES public.upstream_oauth_authorization_sessions(id);

ALTER TABLE ONLY public.user_session_authentications
    ADD CONSTRAINT user_session_authentications_user_password_id_fkey FOREIGN KEY (user_password_id) REFERENCES public.user_passwords(id);

ALTER TABLE ONLY public.user_session_authentications
    ADD CONSTRAINT user_session_authentications_user_session_id_fkey FOREIGN KEY (user_session_id) REFERENCES public.user_sessions(id);

ALTER TABLE ONLY public.user_sessions
    ADD CONSTRAINT user_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id);

ALTER TABLE ONLY public.user_terms
    ADD CONSTRAINT user_terms_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.webauthn_credentials
    ADD CONSTRAINT webauthn_credentials_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.webauthn_ceremonies
    ADD CONSTRAINT webauthn_ceremonies_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.users(id) ON DELETE CASCADE;

ALTER TABLE ONLY public.user_session_authentications
    ADD CONSTRAINT user_session_authentications_webauthn_credential_id_fkey FOREIGN KEY (webauthn_credential_id) REFERENCES public.webauthn_credentials(id) ON DELETE SET NULL;
