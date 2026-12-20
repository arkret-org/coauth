-- Store the frozen candidate endpoint PoP created atomically in create.v1, and
-- persist minimal claim idempotency receipts keyed to the approving device authorization.
ALTER TABLE public.device_pairing_pending ADD COLUMN candidate_pop jsonb;

CREATE TABLE public.device_pairing_claim_receipts (
    account_id jsonb NOT NULL,
    approving_device_id text NOT NULL,
    claim_request_id text NOT NULL,
    authorization_event_id text NOT NULL,
    intent_digest text NOT NULL,
    device_pairing_request_id text NOT NULL,
    PRIMARY KEY (account_id, approving_device_id, claim_request_id)
);
