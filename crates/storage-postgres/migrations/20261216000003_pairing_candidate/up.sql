-- Preserve pending requests and admissions. A new approval requires a fresh
-- candidate exchange, while a previously reserved submission remains replayable.
ALTER TABLE public.device_pairing_pending ADD COLUMN candidate_exchange jsonb;
CREATE UNIQUE INDEX device_pairing_proposal_key ON public.device_pairing_pending
    ((candidate_exchange->>'proposal_key')) WHERE candidate_exchange IS NOT NULL;
CREATE UNIQUE INDEX device_pairing_confirmation_key ON public.device_pairing_pending
    ((candidate_exchange->>'confirmation_idempotency_digest')) WHERE candidate_exchange->>'confirmation_idempotency_digest' IS NOT NULL;
