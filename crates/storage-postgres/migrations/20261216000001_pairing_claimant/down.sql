-- Dropping a live claimant would let another device take over its approval.
DO $migration$
BEGIN
    IF EXISTS (SELECT FROM public.device_pairing_pending
               WHERE claimed_by_device_id IS NOT NULL AND state = 'ready_for_claim'
                 AND expires_at > CURRENT_TIMESTAMP) THEN
        RAISE EXCEPTION 'Cannot discard an active pairing claimant';
    END IF;
END
$migration$;
ALTER TABLE public.device_pairing_pending DROP COLUMN claimed_by_device_id;
