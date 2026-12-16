-- Existing admissions already fixed the approving device. Preserve it even
-- if their submission must later be retried.
ALTER TABLE public.device_pairing_pending ADD COLUMN claimed_by_device_id text;
UPDATE public.device_pairing_pending
   SET claimed_by_device_id = admission_approving_device_id
 WHERE admission_approving_device_id IS NOT NULL;
