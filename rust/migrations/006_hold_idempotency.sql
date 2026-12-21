-- Idempotency key of a DLP hold: SHA-256 over the raw message, the envelope
-- sender and the sorted recipients. A client that times out and resends the
-- same message while the hold is live gets the same outcome instead of a
-- second hold (and a second notice).
ALTER TABLE dlp_holds ADD COLUMN IF NOT EXISTS idempotency_key TEXT;
CREATE INDEX IF NOT EXISTS dlp_holds_idempotency_idx
    ON dlp_holds (idempotency_key, expires_at DESC) WHERE idempotency_key IS NOT NULL;
