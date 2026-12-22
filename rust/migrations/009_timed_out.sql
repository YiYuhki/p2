-- timed_out: the attachment is ERROR only because the janitor gave up waiting
-- (not because the analyzer reported an error), so a verdict that arrives later
-- is still applied. The Go version writes this column; rows given up by earlier
-- Rust versions, or by Go before it had the column, carry it in their detail.
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS timed_out BOOLEAN NOT NULL DEFAULT false;
UPDATE attachments SET timed_out = true
 WHERE status = 'ERROR' AND NOT timed_out
   AND COALESCE(jsonb_typeof(verdict_detail) = 'object'
                AND (verdict_detail->>'timed_out' = 'true'
                     OR verdict_detail->>'reason' = 'analysis timeout'), false);

-- Released holds whose relay is still marked in flight (see
-- store::HOLD_RELAY_PENDING and HOLD_RELAYING): keeps the search for abandoned
-- ones off the growing set of finished holds.
CREATE INDEX IF NOT EXISTS dlp_holds_relaying_idx ON dlp_holds (decided_at)
    WHERE status = 'RELEASED' AND reason IN ('relay pending', 'relaying');
