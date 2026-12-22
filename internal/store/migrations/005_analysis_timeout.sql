-- picked_at: last time an analyzer fetched the attachment content (internal
-- API). The stale-job sweep measures the analysis timeout from the later of
-- queued_at and picked_at, so a job that is being worked on is not re-queued.
--
-- timed_out: the attachment is ERROR only because the janitor gave up waiting
-- (not because the analyzer reported an error). A verdict that arrives later
-- is still applied (ERROR(timeout) -> CLEAN/MALICIOUS).
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS picked_at TIMESTAMPTZ;
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS timed_out BOOLEAN NOT NULL DEFAULT false;

-- Rows given up by earlier versions carry {"reason":"analysis timeout"}.
UPDATE attachments SET timed_out = true
 WHERE status = 'ERROR'
   AND COALESCE(jsonb_typeof(verdict_detail) = 'object'
                AND verdict_detail->>'reason' = 'analysis timeout', false);
