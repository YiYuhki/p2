-- When the analyzer last fetched an attachment's content (GET
-- /internal/v1/attachments/{id}/content). Stale-analysis detection runs from
-- the later of queued_at and picked_at, so a backlogged-but-now-running
-- analysis is not re-queued while it works.
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS picked_at TIMESTAMPTZ;
