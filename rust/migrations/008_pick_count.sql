-- How often the analyzer fetched a PENDING attachment's content. The
-- janitor gives up on an attachment fetched more than max_attempts times
-- without a verdict (a crash-looping analyzer keeps picked_at fresh, so it
-- never goes stale); this replaces the absolute deadline from created_at.
ALTER TABLE attachments ADD COLUMN IF NOT EXISTS picked_count INTEGER NOT NULL DEFAULT 0;
