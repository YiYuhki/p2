-- Released holds whose relay is still marked in flight (reason 'relay pending'
-- or 'relaying', see model.HoldRelayPending/HoldRelaying). The janitor looks
-- for ones abandoned by a crashed process; this keeps that scan off the
-- (growing) set of finished RELEASED holds.
CREATE INDEX IF NOT EXISTS dlp_holds_relaying_idx ON dlp_holds (decided_at)
    WHERE status = 'RELEASED' AND reason IN ('relay pending', 'relaying');
