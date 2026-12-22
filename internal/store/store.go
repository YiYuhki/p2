// Package store persists message and attachment metadata.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/yiyuhki/p2/internal/model"
)

var (
	ErrNotFound = errors.New("store: not found")
	// ErrConflict is returned when a verdict targets an attachment that is no
	// longer PENDING (duplicate or late analyzer result).
	ErrConflict = errors.New("store: state conflict")
	// ErrUnknown is returned (wrapped) for a write whose connection failed or
	// timed out before the answer came: it may have been applied, or be
	// applied yet.
	ErrUnknown = errors.New("store: outcome unknown")
)

// TimeoutThreat is the threat name of an attachment given up by the janitor.
const TimeoutThreat = "analysis timeout"

// ReusedFromKey is the verdict_detail key marking a reused verdict.
const ReusedFromKey = "reused_from"

// BlockedExtensionReason is the verdict_detail "reason" of an attachment made
// MALICIOUS by the file-extension policy rather than by analysis. Such a
// verdict says nothing about the bytes, so it is never a reuse source.
const BlockedExtensionReason = "blocked_extension"

type Store interface {
	// CreateMessage atomically inserts a message and its attachments.
	CreateMessage(ctx context.Context, m *model.Message, atts []*model.Attachment) error
	Ping(ctx context.Context) error
	GetMessage(ctx context.Context, id string) (*model.Message, error)
	GetAttachment(ctx context.Context, id string) (*model.Attachment, error)
	GetAttachmentByTokenHash(ctx context.Context, tokenHash string) (*model.Attachment, error)
	// SetVerdict moves a PENDING attachment to a final status. An attachment
	// that is ERROR only because of the analysis timeout (TimedOut) still
	// accepts CLEAN/MALICIOUS; any other non-PENDING state is ErrConflict.
	SetVerdict(ctx context.Context, id string, status model.Status, threat string, detail json.RawMessage, at time.Time) error
	// MarkTimedOut moves a PENDING attachment to ERROR with TimedOut set
	// (threat TimeoutThreat). ErrConflict if it is no longer PENDING.
	MarkTimedOut(ctx context.Context, id string, detail json.RawMessage, at time.Time) error
	// MarkPicked records that an analyzer fetched the content of a PENDING
	// attachment (no-op otherwise).
	MarkPicked(ctx context.Context, id string, at time.Time) error
	// Reanalyze returns an ERROR attachment to PENDING with a fresh attempt
	// budget (admin action). ErrConflict if it is not ERROR.
	Reanalyze(ctx context.Context, id string, at time.Time) error
	// FindReusableVerdict returns the most recent final verdict for sha256
	// analyzed after since (CLEAN or MALICIOUS only). Verdicts that were
	// themselves reused (detail has "reused_from") are never returned, so the
	// window is always measured from a real analysis; neither are policy
	// verdicts (detail "reason" is BlockedExtensionReason), which were never
	// analyzed.
	FindReusableVerdict(ctx context.Context, sha256 string, since time.Time) (*model.Attachment, error)
	// MarkRequeued increments Attempts and resets QueuedAt to at, provided
	// the attachment is still PENDING and still has the QueuedAt the caller
	// listed (queuedAt); otherwise it returns ErrConflict, so that when several
	// replicas sweep concurrently only one of them counts the attempt. The
	// caller enqueues the job first and records the attempt only on success.
	MarkRequeued(ctx context.Context, id string, queuedAt, at time.Time) error
	// MarkNotQueued records that the job of a PENDING attachment's current
	// attempt (queued at queuedAt) never reached the queue: Attempts drops to
	// 0, so the attempt is not consumed and ListStalePending returns the
	// attachment on the next sweep. ErrConflict if it is no longer PENDING or
	// was requeued meanwhile.
	MarkNotQueued(ctx context.Context, id string, queuedAt time.Time) error
	// RecordDownload increments the counter and appends an audit event.
	RecordDownload(ctx context.Context, ev model.DownloadEvent) error
	// ListStalePending returns PENDING attachments queued — and, if picked,
	// last picked — before olderThan, and PENDING attachments whose job never
	// reached the queue (Attempts 0) regardless of age.
	ListStalePending(ctx context.Context, olderThan time.Time, limit int) ([]*model.Attachment, error)
	// ListExpired returns non-EXPIRED attachments whose ExpiresAt < now.
	ListExpired(ctx context.Context, now time.Time, limit int) ([]*model.Attachment, error)
	MarkExpired(ctx context.Context, id string, at time.Time) error

	// Outbound DLP.
	CreateHold(ctx context.Context, h *model.Hold) error
	GetHold(ctx context.Context, id string) (*model.Hold, error)
	GetHoldByTokenHash(ctx context.Context, tokenHash string) (*model.Hold, error)
	ListHolds(ctx context.Context, status model.HoldStatus, limit int, page Page) ([]*model.Hold, error)
	// DecideHold moves a HELD hold to status; ErrConflict if already decided.
	DecideHold(ctx context.Context, id string, status model.HoldStatus, by, reason string, at time.Time) error
	// ReopenHold returns a RELEASED hold to HELD (used when relaying failed
	// after the hold was claimed).
	ReopenHold(ctx context.Context, id string) error
	// SetHoldReason annotates an already decided hold; ErrConflict while it
	// is still HELD.
	SetHoldReason(ctx context.Context, id, reason string) error
	// RecoverStaleReleases handles RELEASED holds whose relay was abandoned
	// (claimed before decidedBefore and still marked in flight): those marked
	// model.HoldRelayPending are reopened (HELD), those marked
	// model.HoldRelaying get unknownReason. It returns the affected ids.
	RecoverStaleReleases(ctx context.Context, decidedBefore time.Time, unknownReason string) (reopened, flagged []string, err error)
	// ListExpiredHolds returns HELD holds whose ExpiresAt < now.
	ListExpiredHolds(ctx context.Context, now time.Time, limit int) ([]*model.Hold, error)
	RecordDLPEvent(ctx context.Context, ev *model.DLPEvent) error
	ListDLPEvents(ctx context.Context, filter EventFilter, limit int, page Page) ([]*model.DLPEvent, error)
	// PruneAuditEvents deletes dlp_events and download_events recorded before
	// cutoff and returns how many rows were removed in total. Used for audit-log
	// retention.
	PruneAuditEvents(ctx context.Context, cutoff time.Time) (int64, error)

	// RecordAdminAction appends an admin audit record (hold decision, export,
	// login). ListAdminActions returns them newest-first with keyset paging.
	RecordAdminAction(ctx context.Context, a model.AdminAction) error
	ListAdminActions(ctx context.Context, limit int, page Page) ([]model.AdminAction, error)
	Close()
}

// EventFilter narrows a DLP event listing. Empty fields match anything.
type EventFilter struct {
	Action   string // allow | notify | hold | block | exempt
	Severity string // none | low | medium | high (the recorded MaxSeverity)
}

// Page is a keyset pagination cursor for the admin list endpoints. Rows are
// ordered (time DESC, id DESC); a set cursor returns only rows strictly before
// this position. The zero value starts from the newest row.
type Page struct {
	Before   time.Time
	BeforeID string
}

// Set reports whether the cursor points past the first page.
func (p Page) Set() bool { return !p.Before.IsZero() }
