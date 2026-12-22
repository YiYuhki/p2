package store

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/yiyuhki/p2/internal/model"
)

const holdCols = `id, token_hash, mail_from, rcpt_to, subject, storage_key, size, findings, status,
	created_at, expires_at, decided_at, decided_by, reason`

func scanHold(row pgx.Row) (*model.Hold, error) {
	var h model.Hold
	var st string
	var findings []byte
	err := row.Scan(&h.ID, &h.TokenHash, &h.MailFrom, &h.RcptTo, &h.Subject, &h.StorageKey, &h.Size,
		&findings, &st, &h.CreatedAt, &h.ExpiresAt, &h.DecidedAt, &h.DecidedBy, &h.Reason)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	h.Status, h.Findings = model.HoldStatus(st), findings
	return &h, nil
}

func (p *Postgres) queryHolds(ctx context.Context, sql string, args ...any) ([]*model.Hold, error) {
	rows, err := p.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Hold
	for rows.Next() {
		h, err := scanHold(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

func (p *Postgres) CreateHold(ctx context.Context, h *model.Hold) error {
	return insertOnce(ctx, func() error {
		_, err := p.pool.Exec(ctx, `INSERT INTO dlp_holds (`+holdCols+`)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			h.ID, h.TokenHash, pgAddr(h.MailFrom), pgAddrs(h.RcptTo), pgText(h.Subject), h.StorageKey, h.Size,
			pgJSON(h.Findings), string(h.Status), h.CreatedAt, h.ExpiresAt, h.DecidedAt, pgText(h.DecidedBy), pgText(h.Reason))
		return err
	})
}

func (p *Postgres) GetHold(ctx context.Context, id string) (*model.Hold, error) {
	return scanHold(p.pool.QueryRow(ctx, `SELECT `+holdCols+` FROM dlp_holds WHERE id=$1`, id))
}

func (p *Postgres) GetHoldByTokenHash(ctx context.Context, th string) (*model.Hold, error) {
	return scanHold(p.pool.QueryRow(ctx, `SELECT `+holdCols+` FROM dlp_holds WHERE token_hash=$1`, th))
}

func (p *Postgres) ListHolds(ctx context.Context, st model.HoldStatus, limit int, page Page) ([]*model.Hold, error) {
	if page.Set() {
		return p.queryHolds(ctx, `SELECT `+holdCols+` FROM dlp_holds
			WHERE ($1 = '' OR status = $1)
			  AND (created_at < $3 OR (created_at = $3 AND id < $4))
			ORDER BY created_at DESC, id DESC LIMIT $2`, string(st), limit, page.Before, page.BeforeID)
	}
	return p.queryHolds(ctx, `SELECT `+holdCols+` FROM dlp_holds
		WHERE ($1 = '' OR status = $1) ORDER BY created_at DESC, id DESC LIMIT $2`, string(st), limit)
}

func (p *Postgres) DecideHold(ctx context.Context, id string, st model.HoldStatus, by, reason string, at time.Time) error {
	n, err := p.pool.execOnce(ctx, `UPDATE dlp_holds SET status=$2, decided_by=$3, reason=$4, decided_at=$5
		WHERE id=$1 AND status='HELD'`, []any{id, string(st), pgText(by), pgText(reason), at},
		`SELECT 1 FROM dlp_holds WHERE id=$1 AND status=$2 AND decided_by=$3 AND decided_at=$4`,
		id, string(st), pgText(by), at)
	if err != nil {
		return err
	}
	if n == 0 {
		if _, err := p.GetHold(ctx, id); err != nil {
			return err
		}
		return ErrConflict
	}
	return nil
}

func (p *Postgres) ListExpiredHolds(ctx context.Context, now time.Time, limit int) ([]*model.Hold, error) {
	return p.queryHolds(ctx, `SELECT `+holdCols+` FROM dlp_holds
		WHERE status='HELD' AND expires_at < $1 ORDER BY expires_at LIMIT $2`, now, limit)
}

func (p *Postgres) PruneAuditEvents(ctx context.Context, cutoff time.Time) (int64, error) {
	// In batches: a large backlog must make progress within the limit of one
	// statement.
	const batch = 10_000
	var total int64
	for _, table := range []string{"dlp_events", "download_events"} {
		for {
			tag, err := p.pool.Exec(ctx, `DELETE FROM `+table+` WHERE ctid IN
				(SELECT ctid FROM `+table+` WHERE at < $1 LIMIT $2)`, cutoff, batch)
			if err != nil {
				return total, err
			}
			total += tag.RowsAffected()
			if tag.RowsAffected() < batch {
				break
			}
		}
	}
	return total, nil
}

func (p *Postgres) RecordDLPEvent(ctx context.Context, ev *model.DLPEvent) error {
	var hold any
	if ev.HoldID != "" {
		hold = ev.HoldID
	}
	_, err := p.pool.Exec(ctx, `INSERT INTO dlp_events
		(id, mail_from, rcpt_to, subject, action, severity, findings, hold_id, at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		ev.ID, pgAddr(ev.MailFrom), pgAddrs(ev.RcptTo), pgText(ev.Subject), ev.Action, ev.Severity,
		pgJSON(ev.Findings), hold, ev.At)
	return err
}

func (p *Postgres) RecordAdminAction(ctx context.Context, a model.AdminAction) error {
	_, err := p.pool.Exec(ctx, `INSERT INTO admin_actions
		(id, at, actor, action, target, detail, source, result)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		a.ID, a.At, pgText(a.Actor), pgText(a.Action), pgText(a.Target), pgText(a.Detail), pgText(a.Source), pgText(a.Result))
	return err
}

func (p *Postgres) ListAdminActions(ctx context.Context, limit int, page Page) ([]model.AdminAction, error) {
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	q := `SELECT id, at, actor, action, target, detail, source, result FROM admin_actions`
	if page.Set() {
		bt, bid := arg(page.Before), arg(page.BeforeID)
		q += " WHERE (at < " + bt + " OR (at = " + bt + " AND id < " + bid + "))"
	}
	q += " ORDER BY at DESC, id DESC LIMIT " + arg(limit)
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AdminAction
	for rows.Next() {
		var a model.AdminAction
		if err := rows.Scan(&a.ID, &a.At, &a.Actor, &a.Action, &a.Target, &a.Detail, &a.Source, &a.Result); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *Postgres) ListDLPEvents(ctx context.Context, f EventFilter, limit int, page Page) ([]*model.DLPEvent, error) {
	const cols = `id, mail_from, rcpt_to, subject, action, severity, findings, COALESCE(hold_id::text, ''), at`
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	var conds []string
	if f.Action != "" {
		conds = append(conds, "action="+arg(f.Action))
	}
	if f.Severity != "" {
		conds = append(conds, "severity="+arg(f.Severity))
	}
	if page.Set() {
		bt, bid := arg(page.Before), arg(page.BeforeID)
		conds = append(conds, "(at < "+bt+" OR (at = "+bt+" AND id < "+bid+"))")
	}
	q := `SELECT ` + cols + ` FROM dlp_events`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY at DESC, id DESC LIMIT " + arg(limit)
	rows, err := p.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.DLPEvent
	for rows.Next() {
		var e model.DLPEvent
		var f []byte
		if err := rows.Scan(&e.ID, &e.MailFrom, &e.RcptTo, &e.Subject, &e.Action, &e.Severity, &f, &e.HoldID, &e.At); err != nil {
			return nil, err
		}
		e.Findings = f
		out = append(out, &e)
	}
	return out, rows.Err()
}

// SetHoldReason annotates an already decided hold (e.g. a RELEASED hold
// whose relay result is unknown). ErrConflict while it is still HELD (or
// missing).
func (p *Postgres) SetHoldReason(ctx context.Context, id, reason string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE dlp_holds SET reason=$2 WHERE id=$1 AND status<>'HELD'`, id, pgText(reason))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

func (p *Postgres) RecoverStaleReleases(ctx context.Context, before time.Time, unknownReason string) (reopened, flagged []string, err error) {
	// The marker values are inlined (they are constants without quotes) so
	// the planner can use the partial index dlp_holds_relaying_idx.
	reopened, err = p.returningIDs(ctx, `UPDATE dlp_holds SET status='HELD', decided_by='', reason='', decided_at=NULL
		WHERE status='RELEASED' AND reason='`+model.HoldRelayPending+`' AND decided_at < $1 RETURNING id`, before)
	if err != nil {
		return nil, nil, err
	}
	flagged, err = p.returningIDs(ctx, `UPDATE dlp_holds SET reason=$2
		WHERE status='RELEASED' AND reason='`+model.HoldRelaying+`' AND decided_at < $1 RETURNING id`, before, unknownReason)
	return reopened, flagged, err
}

func (p *Postgres) returningIDs(ctx context.Context, sql string, args ...any) ([]string, error) {
	rows, err := p.pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (p *Postgres) ReopenHold(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE dlp_holds SET status='HELD', decided_by='', reason='', decided_at=NULL
		WHERE id=$1 AND status='RELEASED'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}
