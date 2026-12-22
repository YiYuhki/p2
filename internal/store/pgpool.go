package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// A connection can die without either side being told (a firewall that drops
// its state, a failed-over host). Nothing below pgx then ends a call: the
// server's statement_timeout runs on the other side, and TCP gives up after
// a quarter of an hour, or never when nothing is outstanding.
const (
	// pgOpTimeout bounds each statement or transaction, unless the DSN sets
	// a longer statement_timeout.
	pgOpTimeout = 30*time.Second + pgOpGrace
	pgOpGrace   = 5 * time.Second
	// pgPingTimeout bounds the ping pgx sends on a connection idle for more
	// than a second before handing it out; without an answer it takes
	// another one.
	pgPingTimeout    = 5 * time.Second
	pgConnectTimeout = 10 * time.Second
	// tcpUserTimeout is how long data may stay unacknowledged.
	tcpUserTimeout = 30 * time.Second
)

// pgPool is a pool whose calls end in time. Their context expiring closes
// the connection instead of returning it to the pool.
type pgPool struct {
	*pgxpool.Pool
	opTimeout time.Duration
}

// boundConnections sets the limits that work below single calls.
func boundConnections(cfg *pgxpool.Config) {
	if cfg.PingTimeout == 0 {
		cfg.PingTimeout = pgPingTimeout
	}
	cc := cfg.ConnConfig
	if cc.ConnectTimeout == 0 {
		cc.ConnectTimeout = pgConnectTimeout
	}
	d := &net.Dialer{Timeout: cc.ConnectTimeout, Control: tcpControl,
		KeepAliveConfig: net.KeepAliveConfig{Enable: true, Idle: 30 * time.Second, Interval: 10 * time.Second, Count: 3}}
	cc.DialFunc = d.DialContext
}

// opTimeoutOf is the client's limit for the statement_timeout of a DSN.
func opTimeoutOf(params map[string]string) time.Duration {
	v := params["statement_timeout"]
	if _, o, ok := strings.Cut(params["options"], "statement_timeout="); v == "" && ok {
		v, _, _ = strings.Cut(o, " ")
	}
	n := strings.TrimRight(v, "abcdefghijklmnopqrstuvwxyz")
	ms, _ := strconv.Atoi(n)
	d := time.Duration(ms) * time.Millisecond
	switch v[len(n):] {
	case "s":
		d *= 1000
	case "min":
		d *= 60_000
	}
	if d <= 0 {
		return pgOpTimeout
	}
	return d + pgOpGrace
}

// pgOutcome wraps the error of a write (or COMMIT) on c in ErrUnknown when
// it may have been applied: the connection broke, or the context ended,
// after it was sent.
func pgOutcome(c *pgxpool.Conn, err error) error {
	if err == nil {
		return nil
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		// 57P: the server ended the session, perhaps after applying it.
		if !strings.HasPrefix(pe.Code, "57P") {
			return err
		}
	} else if !c.Conn().IsClosed() || pgconn.SafeToRetry(err) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrUnknown, err)
}

func (p *pgPool) acquire(ctx context.Context) (*pgxpool.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opTimeout)
	defer cancel()
	return p.Pool.Acquire(ctx)
}

func (p *pgPool) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.opTimeout)
	defer cancel()
	return p.Pool.Ping(ctx)
}

// Exec runs a statement that writes; see ErrUnknown.
func (p *pgPool) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	c, err := p.acquire(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer c.Release()
	ctx, cancel := context.WithTimeout(ctx, p.opTimeout)
	defer cancel()
	tag, err := c.Exec(ctx, sql, args...)
	return tag, pgOutcome(c, err)
}

// execOnce is Exec for an UPDATE that can only apply once and records its
// time. When the outcome is unknown it is sent again; if that changes
// nothing, mine (a query for the row as this UPDATE leaves it) tells whether
// the first one had been applied. It returns the rows changed.
func (p *pgPool) execOnce(ctx context.Context, sql string, args []any, mine string, mineArgs ...any) (int64, error) {
	tag, first := p.Exec(ctx, sql, args...)
	if !errors.Is(first, ErrUnknown) || ctx.Err() != nil {
		return tag.RowsAffected(), first
	}
	tag, err := p.Exec(ctx, sql, args...)
	if err != nil {
		return 0, first
	}
	n := tag.RowsAffected()
	if n == 0 {
		if err := p.QueryRow(ctx, `SELECT count(*) FROM (`+mine+`) m`, mineArgs...).Scan(&n); err != nil {
			return 0, first
		}
	}
	return n, nil
}

// insertOnce runs insert, which adds rows with new ids, and runs it again
// when the outcome is unknown: a duplicate then is the first attempt's.
func insertOnce(ctx context.Context, insert func() error) error {
	first := insert()
	if !errors.Is(first, ErrUnknown) || ctx.Err() != nil {
		return first
	}
	err := insert()
	var pe *pgconn.PgError
	if err == nil || errors.As(err, &pe) && pe.Code == "23505" {
		return nil
	}
	return first
}

// inTx runs f in a transaction; f uses the context it is given.
func (p *pgPool) inTx(ctx context.Context, f func(ctx context.Context, tx pgx.Tx) error) error {
	c, err := p.acquire(ctx)
	if err != nil {
		return err
	}
	defer c.Release()
	ctx, cancel := context.WithTimeout(ctx, p.opTimeout)
	defer cancel()
	tx, err := c.Begin(ctx)
	if err != nil {
		return err
	}
	if err := f(ctx, tx); err != nil {
		tx.Rollback(ctx)
		return err
	}
	return pgOutcome(c, tx.Commit(ctx))
}

// pgRows ends the context of a query with it.
type pgRows struct {
	pgx.Rows
	cancel context.CancelFunc
}

func (r pgRows) Close() {
	r.Rows.Close()
	r.cancel()
}

func (p *pgPool) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	ctx, cancel := context.WithTimeout(ctx, p.opTimeout)
	rows, err := p.Pool.Query(ctx, sql, args...)
	if err != nil {
		cancel()
		return nil, err
	}
	return pgRows{rows, cancel}, nil
}

type pgRow struct {
	pgx.Row
	cancel context.CancelFunc
}

func (r pgRow) Scan(dest ...any) error {
	defer r.cancel()
	return r.Row.Scan(dest...)
}

func (p *pgPool) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	ctx, cancel := context.WithTimeout(ctx, p.opTimeout)
	return pgRow{p.Pool.QueryRow(ctx, sql, args...), cancel}
}
