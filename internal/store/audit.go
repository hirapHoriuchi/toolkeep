package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5"
)

// AuditEvent is one audit log entry.
type AuditEvent struct {
	ID         int64           `db:"id" json:"id"`
	At         time.Time       `db:"at" json:"at"`
	ActorID    *string         `db:"actor_id" json:"actorId,omitempty"`
	ActorEmail string          `db:"actor_email" json:"actorEmail"`
	Action     string          `db:"action" json:"action"`
	Target     string          `db:"target" json:"target"`
	Outcome    string          `db:"outcome" json:"outcome"`
	Remote     string          `db:"remote" json:"remote"`
	Details    json.RawMessage `db:"details" json:"details"`
}

const auditColumns = `id, at, actor_id, actor_email, action, target, outcome, remote, details`

// InsertAudit writes a batch of events in one round trip.
func (s *Store) InsertAudit(ctx context.Context, events []AuditEvent) error {
	if len(events) == 0 {
		return nil
	}
	rows := make([][]any, len(events))
	for i, e := range events {
		details := e.Details
		if len(details) == 0 {
			details = json.RawMessage(`{}`)
		}
		rows[i] = []any{e.At, e.ActorID, e.ActorEmail, e.Action, e.Target, e.Outcome, e.Remote, details}
	}
	_, err := s.pool.CopyFrom(ctx, pgx.Identifier{"audit_log"},
		[]string{"at", "actor_id", "actor_email", "action", "target", "outcome", "remote", "details"},
		pgx.CopyFromRows(rows))
	return err
}

// AuditFilter narrows an audit query. Empty fields match everything.
type AuditFilter struct {
	Query   string // matched against actor, action and target, ignoring case
	Action  string // prefix, e.g. "admin." or "tool.call"
	Outcome string
	Before  int64 // only IDs below this, for paging backwards
	Limit   int
}

// Audit returns events, newest first.
func (s *Store) Audit(ctx context.Context, f AuditFilter) ([]AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 500
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+auditColumns+` FROM audit_log
		WHERE ($1 = '' OR actor_email ILIKE '%' || $1 || '%' OR action ILIKE '%' || $1 || '%' OR target ILIKE '%' || $1 || '%')
		  AND ($2 = '' OR action LIKE $2 || '%')
		  AND ($3 = '' OR outcome = $3)
		  AND ($4 = 0 OR id < $4)
		ORDER BY id DESC LIMIT $5`, escapeLike(f.Query), escapeLike(f.Action), f.Outcome, f.Before, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[AuditEvent])
}

// escapeLike makes user text literal inside a LIKE pattern.
func escapeLike(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r == '%' || r == '_' || r == '\\' {
			out = append(out, '\\')
		}
		out = append(out, r)
	}
	return string(out)
}

// ArchiveAudit hands every event older than cutoff, oldest first, to write in batches,
// and deletes each batch only after write succeeded. A Postgres advisory lock lets only
// one replica archive at a time; ok is false if another holds it.
func (s *Store) ArchiveAudit(ctx context.Context, cutoff time.Time, batch int, write func([]AuditEvent) error) (archived int, ok bool, err error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return 0, false, err
	}
	defer conn.Release()
	const lockKey = 0x6472617762 // "drawb"
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, lockKey).Scan(&ok); err != nil || !ok {
		return 0, false, err
	}
	defer conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockKey)

	for {
		rows, err := conn.Query(ctx, `SELECT `+auditColumns+` FROM audit_log WHERE at < $1 ORDER BY id LIMIT $2`, cutoff, batch)
		if err != nil {
			return archived, true, err
		}
		events, err := pgx.CollectRows(rows, pgx.RowToStructByName[AuditEvent])
		if err != nil || len(events) == 0 {
			return archived, true, err
		}
		if err := write(events); err != nil {
			return archived, true, err
		}
		ids := make([]int64, len(events))
		for i, e := range events {
			ids[i] = e.ID
		}
		// Delete exactly the rows that were written, nothing else.
		if _, err := conn.Exec(ctx, `DELETE FROM audit_log WHERE id = ANY($1)`, ids); err != nil {
			return archived, true, err
		}
		archived += len(events)
	}
}
