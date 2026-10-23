// Package audit records who did what: sign-ins, tool calls, connections and every
// administrative change. Events are written in batches in the background, archived to
// compressed files once older than the retention period, and changes that matter are
// mailed to the root mailbox as a digest.
package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"drawbridge/internal/notify"
	"drawbridge/internal/store"
)

// Outcomes.
const (
	OK     = "ok"
	Denied = "denied"
	Failed = "failed"
)

const (
	queueSize     = 4096
	batchSize     = 256
	flushInterval = time.Second
	// enqueueWait bounds how long a request waits for room in a full queue; audit
	// events are not dropped silently, but a stuck database must not hang requests.
	enqueueWait = 2 * time.Second
	digestEvery = time.Minute
	// maxCachedEmails bounds the user ID -> e-mail cache.
	maxCachedEmails = 10000
)

// Event is what callers record.
type Event struct {
	ActorID    string
	ActorEmail string
	Action     string // e.g. "tool.call", "auth.signin", "admin.server.save"
	Target     string
	Outcome    string
	Remote     string
	Details    map[string]any
	// Notify adds the event to the digest mailed to the root mailbox.
	Notify bool
}

// Recorder writes events in the background.
type Recorder struct {
	store  *store.Store
	logger *slog.Logger
	queue  chan store.AuditEvent

	mu      sync.Mutex
	digest  []string
	mailer  notify.Mailer
	rootFor func(context.Context) (string, error) // the root mailbox, for digests
	dropped int
}

// NewRecorder creates a recorder; call Run to start writing.
func NewRecorder(s *store.Store, mailer notify.Mailer, logger *slog.Logger) *Recorder {
	if mailer == nil {
		mailer = notify.Disabled{}
	}
	return &Recorder{
		store: s, logger: logger, mailer: mailer, queue: make(chan store.AuditEvent, queueSize),
		rootFor: func(ctx context.Context) (string, error) {
			users, err := s.ListUsers(ctx)
			if err != nil {
				return "", err
			}
			for _, u := range users {
				if u.IsRoot {
					return u.Email, nil
				}
			}
			return "", fmt.Errorf("no root user")
		},
	}
}

// Record queues an event. It never fails the caller; problems are logged.
func (r *Recorder) Record(e Event) {
	if r == nil {
		return
	}
	if e.Outcome == "" {
		e.Outcome = OK
	}
	var details json.RawMessage
	if len(e.Details) > 0 {
		details, _ = json.Marshal(e.Details)
	}
	ev := store.AuditEvent{
		At: time.Now(), ActorEmail: e.ActorEmail, Action: e.Action, Target: e.Target,
		Outcome: e.Outcome, Remote: e.Remote, Details: details,
	}
	if e.ActorID != "" {
		id := e.ActorID
		ev.ActorID = &id
	}
	if e.Notify {
		r.mu.Lock()
		r.digest = append(r.digest, fmt.Sprintf("%s  %s  %s %s (%s)", ev.At.UTC().Format(time.RFC3339), orDash(e.ActorEmail), e.Action, e.Target, e.Outcome))
		r.mu.Unlock()
	}
	select {
	case r.queue <- ev:
		return
	default:
	}
	t := time.NewTimer(enqueueWait)
	defer t.Stop()
	select {
	case r.queue <- ev:
	case <-t.C:
		r.mu.Lock()
		r.dropped++
		r.mu.Unlock()
		r.logger.Error("audit queue full; event logged here instead", "action", e.Action, "actor", e.ActorEmail, "target", e.Target)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Run writes queued events until ctx ends, then flushes what is left.
func (r *Recorder) Run(ctx context.Context) {
	tick := time.NewTicker(flushInterval)
	defer tick.Stop()
	digest := time.NewTicker(digestEvery)
	defer digest.Stop()
	var batch []store.AuditEvent
	// emails fills in the address of events recorded with only a user ID (tool calls), so
	// each row names its actor even after archiving. Only this goroutine uses it.
	emails := map[string]string{}
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		for i, ev := range batch {
			if ev.ActorEmail != "" || ev.ActorID == nil {
				continue
			}
			email, ok := emails[*ev.ActorID]
			if !ok {
				if u, err := r.store.UserByID(ctx, *ev.ActorID); err == nil {
					email = u.Email
				}
				if len(emails) > maxCachedEmails {
					clear(emails)
				}
				emails[*ev.ActorID] = email
			}
			batch[i].ActorEmail = email
		}
		if err := r.store.InsertAudit(ctx, batch); err != nil {
			r.logger.Error("writing audit events failed; retrying", "events", len(batch), "err", err)
			if len(batch) < queueSize {
				return // keep the batch and try again on the next tick
			}
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			// Drain what is queued, with a short deadline of its own.
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		drain:
			for {
				select {
				case ev := <-r.queue:
					batch = append(batch, ev)
				default:
					break drain
				}
			}
			flush(fctx)
			r.sendDigest(fctx)
			cancel()
			return
		case ev := <-r.queue:
			batch = append(batch, ev)
			if len(batch) >= batchSize {
				flush(ctx)
			}
		case <-tick.C:
			flush(ctx)
		case <-digest.C:
			r.sendDigest(ctx)
		}
	}
}

// sendDigest mails the collected notable events to the root mailbox.
func (r *Recorder) sendDigest(ctx context.Context) {
	r.mu.Lock()
	lines := r.digest
	r.digest = nil
	r.mu.Unlock()
	if len(lines) == 0 {
		return
	}
	to, err := r.rootFor(ctx)
	if err != nil {
		r.logger.Warn("cannot send the change digest", "err", err)
		return
	}
	body := "These changes were made in Drawbridge:\n\n" + strings.Join(lines, "\n") +
		"\n\nReview them in the audit log of the admin console.\n"
	if err := r.mailer.Send(ctx, to, fmt.Sprintf("Drawbridge: %d change(s)", len(lines)), body); err != nil {
		r.logger.Warn("sending the change digest failed", "err", err)
	}
}

// RemoteAddr extracts the client address of a request for the log.
func RemoteAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
