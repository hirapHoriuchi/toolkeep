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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/notify"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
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
	// While the database is unavailable, writes are retried with a growing pause and
	// events are held in memory up to maxPending; beyond that the oldest go to the
	// process log instead, so they are never lost silently.
	minBackoff = time.Second
	maxBackoff = 30 * time.Second
	maxPending = 100_000
	// shutdownFlush bounds the final attempts to write held events on shutdown.
	shutdownFlush = 10 * time.Second
	// maxDigestLines bounds the change digest kept while mail cannot be sent.
	maxDigestLines = 1000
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

	// stopping guards stopped: once Run is draining for shutdown, Record writes events to
	// the process log rather than to a queue nobody reads.
	stopping sync.RWMutex
	stopped  bool

	mu      sync.Mutex
	digest  []string
	mailer  notify.Mailer
	rootFor func(context.Context) (string, error) // the root mailbox, for digests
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
		r.addDigest([]string{fmt.Sprintf("%s  %s  %s %s (%s)", ev.At.UTC().Format(time.RFC3339), orDash(e.ActorEmail), e.Action, e.Target, e.Outcome)}, false)
	}
	r.stopping.RLock()
	defer r.stopping.RUnlock()
	if r.stopped {
		r.logEvent(ev, "the audit recorder has stopped")
		return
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
		r.logEvent(ev, "the audit queue is full")
	}
}

// logEvent writes an event that cannot reach the database to the process log, whole,
// so it can still be recovered from there.
func (r *Recorder) logEvent(ev store.AuditEvent, why string) {
	actorID := ""
	if ev.ActorID != nil {
		actorID = *ev.ActorID
	}
	r.logger.Error("audit event not stored in the database: "+why,
		"at", ev.At, "actor_id", actorID, "actor", ev.ActorEmail, "action", ev.Action, "target", ev.Target,
		"outcome", ev.Outcome, "remote", ev.Remote, "details", string(ev.Details))
}

// addDigest adds lines to the change digest, keeping the newest maxDigestLines.
// front puts them before the lines already waiting (for lines that failed to send).
func (r *Recorder) addDigest(lines []string, front bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if front {
		r.digest = append(slices.Clone(lines), r.digest...)
	} else {
		r.digest = append(r.digest, lines...)
	}
	if over := len(r.digest) - maxDigestLines; over > 0 {
		r.digest = append([]string(nil), r.digest[over:]...)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Run writes queued events until ctx ends, then writes what is left. The change digest
// is mailed by a worker of its own, so a slow mail server never holds up events.
func (r *Recorder) Run(ctx context.Context) {
	var digests sync.WaitGroup
	digests.Go(func() { r.mailDigests(ctx) })
	defer digests.Wait()

	w := &writer{r: r, emails: map[string]string{}}
	tick := time.NewTicker(flushInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			r.stopping.Lock()
			r.stopped = true
			r.stopping.Unlock()
			for {
				select {
				case ev := <-r.queue:
					w.pending = append(w.pending, ev)
					continue
				default:
				}
				break
			}
			w.finish()
			return
		case ev := <-r.queue:
			w.pending = append(w.pending, ev)
			if len(w.pending) >= batchSize {
				w.flush(ctx)
			}
		case <-tick.C:
			w.flush(ctx)
		}
	}
}

// writer holds events until the database takes them. Only Run's goroutine uses it.
type writer struct {
	r       *Recorder
	pending []store.AuditEvent
	retryAt time.Time
	backoff time.Duration
	// emails fills in the address of events recorded with only a user ID (tool calls),
	// so each row names its actor even after archiving.
	emails map[string]string
}

// flush writes the pending events unless a failed write asked to wait.
func (w *writer) flush(ctx context.Context) {
	if len(w.pending) == 0 || time.Now().Before(w.retryAt) {
		return
	}
	w.fillEmails(ctx)
	if err := w.r.store.InsertAudit(ctx, w.pending); err != nil {
		w.backoff = min(max(2*w.backoff, minBackoff), maxBackoff)
		w.retryAt = time.Now().Add(w.backoff)
		w.r.logger.Error("writing audit events failed; keeping them and retrying", "events", len(w.pending), "retry_in", w.backoff, "err", err)
		if over := len(w.pending) - maxPending; over > 0 {
			for _, ev := range w.pending[:over] {
				w.r.logEvent(ev, "too many events are waiting for the database")
			}
			w.pending = append([]store.AuditEvent(nil), w.pending[over:]...)
		}
		return
	}
	w.pending, w.backoff, w.retryAt = w.pending[:0], 0, time.Time{}
}

// finish makes the last attempts on shutdown, then logs whatever could not be written.
func (w *writer) finish() {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownFlush)
	defer cancel()
	for len(w.pending) > 0 {
		w.retryAt = time.Time{}
		w.flush(ctx)
		if len(w.pending) == 0 {
			return
		}
		select {
		case <-ctx.Done():
			for _, ev := range w.pending {
				w.r.logEvent(ev, "the database was unavailable at shutdown")
			}
			return
		case <-time.After(w.backoff):
		}
	}
}

func (w *writer) fillEmails(ctx context.Context) {
	for i, ev := range w.pending {
		if ev.ActorEmail != "" || ev.ActorID == nil {
			continue
		}
		email, ok := w.emails[*ev.ActorID]
		if !ok {
			if u, err := w.r.store.UserByID(ctx, *ev.ActorID); err == nil {
				email = u.Email
			}
			if len(w.emails) > maxCachedEmails {
				clear(w.emails)
			}
			w.emails[*ev.ActorID] = email
		}
		w.pending[i].ActorEmail = email
	}
}

// mailDigests sends the change digest every digestEvery, and once more on shutdown.
func (r *Recorder) mailDigests(ctx context.Context) {
	t := time.NewTicker(digestEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			r.sendDigest(fctx)
			cancel()
			return
		case <-t.C:
			r.sendDigest(ctx)
		}
	}
}

// sendDigest mails the collected notable events to the root mailbox. Lines that could
// not be sent are kept for the next attempt.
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
		r.addDigest(lines, true)
		return
	}
	body := "These changes were made in Toolkeep:\n\n" + strings.Join(lines, "\n") +
		"\n\nReview them in the audit log of the admin console.\n"
	if err := r.mailer.Send(ctx, to, fmt.Sprintf("Toolkeep: %d change(s)", len(lines)), body); err != nil {
		r.logger.Warn("sending the change digest failed; will retry", "err", err)
		r.addDigest(lines, true)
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
