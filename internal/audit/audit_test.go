package audit_test

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/secret"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
	"github.com/hirapHoriuchi/toolkeep/internal/testutil/testdb"
)

var discard = slog.New(slog.NewTextHandler(io.Discard, nil))

type mailbox struct {
	mu   sync.Mutex
	sent []string
}

func (m *mailbox) Send(_ context.Context, _, subject, body string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, subject+"\n"+body)
	return nil
}

func TestRecordAndQuery(t *testing.T) {
	s := testdb.New(t)
	setup := secret.NewToken()
	_ = s.SetSetupToken(context.Background(), secret.Hash(setup))
	if _, err := s.CreateRoot(context.Background(), secret.Hash(setup), "root@example.com", "x"); err != nil {
		t.Fatal(err)
	}
	mail := &mailbox{}
	r := audit.NewRecorder(s, mail, discard)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	u, _ := s.CreateUser(context.Background(), "ann@example.com", "")
	r.Record(audit.Event{ActorID: u.ID, ActorEmail: u.Email, Action: "tool.call", Target: "wiki/search", Details: map[string]any{"ms": 12}})
	r.Record(audit.Event{ActorEmail: "root@example.com", Action: "admin.policy.save", Target: "AdOps", Notify: true})
	r.Record(audit.Event{ActorEmail: "x@example.com", Action: "auth.signin", Outcome: audit.Denied, Target: "100%_literal"})
	cancel() // Run flushes on the way out
	<-done

	all, err := s.Audit(context.Background(), store.AuditFilter{})
	if err != nil || len(all) != 3 {
		t.Fatalf("events = %d, %v", len(all), err)
	}
	if all[0].Action != "auth.signin" {
		t.Errorf("not newest first: %+v", all[0])
	}
	if got, _ := s.Audit(context.Background(), store.AuditFilter{Action: "admin."}); len(got) != 1 {
		t.Errorf("action prefix filter: %d", len(got))
	}
	if got, _ := s.Audit(context.Background(), store.AuditFilter{Outcome: audit.Denied}); len(got) != 1 {
		t.Errorf("outcome filter: %d", len(got))
	}
	// % and _ in the query are literal, not wildcards.
	if got, _ := s.Audit(context.Background(), store.AuditFilter{Query: "%_"}); len(got) != 1 {
		t.Errorf("literal query matched %d", len(got))
	}
	if got, _ := s.Audit(context.Background(), store.AuditFilter{Before: all[1].ID}); len(got) != 1 {
		t.Errorf("paging: %d", len(got))
	}
	if len(mail.sent) != 1 || !strings.Contains(mail.sent[0], "admin.policy.save AdOps") {
		t.Errorf("digest = %q", mail.sent)
	}
}

func TestArchive(t *testing.T) {
	s := testdb.New(t)
	ctx := context.Background()
	old := time.Now().Add(-400 * 24 * time.Hour)
	var events []store.AuditEvent
	for i := range 12 {
		events = append(events, store.AuditEvent{At: old.Add(time.Duration(i) * time.Minute), Action: "tool.call", Outcome: "ok"})
	}
	events = append(events, store.AuditEvent{At: time.Now(), Action: "recent", Outcome: "ok"})
	if err := s.InsertAudit(ctx, events); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	a := &audit.Archiver{Store: s, Dir: dir, Retention: 365 * 24 * time.Hour, Logger: discard}
	if err := a.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	left, _ := s.Audit(ctx, store.AuditFilter{})
	if len(left) != 1 || left[0].Action != "recent" {
		t.Errorf("left in the database: %+v", left)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "audit-*.jsonl.gz"))
	if len(files) != 1 {
		t.Fatalf("archive files: %v", files)
	}
	f, _ := os.Open(files[0])
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		var e store.AuditEvent
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 12 {
		t.Errorf("archived %d events, want 12", n)
	}
}

func TestArchiveKeepsRowsWhenWritingFails(t *testing.T) {
	s := testdb.New(t)
	ctx := context.Background()
	_ = s.InsertAudit(ctx, []store.AuditEvent{{At: time.Now().Add(-400 * 24 * time.Hour), Action: "old", Outcome: "ok"}})
	// A file where the directory should be makes every write fail.
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	_ = os.WriteFile(blocker, nil, 0o600)
	a := &audit.Archiver{Store: s, Dir: blocker, Retention: 365 * 24 * time.Hour, Logger: discard}
	if err := a.RunOnce(ctx); err == nil {
		t.Error("expected an error")
	}
	if left, _ := s.Audit(ctx, store.AuditFilter{}); len(left) != 1 {
		t.Error("events were deleted although the archive could not be written")
	}
}

type flakyMail struct {
	mailbox
	fail int
}

func (m *flakyMail) Send(ctx context.Context, to, subject, body string) error {
	m.mu.Lock()
	if m.fail > 0 {
		m.fail--
		m.mu.Unlock()
		return io.ErrUnexpectedEOF
	}
	m.mu.Unlock()
	return m.mailbox.Send(ctx, to, subject, body)
}

// A digest that fails to send is not reported as sent, and events recorded after the
// recorder stopped go to the log rather than blocking or vanishing.
func TestDigestRetriesAndLateEvents(t *testing.T) {
	s := testdb.New(t)
	setup := secret.NewToken()
	_ = s.SetSetupToken(context.Background(), secret.Hash(setup))
	if _, err := s.CreateRoot(context.Background(), secret.Hash(setup), "root@example.com", "x"); err != nil {
		t.Fatal(err)
	}
	mail := &flakyMail{fail: 1}
	var logged strings.Builder
	var logMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(writerFunc(func(p []byte) (int, error) {
		logMu.Lock()
		defer logMu.Unlock()
		return logged.Write(p)
	}), nil))
	r := audit.NewRecorder(s, mail, logger)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	r.Record(audit.Event{ActorEmail: "root@example.com", Action: "admin.groups.create", Target: "first", Notify: true})
	cancel()
	<-done
	if len(mail.sent) != 0 {
		t.Fatalf("sent despite failure: %q", mail.sent)
	}
	r.Record(audit.Event{ActorEmail: "late@example.com", Action: "tool.call", Target: "late/tool"})
	logMu.Lock()
	if !strings.Contains(logged.String(), "late/tool") {
		t.Errorf("late event not logged: %s", logged.String())
	}
	logMu.Unlock()
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
