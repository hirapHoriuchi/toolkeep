package audit

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

const archiveBatch = 5000

// Archiver moves events older than the retention period into compressed JSON-lines
// files, deleting them from the database only after they are safely on disk.
type Archiver struct {
	Store     *store.Store
	Dir       string        // where archive files go; empty disables archiving
	Retention time.Duration // events younger than this stay in the database
	Logger    *slog.Logger
}

// RunOnce archives everything past the retention period. Each batch becomes one
// complete file, named after the IDs it holds, that is durably on disk before the batch
// is deleted from the database. A run interrupted between the two rewrites the same
// file next time.
func (a *Archiver) RunOnce(ctx context.Context) error {
	if a.Dir == "" || a.Retention <= 0 {
		return nil
	}
	if err := os.MkdirAll(a.Dir, 0o750); err != nil {
		return fmt.Errorf("audit archive directory: %w", err)
	}
	cutoff := time.Now().Add(-a.Retention)
	n, ok, err := a.Store.ArchiveAudit(ctx, cutoff, archiveBatch, a.writeFile)
	if !ok {
		return err // another replica is archiving
	}
	if n > 0 {
		a.Logger.Info("archived audit events", "events", n, "dir", a.Dir)
	}
	return err
}

// writeFile writes one batch to its own file: first to a temporary name, then renamed
// into place and the directory synced, so a crash leaves either nothing or a whole file.
func (a *Archiver) writeFile(events []store.AuditEvent) (err error) {
	name := filepath.Join(a.Dir, fmt.Sprintf("audit-%012d-%012d.jsonl.gz", events[0].ID, events[len(events)-1].ID))
	tmp := name + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	zw := gzip.NewWriter(f)
	enc := json.NewEncoder(zw)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		return err
	}
	return syncDir(a.Dir)
}

// syncDir makes a rename in dir durable.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
