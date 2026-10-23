package audit

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"drawbridge/internal/store"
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

// RunOnce archives everything past the retention period.
func (a *Archiver) RunOnce(ctx context.Context) error {
	if a.Dir == "" || a.Retention <= 0 {
		return nil
	}
	if err := os.MkdirAll(a.Dir, 0o750); err != nil {
		return fmt.Errorf("audit archive directory: %w", err)
	}
	cutoff := time.Now().Add(-a.Retention)
	name := filepath.Join(a.Dir, fmt.Sprintf("audit-%s.jsonl.gz", time.Now().UTC().Format("20060102T150405Z")))
	var f *os.File
	var zw *gzip.Writer
	var enc *json.Encoder
	write := func(events []store.AuditEvent) error {
		if f == nil {
			var err error
			// O_EXCL: never overwrite an existing archive.
			if f, err = os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640); err != nil {
				return err
			}
			zw = gzip.NewWriter(f)
			enc = json.NewEncoder(zw)
		}
		for _, e := range events {
			if err := enc.Encode(e); err != nil {
				return err
			}
		}
		// Make the batch durable before the rows are deleted.
		if err := zw.Flush(); err != nil {
			return err
		}
		return f.Sync()
	}
	n, ok, err := a.Store.ArchiveAudit(ctx, cutoff, archiveBatch, write)
	if f != nil {
		cerr := zw.Close()
		if serr := f.Sync(); cerr == nil {
			cerr = serr
		}
		if ferr := f.Close(); cerr == nil {
			cerr = ferr
		}
		err = errors.Join(err, cerr)
	}
	if !ok {
		return err // another replica is archiving
	}
	if n > 0 {
		a.Logger.Info("archived audit events", "events", n, "file", name)
	}
	return err
}
