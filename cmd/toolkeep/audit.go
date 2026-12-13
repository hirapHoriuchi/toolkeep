package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"time"

	"github.com/hirapHoriuchi/toolkeep/internal/audit"
	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

// cliAudit records a change made from the server shell. The actor is the operating
// system account, since the shell has no Toolkeep sign-in. Failures are reported but
// do not undo the change.
func cliAudit(ctx context.Context, db *store.Store, action, target string, details map[string]any) {
	actor := "cli"
	if u, err := user.Current(); err == nil && u.Username != "" {
		actor = "cli:" + u.Username
	}
	var raw json.RawMessage
	if len(details) > 0 {
		raw, _ = json.Marshal(details)
	}
	err := db.InsertAudit(ctx, []store.AuditEvent{{
		At: time.Now(), ActorEmail: actor, Action: action, Target: target, Outcome: audit.OK, Details: raw,
	}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: the change was made but not written to the audit log:", err)
	}
}
