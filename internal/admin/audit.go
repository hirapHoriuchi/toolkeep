package admin

import (
	"net/http"
	"strconv"

	"github.com/hirapHoriuchi/toolkeep/internal/store"
)

// auditPage is how many events one page of the audit log holds.
const auditPage = 100

// listAudit pages backwards through the audit log: pass the last ID seen as before.
func (a *API) listAudit(w http.ResponseWriter, r *http.Request, _ caller) {
	q := r.URL.Query()
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	events, err := a.opts.Store.Audit(r.Context(), store.AuditFilter{
		Query: q.Get("q"), Action: q.Get("action"), Outcome: q.Get("outcome"), Before: before, Limit: auditPage,
	})
	if err != nil {
		a.fail(w, err)
		return
	}
	if events == nil {
		events = []store.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "more": len(events) == auditPage})
}
