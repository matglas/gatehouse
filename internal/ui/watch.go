package ui

import (
	"net/http"

	"github.com/matglas/gatehouse/internal/core"
)

// resultWatchSeconds is the countdown shown on a terminal detail page before it
// returns to the inbox. The duration is data-driven in watch.js; CSS only
// defines the bar's shape.
const resultWatchSeconds = 6

// inboxVersion is the cheap poll payload for the result-page watcher. It
// deliberately carries no request body or provenance: enough to notice a new
// inbox item, and nothing more.
type inboxVersion struct {
	Total  int    `json:"total"`
	Newest string `json:"newest"`
}

// terminalState reports whether a request has reached a result view, where the
// inbox watcher may take the human back to new work. Open and in-flight states
// stay put: the page must never navigate away from a pending decision.
func terminalState(s core.State) bool {
	switch s {
	case core.StateSucceeded, core.StateFailed, core.StateDenied,
		core.StateExpired, core.StateIndeterminate, core.StateCancelled:
		return true
	}
	return false
}

func (s *Server) handleInboxVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	views := s.store.Views()
	version := inboxVersion{Total: len(views)}
	if len(views) > 0 {
		version.Newest = views[0].ID
	}
	writeJSONResponse(w, http.StatusOK, version)
}
