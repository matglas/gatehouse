package ui

import (
	"net/http"

	"github.com/matglas/gatehouse/internal/core"
)

// notifyLimit bounds the JSON snapshot a polling notifier reads. The inbox can
// hold more requests than a popup ever shows; `waiting` still counts them all.
const notifyLimit = 20

// notifyRequest is the small, read-only view of one request the desktop
// notifier needs to raise a card. It deliberately carries no rationale, argv,
// thread, or result: a notification says what is waiting, not how to approve.
type notifyRequest struct {
	ID      string        `json:"id"`
	State   core.State    `json:"state"`
	Summary string        `json:"summary"`
	Agent   string        `json:"agent"`
	Pane    string        `json:"pane"`
	Mode    core.ExecMode `json:"mode"`
	Created int64         `json:"created"`
	Updated int64         `json:"updated"`
	Risk    core.Risk     `json:"risk"`
	Steps   int           `json:"steps"`
	Path    string        `json:"path"`
}

type notifySnapshot struct {
	// Waiting counts every request that is blocked on a human, including ones
	// past the returned slice's cap.
	Waiting int `json:"waiting"`
	// Newest is the id of the most recently created waiting request, or "".
	Newest string `json:"newest,omitempty"`
	// Requests holds the newest waiting requests, newest first.
	Requests []notifyRequest `json:"requests"`
}

// handleInboxNotify returns the read-only, session-gated JSON snapshot used by
// the optional native notifier. Loopback reads it without a login, like every
// other loopback page; a remote peer still needs the UI session.
func (s *Server) handleInboxNotify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}

	views := s.store.Views()
	snapshot := notifySnapshot{Requests: []notifyRequest{}}
	for _, view := range views {
		// openState is the same set the inbox renders as needing attention:
		// needs_you, needs_info, paused, and drifted.
		if !openState(view.State) {
			continue
		}
		snapshot.Waiting++
		if snapshot.Newest == "" {
			snapshot.Newest = view.ID
		}
		if len(snapshot.Requests) >= notifyLimit {
			continue
		}
		snapshot.Requests = append(snapshot.Requests, notifyRequest{
			ID:      view.ID,
			State:   view.State,
			Summary: view.Summary,
			Agent:   view.Agent,
			Pane:    view.Pane,
			Mode:    view.Mode,
			Created: view.Created,
			Updated: view.Updated,
			Risk:    view.Risk,
			Steps:   len(view.Steps),
			Path:    "/r/" + view.ID,
		})
	}
	writeJSONResponse(w, http.StatusOK, snapshot)
}
