package ui

import (
	"net/http"
	"sort"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/nonoapproval"
)

// notifyLimit bounds the JSON snapshot a polling notifier reads. The inbox can
// hold more requests than a popup ever shows; `waiting` still counts them all.
const notifyLimit = 20

// notifyRequest is the small, read-only view of one request the desktop
// notifier needs to raise a card. It deliberately carries no rationale, argv,
// thread, or result: a notification says what is waiting, not how to approve.
type notifyRequest struct {
	ID    string     `json:"id"`
	State core.State `json:"state"`
	// Kind is empty for a runbook request and "nono" for a live host
	// approval. The popup uses it to avoid rendering a runbook step count.
	Kind    string        `json:"kind,omitempty"`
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
	all := make([]notifyRequest, 0, len(views))
	for _, view := range views {
		// openState is the same set the inbox renders as needing attention:
		// needs_you, needs_info, paused, and drifted.
		if !openState(view.State) {
			continue
		}
		all = append(all, notifyRequest{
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

	// Host approvals are a local-only surface. A remote poller still gets the
	// runbook inbox, but never a host target it could not decide.
	if isLocalAddr(remoteIP(r)) {
		for _, req := range s.approvals.Pending() {
			all = append(all, nonoNotifyRequest(req))
		}
	}

	sort.SliceStable(all, func(i, j int) bool { return all[i].Created > all[j].Created })
	snapshot := notifySnapshot{Waiting: len(all), Requests: []notifyRequest{}}
	if len(all) > 0 {
		snapshot.Newest = all[0].ID
	}
	if len(all) > notifyLimit {
		all = all[:notifyLimit]
	}
	snapshot.Requests = all
	writeJSONResponse(w, http.StatusOK, snapshot)
}

// nonoNotifyRequest is the popup's view of one live host approval. It carries
// no argv, path, or credential: the popup only says which host is asking.
func nonoNotifyRequest(req nonoapproval.Request) notifyRequest {
	pane := req.SessionID
	if len(pane) > 32 {
		pane = pane[:32]
	}
	return notifyRequest{
		ID:      "nono-" + req.RequestID,
		Kind:    "nono",
		State:   core.StateNeedsYou,
		Summary: "Allow network to " + req.TargetURL() + "?",
		Agent:   "nono",
		Pane:    pane,
		Created: req.Received.UnixMilli(),
		Updated: req.Received.UnixMilli(),
		Risk:    core.Risk{Network: true},
		Steps:   0,
		Path:    "/nono",
	}
}
