package ui

import (
	"net/http"
	"strconv"

	"github.com/matglas/gatehouse/internal/core"
)

// liveStepSnapshot is the human-only view of one step while a request is being
// executed. Live is empty for steps that are not running; the final tail stays
// in the normal request view.
type liveStepSnapshot struct {
	Index int            `json:"index"`
	State core.StepState `json:"state"`
	Label string         `json:"label"`
	Live  string         `json:"live,omitempty"`
}

type liveRequestSnapshot struct {
	State   core.State         `json:"state"`
	Updated int64              `json:"updated"`
	Steps   []liveStepSnapshot `json:"steps"`
}

// focusTarget names the element detail.js should bring into view after a load:
// the active step while running, the open call card after a checkpoint or
// drift, and on a result page the output that still needs a share decision,
// the failed step, or the final step output.
func focusTarget(v core.Request) string {
	for _, s := range v.Steps {
		if s.State == core.StepRunning {
			return stepAnchor(s.Index)
		}
	}

	switch v.State {
	case core.StatePaused, core.StateDrifted:
		return "gh-call"
	case core.StateApproved:
		// Queued. The human just approved; do not jump the page before the
		// executor has started a step.
		return ""
	}

	if !terminalState(v.State) {
		return ""
	}

	for _, s := range v.Steps {
		if s.RetrieveEligible {
			return stepAnchor(s.Index)
		}
	}
	for _, s := range v.Steps {
		if s.State == core.StepFailed {
			return stepAnchor(s.Index)
		}
	}
	for i := len(v.Steps) - 1; i >= 0; i-- {
		if v.Steps[i].Result != nil && v.Steps[i].Result.Tail != "" {
			return stepAnchor(v.Steps[i].Index)
		}
	}
	return "gh-end"
}

func stepAnchor(index int) string { return "step-" + strconv.Itoa(index) }

// handleRequestLive returns the running step tails plus the step states. It is
// a read-only, session-gated JSON endpoint. Live output is never part of the
// agent-facing PublicStatus; the human page is the only consumer.
func (s *Server) handleRequestLive(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "GET required")
		return
	}
	record := s.store.Request(id)
	if record == nil {
		writeJSONError(w, http.StatusNotFound, "no such request")
		return
	}
	view := s.redactSecretOutput(r, s.store.View(*record))
	snap := liveRequestSnapshot{State: view.State, Updated: view.Updated}
	snap.Steps = make([]liveStepSnapshot, len(view.Steps))
	for i, st := range view.Steps {
		snap.Steps[i] = liveStepSnapshot{
			Index: st.Index,
			State: st.State,
			Label: stepLabel(st),
			Live:  st.Live,
		}
	}
	writeJSONResponse(w, http.StatusOK, snap)
}
