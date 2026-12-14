package ui

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/nonoapproval"
)

const nonoApprovalBodyLimit = 64 * 1024

// approvalHandler is the nono approval-webhook v1 endpoint. It is served only
// on the dedicated Unix socket, never on the browser listener: nono's
// supervisor posts here, and the sandboxed child is not granted the path.
func (s *Server) approvalHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, nonoApprovalBodyLimit)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeNonoDecision(w, nonoapproval.Denied, "gatehouse: could not read the approval request")
			return
		}

		received := time.Now()
		req, err := nonoapproval.ParseRequest(body, received)
		if err != nil {
			s.journalNono("nono.approval.refused", "gatehouse", "", map[string]any{
				"reason": err.Error(),
			})
			writeNonoDecision(w, nonoapproval.Denied, err.Error())
			return
		}

		budget := nonoapproval.BudgetFromHeader(r.Header.Get("X-Nono-Timeout-Secs"))
		req.Deadline = received.Add(budget)
		ticket := s.approvals.Submit(req)
		if ticket.Fresh {
			s.journalNono("nono.approval.requested", "nono", req.SessionID, map[string]any{
				"request_id": req.RequestID,
				"host":       req.Host,
				"port":       req.Port,
				"protocol":   req.Protocol,
				"backend":    req.Backend,
				"reason":     req.Reason,
				"transport":  "unix",
			})
		}

		decision := s.approvals.Wait(r.Context(), ticket, nonoapproval.Hold(budget))
		if decision == nonoapproval.Timeout {
			s.journalNono("nono.approval.timeout", "nono", req.SessionID, map[string]any{
				"request_id": req.RequestID,
				"host":       req.Host,
				"port":       req.Port,
			})
		}
		writeNonoDecision(w, decision, "")
	})
}

func writeNonoDecision(w http.ResponseWriter, d nonoapproval.Decision, reason string) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(nonoapproval.DecisionBody(d, reason))
}

// nonoApprovalView is one pending host approval as the page renders it.
type nonoApprovalView struct {
	ID        string
	Target    string
	Protocol  string
	Session   string
	Backend   string
	Reason    string
	Received  int64
	ExpiresIn string
}

func (s *Server) renderNono(w http.ResponseWriter, r *http.Request, flash string) {
	data := s.basePage(r, "Host approvals", "nono", cspHTML)
	data.Flash = flash
	now := time.Now()
	for _, req := range s.approvals.Pending() {
		remaining := req.Deadline.Sub(now)
		if remaining < 0 {
			remaining = 0
		}
		data.NonoApprovals = append(data.NonoApprovals, nonoApprovalView{
			ID:        req.RequestID,
			Target:    req.TargetURL(),
			Protocol:  req.Protocol,
			Session:   req.SessionID,
			Backend:   req.Backend,
			Reason:    req.Reason,
			Received:  req.Received.UnixMilli(),
			ExpiresIn: remainingLabel(remaining),
		})
	}
	data.NonoWaiting = len(data.NonoApprovals)
	if data.NonoWaiting > 0 {
		// Host approvals expire on nono's clock (60s by default). Refresh the
		// page so an expired ask disappears without a manual reload, but leave
		// a few seconds between reloads so the click is not raced.
		data.Refresh = 3
	}
	s.render(w, http.StatusOK, "nono.html", data)
}

func (s *Server) renderNonoLocalhost(w http.ResponseWriter, r *http.Request) {
	data := s.basePage(r, "Open on localhost", "nono", cspHTML)
	data.Link = s.localhostOrigin() + "/nono"
	data.Message = "nono host approvals are decided only from localhost. This surface never accepts a remote decision, so there is no password or passphrase to enter."
	s.render(w, http.StatusOK, "nono_localhost.html", data)
}

func (s *Server) handleNonoDecide(w http.ResponseWriter, r *http.Request, id string) {
	if !isLocalAddr(remoteIP(r)) {
		s.renderNonoLocalhost(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		s.renderRefused(w, r)
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderRefused(w, r)
		return
	}

	var decision nonoapproval.Decision
	switch r.PostForm.Get("action") {
	case "once":
		decision = nonoapproval.Granted
	case "session":
		decision = nonoapproval.GrantedSession
	case "deny":
		decision = nonoapproval.Denied
	default:
		redirect(w, "/nono", "refused: unknown action")
		return
	}

	req, ok := s.approvals.Decide(id, decision)
	if !ok {
		redirect(w, "/nono", "refused: that approval is no longer waiting")
		return
	}
	s.journalNono("nono.approval.decided", s.cfg.User, req.SessionID, map[string]any{
		"request_id": req.RequestID,
		"host":       req.Host,
		"port":       req.Port,
		"decision":   string(decision),
		"ceremony":   string(core.CeremonyClick),
	})

	msg := "denied " + req.TargetURL()
	switch decision {
	case nonoapproval.Granted:
		msg = "allowed once: " + req.TargetURL()
	case nonoapproval.GrantedSession:
		msg = "allowed for this nono session: " + req.TargetURL()
	}
	redirect(w, "/nono", msg)
}

// journalNono records one host-approval event. Journal errors are ignored: a
// full disk must not change a decision the human already made, and nono still
// receives that decision.
func (s *Server) journalNono(kind, actor, session string, payload map[string]any) {
	_, _ = s.store.Journal(core.JournalEntry{
		Type:        kind,
		Actor:       actor,
		Subject:     nonoSubject(payload),
		NonoSession: session,
		Payload:     payload,
	})
}

func nonoSubject(payload map[string]any) string {
	v, _ := payload["request_id"].(string)
	return v
}

func remainingLabel(d time.Duration) string {
	if d <= 0 {
		return "now"
	}
	if d < time.Second {
		return "under 1s"
	}
	secs := int(d.Round(time.Second) / time.Second)
	if secs < 60 {
		return strconv.Itoa(secs) + "s"
	}
	return fmt.Sprintf("%dm %ds", secs/60, secs%60)
}
