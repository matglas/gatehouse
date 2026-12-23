package ui

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

var (
	sessionPattern = regexp.MustCompile(`^[\w.:-]{1,200}$`)
	denialPattern  = regexp.MustCompile(`^DN-[a-f0-9]{8}$`)
)

type rpcMsg struct {
	Op         string          `json:"op"`
	Token      string          `json:"token"`
	Session    string          `json:"session"`
	ID         string          `json:"id"`
	Doc        *string         `json:"doc"`
	Text       string          `json:"text"`
	Source     string          `json:"source"`
	ModeReason string          `json:"modeReason"`
	Provenance json.RawMessage `json:"provenance"`
	Trigger    json.RawMessage `json:"trigger"`
	Denial     json.RawMessage `json:"denial"`
}

type denialRecord struct {
	ID         string          `json:"id"`
	At         string          `json:"at"`
	Provenance core.Provenance `json:"provenance"`
	Denial     json.RawMessage `json:"denial"`
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			return
		}
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		reply := s.rpc([]byte(line))
		encoded, err := json.Marshal(reply)
		if err != nil {
			continue
		}
		encoded = append(encoded, '\n')
		if _, err := conn.Write(encoded); err != nil {
			return
		}
	}
}

func (s *Server) rpc(line []byte) (reply any) {
	start := time.Now()
	op := "parse"
	defer func() { core.TraceDuration("rpc op="+op, start) }()
	var msg rpcMsg
	if err := json.Unmarshal(line, &msg); err != nil {
		return rpcErr(err.Error(), core.ExitInvalid)
	}
	op = msg.Op

	switch msg.Op {
	case "hello":
		if !sessionPattern.MatchString(msg.Session) {
			return rpcErr("bad session", core.ExitInvalid)
		}
		return map[string]any{"ok": true, "token": s.store.IssueToken(msg.Session)}

	case "denial":
		return s.rpcDenial(msg)

	case "denial.get":
		return s.rpcDenialGet(msg)

	case "request", "revision":
		return s.rpcRequest(msg)

	case "status":
		return s.rpcStatus(msg)

	case "output.await":
		return s.rpcOutputAwait(msg)

	case "message":
		if !s.store.AddAgentMessage(msg.ID, msg.Token, msg.Text) {
			return rpcErr("not found, not yours, or empty", core.ExitInvalid)
		}
		return map[string]any{"ok": true}

	case "cancel":
		ok, cancelErr := s.store.CancelWithError(msg.ID, msg.Token)
		if !ok {
			return rpcErr("not found, not yours, or already closed", core.ExitInvalid)
		}
		resp := map[string]any{"ok": true}
		if cancelErr != nil {
			resp["warning"] = "secret destruction incomplete: " + cancelErr.Error()
		}
		return resp
	}

	return rpcErr("unknown op "+msg.Op, core.ExitInvalid)
}

func (s *Server) rpcDenial(msg rpcMsg) any {
	session, ok := s.store.SessionForToken(msg.Token)
	if !ok || len(msg.Provenance) == 0 {
		return rpcErr("not permitted", core.ExitNotPermitted)
	}
	var prov core.Provenance
	if err := json.Unmarshal(msg.Provenance, &prov); err != nil {
		return rpcErr("not permitted", core.ExitNotPermitted)
	}
	if prov.Session != session {
		return rpcErr("not permitted", core.ExitNotPermitted)
	}

	id := "DN-" + core.Nonce()[:8]
	denial := msg.Denial
	if len(denial) == 0 {
		denial = json.RawMessage("{}")
	}
	record := denialRecord{
		ID:         id,
		At:         time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Provenance: prov,
		Denial:     denial,
	}
	encoded, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return rpcErr(err.Error(), core.ExitInvalid)
	}
	path := filepath.Join(s.store.Paths().Denials, id+".json")
	if err := writeFileAtomic(path, encoded, 0o600); err != nil {
		return rpcErr(err.Error(), core.ExitInvalid)
	}

	detail := any(nil)
	var fields map[string]any
	if json.Unmarshal(denial, &fields) == nil {
		if v, ok := fields["detail"]; ok {
			detail = v
		}
	}
	agent := prov.Agent
	if agent == "" {
		agent = "agent"
	}
	_, _ = s.store.Journal(core.JournalEntry{
		Type:    "denial.captured",
		Actor:   "agent:" + agent,
		Subject: id,
		Payload: map[string]any{"detail": detail},
	})
	return map[string]any{"ok": true, "id": id}
}

func (s *Server) rpcDenialGet(msg rpcMsg) any {
	if !denialPattern.MatchString(msg.ID) {
		return rpcErr("bad denial id", core.ExitInvalid)
	}
	path := filepath.Join(s.store.Paths().Denials, msg.ID+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		return rpcErr("no such denial", core.ExitInvalid)
	}
	var record denialRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return rpcErr("no such denial", core.ExitInvalid)
	}
	denial := record.Denial
	if len(denial) == 0 || string(denial) == "null" {
		denial = json.RawMessage("{}")
	}
	return map[string]any{"ok": true, "denial": denial}
}

func (s *Server) rpcRequest(msg rpcMsg) any {
	if len(msg.Provenance) == 0 || msg.Doc == nil {
		return rpcErr("request needs provenance and a runbook", core.ExitInvalid)
	}
	var prov core.Provenance
	if err := json.Unmarshal(msg.Provenance, &prov); err != nil {
		return rpcErr("request needs provenance and a runbook", core.ExitInvalid)
	}

	if msg.Token != "" {
		bound, ok := s.store.SessionForToken(msg.Token)
		if !ok || bound != prov.Session {
			return rpcErr("not permitted", core.ExitNotPermitted)
		}
	}
	if s.rateLimited(prov.Session) {
		return rpcErr("rate limited: 20 requests per 10 minutes", core.ExitRateLimited)
	}
	if s.openCount() >= 200 {
		return rpcErr("inbox full: close or resolve open requests first", core.ExitRateLimited)
	}
	if len(*msg.Doc) > 64*1024 {
		return rpcErr("runbook larger than 64 KB", core.ExitInvalid)
	}

	parent := ""
	if msg.Op == "revision" {
		if s.store.Owned(msg.ID, msg.Token) == nil {
			return rpcErr("not permitted", core.ExitNotPermitted)
		}
		status := s.store.Status(msg.ID)
		if status == nil {
			return rpcErr("cannot revise a missing request", core.ExitInvalid)
		}
		switch status.State {
		case core.StateNeedsInfo, core.StateNeedsYou, core.StateDrifted:
			parent = msg.ID
		default:
			return rpcErr("cannot revise a "+string(status.State)+" request", core.ExitInvalid)
		}
	}

	var trigger *core.Trigger
	if len(msg.Trigger) > 0 {
		var t core.Trigger
		if err := json.Unmarshal(msg.Trigger, &t); err != nil {
			return rpcErr("bad trigger: "+err.Error(), core.ExitInvalid)
		}
		trigger = &t
	}

	source := msg.Source
	if source == "" {
		source = "explicit"
	}

	created, err := s.store.Create(core.RequestInput{
		Doc:        *msg.Doc,
		Provenance: prov,
		Source:     source,
		Trigger:    trigger,
		ModeReason: msg.ModeReason,
		Parent:     parent,
	})
	if err != nil {
		code := core.ExitInvalid
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "rate") || strings.Contains(lower, "full") {
			code = core.ExitRateLimited
		}
		return rpcErr(err.Error(), code)
	}

	token := msg.Token
	if token == "" {
		token = s.store.IssueToken(prov.Session)
	}
	return map[string]any{
		"ok":            true,
		"id":            created.ID,
		"runbookSha":    created.RunbookSha,
		"invocationSha": created.InvocationSha,
		"token":         token,
	}
}

func (s *Server) rpcStatus(msg rpcMsg) any {
	status, ok := s.store.PublicStatus(msg.ID, msg.Token)
	if !ok {
		return rpcErr("not found or not yours", core.ExitInvalid)
	}
	out := statusReply(status)
	// Refreshing an armed window keeps the UI countdown honest: it lives only
	// while the waiting CLI keeps polling.
	if until, live := s.outputWaits.touch(msg.ID); live {
		out["outputWaitUntil"] = until
	}
	return out
}

// rpcOutputAwait is status plus the retrieval-approval window. Once the
// request is terminal and a step is still eligible for retrieval, the first
// call arms a single 60-second window (never extended by later calls) so the
// UI can show the human that an agent is waiting. It approves nothing: only
// the human's click does that.
func (s *Server) rpcOutputAwait(msg rpcMsg) any {
	status, ok := s.store.PublicStatus(msg.ID, msg.Token)
	if !ok {
		return rpcErr("not found or not yours", core.ExitInvalid)
	}
	out := statusReply(status)
	if !core.Terminal(status.State) || !anyRetrieveEligible(status.Steps) {
		return out
	}
	out["outputWaitUntil"] = s.outputWaits.arm(msg.ID)
	return out
}

func statusReply(status *core.PublicStatus) map[string]any {
	out := map[string]any{
		"ok":      true,
		"id":      status.ID,
		"state":   status.State,
		"updated": status.Updated,
		"steps":   status.Steps,
	}
	if status.Note != "" {
		out["note"] = status.Note
	}
	if status.PausedFrom != nil {
		out["pausedFrom"] = *status.PausedFrom
	}
	if status.Error != "" {
		out["error"] = status.Error
	}
	if status.Drift != "" {
		out["drift"] = status.Drift
	}
	if len(status.Inputs) > 0 {
		// Declared input metadata only: name/type/label/status. Values and
		// secret entry ids never leave PublicStatus.
		out["inputs"] = status.Inputs
	}
	return out
}

func anyRetrieveEligible(steps []core.PublicStep) bool {
	for _, st := range steps {
		if st.RetrieveEligible {
			return true
		}
	}
	return false
}

func rpcErr(message string, code int) map[string]any {
	return map[string]any{"ok": false, "error": message, "code": code}
}

func (s *Server) openCount() int {
	n := 0
	for _, r := range s.store.Views() {
		switch r.State {
		case core.StateNeedsYou, core.StateNeedsInfo, core.StateApproved,
			core.StateRunning, core.StatePaused, core.StateDrifted:
			n++
		}
	}
	return n
}

// rateLimited records one request hit for session and reports whether the
// session is over its 20-per-10-minutes budget.
func (s *Server) rateLimited(session string) bool {
	now := time.Now()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	hits := s.rate[session]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, t := range hits {
		if now.Sub(t) < 10*time.Minute {
			kept = append(kept, t)
		}
	}
	if len(kept) >= 20 {
		s.rate[session] = kept
		return true
	}
	kept = append(kept, now)
	s.rate[session] = kept
	return false
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(name)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
