// Package nonoapproval implements the unsigned approval-webhook v1 contract
// from nono for network host approvals.
//
// The first slice is deliberately narrow: nono's supervisor POSTs a CONNECT
// host that is not on the static allowlist, gatehouse holds the request open,
// a human clicks allow-once, allow-for-this-session, or deny on the loopback
// UI, and the decision is returned to nono. Other capability types are denied
// rather than guessed.
package nonoapproval

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CapabilityNetwork is the only capability type this package decides. It is
// nono's "network" ApprovalRequest: a CONNECT target outside the allowlist.
const CapabilityNetwork = "network"

// Decision is one nono approval outcome. The spellings are part of the
// approval-webhook contract: nono accepts grant/granted/allow/allowed and the
// session-scoped allow_session/always_allow variants.
type Decision string

const (
	Granted        Decision = "granted"
	GrantedSession Decision = "grant_session"
	Denied         Decision = "denied"
	DeniedSession  Decision = "deny_session"
	Timeout        Decision = "timeout"
)

// Valid reports whether d is a decision this backend may return.
func (d Decision) Valid() bool {
	switch d {
	case Granted, GrantedSession, Denied, DeniedSession, Timeout:
		return true
	}
	return false
}

// Request is one network host approval, reduced to the fields gatehouse shows
// and journals. Unknown wire fields are intentionally dropped.
type Request struct {
	RequestID   string
	SessionID   string
	Backend     string
	Capability  string
	Host        string
	Port        int
	Protocol    string
	ResolvedIPs []string
	Reason      string
	ChildPID    int
	Received    time.Time
	Deadline    time.Time
}

// Target renders the host and port the way the human should read it.
func (r Request) Target() string {
	if r.Port == 0 {
		return r.Host
	}
	return net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
}

// TargetURL is the display form used in prose and the notify card.
func (r Request) TargetURL() string { return r.Target() }

/* ── wire parsing ──────────────────────────────────────── */

// Envelope is nono's unsigned request wrapper.
type Envelope struct {
	Backend string          `json:"backend"`
	Request json.RawMessage `json:"request"`
}

type wireRequest struct {
	CapabilityType string   `json:"capability_type"`
	RequestID      string   `json:"request_id"`
	SessionID      string   `json:"session_id"`
	Reason         *string  `json:"reason"`
	ChildPID       int      `json:"child_pid"`
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	Protocol       string   `json:"protocol"`
	ResolvedIPs    []string `json:"resolved_ips"`
}

// ParseRequest decodes one nono approval POST body. It returns an error when
// the request is malformed or is not a network host approval; callers answer
// errors with a denial, never by dropping the request.
func ParseRequest(body []byte, received time.Time) (Request, error) {
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return Request{}, fmt.Errorf("malformed approval body: %w", err)
	}
	if len(env.Request) == 0 || string(env.Request) == "null" {
		return Request{}, fmt.Errorf("approval body has no request object")
	}
	var raw wireRequest
	if err := json.Unmarshal(env.Request, &raw); err != nil {
		return Request{}, fmt.Errorf("malformed approval request: %w", err)
	}
	capability := strings.TrimSpace(raw.CapabilityType)
	if capability != CapabilityNetwork {
		return Request{}, fmt.Errorf("unsupported capability_type %q: gatehouse decides network host approvals only", raw.CapabilityType)
	}
	if !safeRequestID(raw.RequestID) {
		return Request{}, fmt.Errorf("network approval has an invalid request_id")
	}
	host := strings.TrimSpace(raw.Host)
	if host == "" {
		return Request{}, fmt.Errorf("network approval has no host")
	}
	if raw.Port < 1 || raw.Port > 65535 {
		return Request{}, fmt.Errorf("network approval has invalid port %d", raw.Port)
	}
	reason := ""
	if raw.Reason != nil {
		reason = *raw.Reason
	}
	return Request{
		RequestID:   raw.RequestID,
		SessionID:   raw.SessionID,
		Backend:     env.Backend,
		Capability:  capability,
		Host:        host,
		Port:        raw.Port,
		Protocol:    raw.Protocol,
		ResolvedIPs: append([]string(nil), raw.ResolvedIPs...),
		Reason:      reason,
		ChildPID:    raw.ChildPID,
		Received:    received,
	}, nil
}

// safeRequestID keeps the id usable as a URL path segment and as a map key.
// nono sends a UUID for CONNECT requests, but the receiver must not assume a
// particular alphabet.
func safeRequestID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '-', r == '_', r == '.', r == ':':
		default:
			return false
		}
	}
	return true
}

// DecisionBody is the exact response body for an unsigned webhook decision.
func DecisionBody(d Decision, reason string) []byte {
	out := struct {
		Decision Decision `json:"decision"`
		Reason   string   `json:"reason,omitempty"`
	}{Decision: d, Reason: reason}
	b, _ := json.Marshal(out)
	return b
}

/* ── manager ───────────────────────────────────────────── */

const defaultRecentTTL = 5 * time.Minute

type entry struct {
	req Request
	ch  chan Decision
}

type recent struct {
	decision Decision
	at       time.Time
}

// Manager holds pending host approvals. It is safe for concurrent use by the
// webhook handlers and the UI.
type Manager struct {
	mu      sync.Mutex
	pending map[string]*entry
	recent  map[string]recent
	now     func() time.Time

	recentTTL time.Duration
}

// New returns an empty manager.
func New() *Manager {
	return &Manager{
		pending:   make(map[string]*entry),
		recent:    make(map[string]recent),
		now:       time.Now,
		recentTTL: defaultRecentTTL,
	}
}

// Ticket is a waiter's handle to one approval. Decided is set when an earlier
// identical request (or a retry) was already answered and no wait is needed.
type Ticket struct {
	Request Request
	ID      string
	// Fresh is true only for the Submit that created the pending entry. A
	// retry or a duplicate does not emit another "requested" audit event.
	Fresh   bool
	Decided *Decision
	ch      <-chan Decision
}

// Submit registers a request and returns its ticket. A repeated request_id
// joins the pending entry; a request_id answered recently returns that answer
// immediately, so a retry cannot flip a decision.
func (m *Manager) Submit(req Request) Ticket {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked()

	if e, ok := m.pending[req.RequestID]; ok {
		return Ticket{Request: e.req, ID: req.RequestID, ch: e.ch}
	}
	if r, ok := m.recent[req.RequestID]; ok {
		d := r.decision
		return Ticket{Request: req, ID: req.RequestID, Decided: &d}
	}
	ch := make(chan Decision, 1)
	m.pending[req.RequestID] = &entry{req: req, ch: ch}
	return Ticket{Request: req, ID: req.RequestID, Fresh: true, ch: ch}
}

// Wait blocks until the ticket is decided, hold elapses, or ctx is cancelled.
// Expiry and cancellation both become a timeout decision, matching nono's
// fail-closed contract.
func (m *Manager) Wait(ctx context.Context, t Ticket, hold time.Duration) Decision {
	if t.Decided != nil {
		return *t.Decided
	}
	if t.ch == nil {
		return Denied
	}
	if hold <= 0 {
		hold = time.Second
	}
	timer := time.NewTimer(hold)
	defer timer.Stop()

	select {
	case d := <-t.ch:
		return d
	case <-timer.C:
		if m.finish(t.ID, Timeout) {
			return Timeout
		}
		// A human decided at the same instant the timer fired. Take that
		// answer if it is already buffered; otherwise the deadline wins.
		select {
		case d := <-t.ch:
			return d
		default:
			return Timeout
		}
	case <-ctx.Done():
		m.finish(t.ID, Timeout)
		return Timeout
	}
}

// Decide answers a pending request. It returns the request that was decided
// and false when the id is unknown or already answered.
func (m *Manager) Decide(id string, d Decision) (Request, bool) {
	if !d.Valid() || d == Timeout {
		return Request{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.pending[id]
	if !ok {
		return Request{}, false
	}
	delete(m.pending, id)
	m.recent[id] = recent{decision: d, at: m.now()}
	select {
	case e.ch <- d:
	default:
	}
	return e.req, true
}

// Pending returns the live requests, oldest first.
func (m *Manager) Pending() []Request {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked()
	out := make([]Request, 0, len(m.pending))
	for _, e := range m.pending {
		out = append(out, e.req)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Received.Equal(out[j].Received) {
			return out[i].RequestID < out[j].RequestID
		}
		return out[i].Received.Before(out[j].Received)
	})
	return out
}

// Count returns the number of live approvals.
func (m *Manager) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

// Get returns one live request.
func (m *Manager) Get(id string) (Request, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.pending[id]
	if !ok {
		return Request{}, false
	}
	return e.req, true
}

// CancelAll answers every live approval with timeout. It is used on shutdown
// so nono is not left waiting on a gate that is going away.
func (m *Manager) CancelAll() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, e := range m.pending {
		delete(m.pending, id)
		m.recent[id] = recent{decision: Timeout, at: m.now()}
		select {
		case e.ch <- Timeout:
		default:
		}
		n++
	}
	return n
}

func (m *Manager) finish(id string, d Decision) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.pending[id]
	if !ok {
		return false
	}
	delete(m.pending, id)
	m.recent[id] = recent{decision: d, at: m.now()}
	select {
	case e.ch <- d:
	default:
	}
	return true
}

func (m *Manager) pruneLocked() {
	if m.recentTTL <= 0 {
		return
	}
	cutoff := m.now().Add(-m.recentTTL)
	for id, r := range m.recent {
		if r.at.Before(cutoff) {
			delete(m.recent, id)
		}
	}
}

/* ── timeout budget ────────────────────────────────────── */

const (
	defaultBudget = 60 * time.Second
	maxBudget     = time.Hour
	// holdMargin leaves room for the response to reach nono before its own
	// deadline, so a slow local write is not itself a denial.
	holdMargin = 750 * time.Millisecond
)

// BudgetFromHeader parses nono's X-Nono-Timeout-Secs value. A missing or
// malformed value falls back to 60 seconds; values are clamped to 1 hour.
func BudgetFromHeader(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return defaultBudget
	}
	secs, err := time.ParseDuration(v + "s")
	if err != nil || secs <= 0 {
		return defaultBudget
	}
	if secs > maxBudget {
		return maxBudget
	}
	return secs
}

// Hold returns how long gatehouse should wait before answering timeout. It is
// slightly shorter than nono's budget, and never less than half of it.
func Hold(budget time.Duration) time.Duration {
	if budget <= 0 {
		budget = defaultBudget
	}
	hold := budget - holdMargin
	if hold < budget/2 {
		hold = budget / 2
	}
	return hold
}
