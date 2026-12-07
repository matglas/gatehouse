package ui

import (
	"sync"
	"time"
)

const (
	// outputWaitWindow is the single window an agent gets for the human to
	// approve retrieval once a request is terminal. It is not renewed by polls.
	outputWaitWindow = 60 * time.Second
	// outputWaitPresence is how long an armed window stays visible without a
	// status poll. The waiting CLI polls every two seconds; if it stops (or is
	// killed), the countdown disappears from the UI instead of nudging a
	// human to approve output nobody is waiting for.
	outputWaitPresence = 10 * time.Second
)

type outputWait struct {
	lastSeen time.Time
	until    time.Time
}

// outputWaits tracks, per request, whether an agent is currently waiting for
// retrieval approval. It is deliberately in-memory: nothing here is a
// decision, a grant, or worth journaling, and a restart just ends the wait.
type outputWaits struct {
	mu      sync.Mutex
	entries map[string]*outputWait
}

func newOutputWaits() *outputWaits {
	return &outputWaits{entries: make(map[string]*outputWait)}
}

// arm starts the window if none is live for id, refreshes presence, and
// returns the window's end in Unix milliseconds. A later call inside the same
// window never extends it.
func (o *outputWaits) arm(id string) int64 {
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()

	e := o.entries[id]
	if e == nil || now.After(e.until) || now.Sub(e.lastSeen) > outputWaitPresence {
		e = &outputWait{until: now.Add(outputWaitWindow)}
		o.entries[id] = e
	}
	e.lastSeen = now
	return e.until.UnixMilli()
}

// touch refreshes presence for an already-armed window. It never arms one.
func (o *outputWaits) touch(id string) (int64, bool) {
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()

	e := o.entries[id]
	if e == nil {
		return 0, false
	}
	if now.After(e.until) || now.Sub(e.lastSeen) > outputWaitPresence {
		delete(o.entries, id)
		return 0, false
	}
	e.lastSeen = now
	return e.until.UnixMilli(), true
}

// window reports a live window without refreshing presence. Rendering a page
// must not keep the countdown alive on its own.
func (o *outputWaits) window(id string) (int64, bool) {
	now := time.Now()
	o.mu.Lock()
	defer o.mu.Unlock()

	e := o.entries[id]
	if e == nil || now.After(e.until) || now.Sub(e.lastSeen) > outputWaitPresence {
		return 0, false
	}
	return e.until.UnixMilli(), true
}
