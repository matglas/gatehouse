package executor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

// leaseGrace is how long an unparseable lease gets the benefit of the doubt.
// Claim writes the file immediately after O_EXCL creation, so a concurrent
// reader can catch it mid-write.
const leaseGrace = 30 * time.Second

type leaseFile struct {
	PID     int    `json:"pid"`
	At      int64  `json:"at"`
	Request string `json:"request"`
}

// Recover clears stale leases and marks requests left `running` by a dead
// executor as indeterminate, which is never retried. A live pid leaves both
// the lease and the request alone. A fresh unparseable lease whose nonce maps
// to a request is treated as active.
func Recover(store *core.Store) {
	paths := store.Paths()
	entries, err := os.ReadDir(paths.Leases)
	if err != nil {
		entries = nil
	}

	active := make(map[string]bool)
	for _, entry := range entries {
		file := filepath.Join(paths.Leases, entry.Name())
		raw, readErr := os.ReadFile(file)
		if readErr != nil {
			continue
		}

		var lease leaseFile
		if json.Unmarshal(raw, &lease) != nil {
			info, statErr := os.Stat(file)
			if statErr == nil && time.Since(info.ModTime()) <= leaseGrace {
				nonce := strings.TrimSuffix(entry.Name(), ".json")
				if id := requestForLeaseNonce(store, nonce); id != "" {
					active[id] = true
				}
				continue
			}
			_ = os.Remove(file)
			continue
		}

		if lease.Request == "" {
			_ = os.Remove(file)
			continue
		}
		if pidAlive(lease.PID) {
			active[lease.Request] = true
			continue
		}

		// The owner is gone. Remove the stale lease so it cannot mask recovery.
		_ = os.Remove(file)
	}

	for _, record := range store.AllRequests() {
		status := store.Status(record.ID)
		if status == nil {
			continue
		}
		if status.State == core.StateRunning && !active[record.ID] {
			status.State = core.StateIndeterminate
			status.Updated = nowMs()
			status.Error = "executor disappeared mid-step; not retried automatically"
			_ = store.SaveStatus(*status)
			_, _ = store.Journal(core.JournalEntry{
				Type:    "execution.indeterminate",
				Actor:   "executor",
				Subject: record.ID,
				Payload: map[string]any{"reason": status.Error},
			})
		}
	}
}

func requestForLeaseNonce(store *core.Store, nonce string) string {
	for _, record := range store.AllRequests() {
		for _, decision := range store.Decisions(record.ID) {
			if decision.Nonce == nonce {
				return record.ID
			}
		}
	}
	return ""
}
