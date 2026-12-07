package ui

import (
	"fmt"

	"github.com/matglas/gatehouse/internal/core"
)

// temperStatus is the top-bar summary of the audit journal's hash chain. It is
// recomputed on every render on purpose: a cached "verified" badge would keep
// saying intact after the file changed underneath it.
type temperStatus struct {
	OK, Armed, Legacy bool
	Entries           int
	Seq               int64
	Head              string
	Checkpoints       int
	Problems          int
	Tone              string // "ok" | "bad" | "idle"
	Label             string // "resistant" | "broken" | "unarmed"
	Detail            string
}

// temperStatus verifies the journal shallowly, the same check /audit shows.
func (s *Server) temperStatus() temperStatus {
	report := core.VerifyJournal(s.store.Paths().Journal, core.VerifyOptions{Policy: core.DefaultJournalPolicy()})
	st := temperStatus{
		OK:          report.OK,
		Armed:       report.Entries > 0 || report.LastSeq > 0,
		Legacy:      report.Legacy > 0,
		Entries:     report.Entries,
		Seq:         report.LastSeq,
		Checkpoints: report.Checkpoints,
		Problems:    len(report.Problems),
	}
	if report.Head != nil && report.Head.Hash != "" {
		st.Head = report.Head.Hash
		if len(st.Head) > 12 {
			st.Head = st.Head[:12]
		}
	}
	switch {
	case !st.OK:
		st.Tone, st.Label = "bad", "broken"
		if st.Problems == 1 {
			st.Detail = "audit hash chain shows 1 problem; open Audit"
		} else if st.Problems > 1 {
			st.Detail = fmt.Sprintf("audit hash chain shows %d problems; open Audit", st.Problems)
		} else {
			st.Detail = "audit hash chain does not verify; open Audit"
		}
	case !st.Armed:
		st.Tone, st.Label = "idle", "unarmed"
		st.Detail = "no audit records yet; the chain starts with the first decision"
	default:
		st.Tone, st.Label = "ok", "resistant"
		st.Detail = fmt.Sprintf("audit hash chain intact · %d records", st.Entries)
		if st.Head != "" {
			st.Detail += " · head " + st.Head
		}
		st.Detail += fmt.Sprintf(" · %d checkpoints", st.Checkpoints)
		if st.Legacy {
			st.Detail += " · legacy prefix"
		}
	}
	return st
}
