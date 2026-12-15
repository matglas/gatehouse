package ui

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

// temperStatus is the top-bar summary of the audit journal's hash chain.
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

// temperCacheEntry caches one shallow verification together with the file
// identity it observed. Every render checks the identity first, so a journal
// or head that changed underneath the cache forces a fresh verification.
type temperCacheEntry struct {
	journal      os.FileInfo
	head         os.FileInfo
	headRaw      string
	verifiedSize int64
	report       core.VerifyReport
	status       temperStatus
}

func sameFileObject(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b)
}

func sameFileIdentity(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func verifiedSizeMatches(verified int64, info os.FileInfo) bool {
	if info == nil {
		return verified == 0
	}
	return verified == info.Size()
}

func (s *Server) journalReport() core.VerifyReport {
	path := s.store.Paths().Journal
	headPath := filepath.Join(filepath.Dir(path), "journal.head.json")
	journalInfo, _ := os.Stat(path)
	headInfo, _ := os.Stat(headPath)
	headRaw, _ := os.ReadFile(headPath)

	s.temperMu.Lock()
	defer s.temperMu.Unlock()
	opts := core.VerifyOptions{Policy: core.DefaultJournalPolicy()}
	if c := s.temperCache; c != nil &&
		sameFileIdentity(c.journal, journalInfo) &&
		verifiedSizeMatches(c.verifiedSize, journalInfo) &&
		sameFileIdentity(c.head, headInfo) &&
		c.headRaw == string(headRaw) {
		return c.report
	}
	if c := s.temperCache; c != nil && journalInfo != nil &&
		sameFileObject(c.journal, journalInfo) &&
		journalInfo.Size() > c.verifiedSize {
		start := time.Now()
		if report, size, ok := core.VerifyJournalAppended(c.report, path, c.verifiedSize, opts); ok {
			core.TraceDuration("journal.verify.append", start)
			s.temperCache = &temperCacheEntry{
				journal:      journalInfo,
				head:         headInfo,
				headRaw:      string(headRaw),
				verifiedSize: size,
				report:       report,
				status:       temperStatusOf(report),
			}
			return report
		}
	}

	start := time.Now()
	report := core.VerifyJournal(path, opts)
	core.TraceDuration("journal.verify", start)
	var verifiedSize int64
	if journalInfo != nil {
		verifiedSize = journalInfo.Size()
	}
	s.temperCache = &temperCacheEntry{
		journal:      journalInfo,
		head:         headInfo,
		headRaw:      string(headRaw),
		verifiedSize: verifiedSize,
		report:       report,
		status:       temperStatusOf(report),
	}
	return report
}

// temperStatus verifies the journal shallowly, the same check /audit shows,
// and caches the result until the journal identity changes.
func (s *Server) temperStatus() temperStatus {
	_ = s.journalReport()
	s.temperMu.Lock()
	defer s.temperMu.Unlock()
	if s.temperCache != nil {
		return s.temperCache.status
	}
	return temperStatusOf(core.VerifyReport{OK: true})
}

func temperStatusOf(report core.VerifyReport) temperStatus {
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
