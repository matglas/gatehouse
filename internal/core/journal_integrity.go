package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// JournalHead is the anchor written after every chained append. It records the
// newest seq and hash so a truncated or rolled-back journal is visible.
type JournalHead struct {
	Seq     int64  `json:"seq"`
	Hash    string `json:"hash"`
	Ts      string `json:"ts"`
	Updated string `json:"updated"`

	// Append-path metadata. It is not part of the hash anchor; it lets an
	// append know the checkpoint counters without scanning the whole journal.
	MetaVersion           int   `json:"meta_version,omitempty"`
	JournalSize           int64 `json:"journal_size,omitempty"`
	SinceCheckpoint       int   `json:"since_checkpoint,omitempty"`
	Checkpoints           int   `json:"checkpoints,omitempty"`
	HasFoldCandidate      bool  `json:"has_fold_candidate,omitempty"`
	OldestFoldCandidateMs int64 `json:"oldest_fold_candidate_ms,omitempty"`
}

// MerkleStep is one sibling on the path from a leaf to the run root.
type MerkleStep struct {
	Side string `json:"side"` // "left" or "right"
	Hash string `json:"hash"`
}

// JournalProof keeps a decision or execution entry provable after its entries
// have been folded away.
type JournalProof struct {
	Seq     int64        `json:"seq"`
	Segment int          `json:"segment"`
	Count   int          `json:"count"`
	Index   int          `json:"index"`
	Root    string       `json:"root"`
	Leaf    string       `json:"leaf"`
	Prev    string       `json:"prev,omitempty"`
	Ts      string       `json:"ts"`
	Type    string       `json:"type"`
	Proof   []MerkleStep `json:"proof"`
}

// FoldedSegment is one checkpointed run whose entries are no longer on disk.
type FoldedSegment struct {
	Segment int    `json:"segment"`
	FromSeq int64  `json:"from_seq"`
	ToSeq   int64  `json:"to_seq"`
	Count   int    `json:"count"`
	Root    string `json:"root"`
}

// VerifyOptions tunes VerifyJournal.
type VerifyOptions struct {
	// Deep also checks folded-run inclusion proofs.
	Deep bool
	// Policy supplies the retention floor for gap checks.
	Policy JournalPolicy
}

// VerifyReport is the result of `gatehouse journal verify`.
type VerifyReport struct {
	OK          bool            `json:"ok"`
	Path        string          `json:"path"`
	Entries     int             `json:"entries"`
	Legacy      int             `json:"legacy_entries"`
	Chained     int             `json:"chained_entries"`
	FirstSeq    int64           `json:"first_seq"`
	LastSeq     int64           `json:"last_seq"`
	Checkpoints int             `json:"checkpoints"`
	Folds       int             `json:"fold_records"`
	Folded      []FoldedSegment `json:"folded,omitempty"`
	Head        *JournalHead    `json:"head,omitempty"`
	HeadChecked bool            `json:"head_checked"`
	Proofs      int             `json:"proofs,omitempty"`
	Decisions   int             `json:"decision_anchors,omitempty"`
	Warnings    []string        `json:"warnings,omitempty"`
	Problems    []string        `json:"problems,omitempty"`
}

func (r *VerifyReport) problem(format string, args ...any) {
	r.Problems = append(r.Problems, fmt.Sprintf(format, args...))
}

func (r *VerifyReport) warn(format string, args ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

type checkpointRun struct {
	Entry   JournalEntry
	From    int64
	To      int64
	Root    string
	Segment int
}

// VerifyJournal checks the hash chain, checkpoint roots, fold coverage, the
// head anchor, and (with Deep) folded-run proofs.
//
// Legacy entries written before the chain was introduced are reported as an
// unverified prefix, not as a failure. A torn final line is a crash artifact
// and only produces a warning.
func VerifyJournal(file string, opts VerifyOptions) VerifyReport {
	report := VerifyReport{
		OK:       true,
		Path:     file,
		Problems: []string{},
		Warnings: []string{},
	}
	policy := opts.Policy
	if policy.CheckpointEvery == 0 || policy.FoldAfter == 0 {
		policy = DefaultJournalPolicy()
	}
	floor := policy.FoldAfter
	if floor < MinJournalFoldAfter && !policy.Dev {
		floor = MinJournalFoldAfter
	}

	raw, err := os.ReadFile(file)
	if err != nil && !os.IsNotExist(err) {
		report.problem("read journal: %v", err)
		report.OK = false
		return report
	}
	lines := splitJournalLines(string(raw))

	seen := make(map[int64]bool)
	entriesBySeq := make(map[int64]JournalEntry)
	fingerprints := make(map[int64]string)
	retained := make([]int64, 0, len(lines))
	checkpoints := make([]checkpointRun, 0)
	foldRecorded := make(map[int64]bool)
	rootKnown := make(map[string]checkpointRun)

	prevSeq := int64(0)
	runningHash := ZeroHash
	sawChained := false
	legacyHash := sha256.New()
	legacyCount := 0
	genesisChecked := false
	pending := make([]journalRecord, 0)
	coveredSoFar := make([]seqRange, 0)

	// Parse and check the chain first so coverage lookups are complete before
	// gaps are judged.
	for i, line := range lines {
		rawMap, mapErr := decodeJournalMap([]byte(line))
		var entry JournalEntry
		entryErr := json.Unmarshal([]byte(line), &entry)
		if mapErr != nil || entryErr != nil {
			if i == len(lines)-1 {
				report.warn("torn final line")
			} else {
				report.problem("unparseable line %d", i+1)
			}
			continue
		}
		if seen[entry.Seq] {
			report.problem("duplicate seq %d", entry.Seq)
			continue
		}
		seen[entry.Seq] = true
		entriesBySeq[entry.Seq] = entry
		retained = append(retained, entry.Seq)
		fingerprints[entry.Seq] = journalFingerprint(rawMap)
		report.Entries++
		if entry.Seq > report.LastSeq {
			report.LastSeq = entry.Seq
		}

		if entry.V == 0 {
			if sawChained {
				report.problem("seq %d is unhashed but follows chained entries", entry.Seq)
			}
			report.Legacy++
			legacyCount++
			legacyHash.Write([]byte(line))
			legacyHash.Write([]byte("\n"))
		} else {
			if entry.V != JournalVersion {
				report.problem("seq %d has unknown version %d", entry.Seq, entry.V)
			}
			report.Chained++
			if entry.Hash == "" {
				report.problem("seq %d has no hash", entry.Seq)
			}
			// A gap is legitimate only when a checkpoint declares the missing
			// run, i.e. it was folded after the retention floor. A checkpoint
			// also explains the gap immediately before itself.
			gap := false
			if entry.Seq > prevSeq+1 {
				gap = rangeCovered(coveredSoFar, prevSeq+1, entry.Seq-1)
				if !gap && entry.Type == JournalCheckpointType {
					if from, ok := payloadInt64(entry.Payload, "from_seq"); ok {
						if to, okTo := payloadInt64(entry.Payload, "to_seq"); okTo {
							gap = from <= prevSeq+1 && to >= entry.Seq-1
						}
					}
				}
			}
			if entry.Seq != prevSeq+1 && !gap {
				report.problem("seq %d does not follow %d", entry.Seq, prevSeq)
			}
			if entry.Prev != runningHash && !gap {
				report.problem("seq %d prev does not match the previous hash", entry.Seq)
			}
			if computed := hashJournalMap(rawMap); computed != entry.Hash {
				report.problem("seq %d hash mismatch", entry.Seq)
			}
			if legacyCount > 0 && !genesisChecked {
				if entry.Type != JournalGenesisType {
					report.problem("legacy entries are not bound by a journal.genesis record")
				} else {
					digest := hex.EncodeToString(legacyHash.Sum(nil))
					got, _ := entry.Payload["legacy_sha256"].(string)
					if got != digest {
						report.problem("journal.genesis legacy hash does not match the legacy entries")
					}
					if n, ok := payloadInt(entry.Payload, "legacy_entries"); !ok || n != legacyCount {
						report.problem("journal.genesis legacy entry count does not match (%v, want %d)", entry.Payload["legacy_entries"], legacyCount)
					}
				}
				genesisChecked = true
			}
			sawChained = true
			runningHash = entry.Hash
		}
		prevSeq = entry.Seq

		switch entry.Type {
		case JournalCheckpointType:
			report.Checkpoints++
			from, okFrom := payloadInt64(entry.Payload, "from_seq")
			to, okTo := payloadInt64(entry.Payload, "to_seq")
			root, _ := entry.Payload["root"].(string)
			segment, _ := payloadInt(entry.Payload, "segment")
			if !okFrom || !okTo || to < from || root == "" {
				report.problem("seq %d is an incomplete journal.checkpoint record", entry.Seq)
				continue
			}
			run := checkpointRun{Entry: entry, From: from, To: to, Root: root, Segment: segment}
			checkpoints = append(checkpoints, run)
			rootKnown[root] = run
			coveredSoFar = append(coveredSoFar, seqRange{from: from, to: to})
			verifyCheckpointRoot(&report, entry, pending, fingerprints)
			pending = pending[:0]
		case JournalFoldType:
			report.Folds++
			if checkpointSeq, ok := payloadInt64(entry.Payload, "checkpoint_seq"); ok {
				foldRecorded[checkpointSeq] = true
			} else {
				report.problem("seq %d is an incomplete journal.fold record", entry.Seq)
			}
			// A fold record is part of the run that a later checkpoint seals, so
			// it must be included when that checkpoint's root is recomputed.
			pending = append(pending, journalRecord{Line: line, Entry: entry, Map: rawMap})
		default:
			pending = append(pending, journalRecord{Line: line, Entry: entry, Map: rawMap})
		}
	}

	covered := make([]seqRange, 0, len(checkpoints))
	for _, run := range checkpoints {
		covered = append(covered, seqRange{from: run.From, to: run.To})
	}
	covered = mergeRanges(covered)

	// Gaps between retained seqs must be explained by a checkpoint run.
	first := int64(0)
	if len(retained) > 0 {
		first = retained[0]
	}
	for _, run := range checkpoints {
		if first == 0 || run.From < first {
			first = run.From
		}
	}
	if first > 0 {
		unexplained := 0
		if len(retained) == 0 {
			report.problem("journal has checkpoints but no entries")
		}
		if len(retained) > 0 {
			if first < retained[0] {
				for _, gap := range uncovered(seqRange{from: first, to: retained[0] - 1}, covered) {
					unexplained += int(gap.to - gap.from + 1)
					report.problem("%d missing seq(s) before seq %d are not covered by a checkpoint", gap.to-gap.from+1, retained[0])
				}
			}
			for i := 0; i+1 < len(retained); i++ {
				a, b := retained[i]+1, retained[i+1]-1
				if a > b {
					continue
				}
				for _, gap := range uncovered(seqRange{from: a, to: b}, covered) {
					unexplained += int(gap.to - gap.from + 1)
					if unexplained <= 20 {
						report.problem("seq %d..%d are missing and not covered by a checkpoint", gap.from, gap.to)
					}
				}
			}
		}
		if unexplained > 20 {
			report.problem("... %d more missing seq(s)", unexplained-20)
		}
	}
	report.FirstSeq = first

	// A checkpoint whose entries are gone is a fold. It is only plausible when
	// a fold record names it or the run is older than the retention floor.
	for _, run := range checkpoints {
		if seen[run.From] {
			continue
		}
		report.Folded = append(report.Folded, FoldedSegment{
			Segment: run.Segment,
			FromSeq: run.From,
			ToSeq:   run.To,
			Count:   int(run.To - run.From + 1),
			Root:    run.Root,
		})
		if foldRecorded[run.Entry.Seq] {
			continue
		}
		if !runOldEnough(run, floor) {
			report.problem("seq %d..%d are missing but have no fold record and are younger than the retention floor", run.From, run.To)
		}
	}

	// The chain check above is deliberately per-entry; a folded run legitimately
	// breaks prev continuity at the checkpoint that explains the gap.

	if head, ok := readJournalHead(file); ok {
		report.Head = &head
		report.HeadChecked = true
		if head.Seq <= 0 || head.Hash == "" {
			report.problem("journal head is empty")
		}
		if head.Seq > report.LastSeq {
			if !coveredByRange(covered, head.Seq) {
				report.problem("journal is truncated: head records seq %d but the last entry is %d", head.Seq, report.LastSeq)
			}
		} else if head.Seq < report.LastSeq {
			report.warn("journal has entries past the anchored head (seq %d..%d)", head.Seq+1, report.LastSeq)
		}
		if entry, ok := entriesBySeq[head.Seq]; ok {
			if entry.Hash != head.Hash {
				report.problem("journal head hash does not match seq %d", head.Seq)
			}
		} else if !coveredByRange(covered, head.Seq) {
			report.problem("journal head points at missing seq %d", head.Seq)
		}
	} else if report.Entries > 0 {
		report.warn("no journal head anchor present")
	}

	if opts.Deep {
		proofs := verifyJournalProofs(&report, file, fingerprints, seen, rootKnown)
		verifyDecisionAnchors(&report, file, entriesBySeq, proofs)
	}

	if len(report.Problems) > 0 {
		report.OK = false
	}
	return report
}

// VerifyJournalAppended incrementally verifies the bytes appended after
// oldSize, reusing a previous shallow report whose head anchored the last seq.
// It refuses (ok=false) when the journal was rewritten, shrunk, or contains a
// checkpoint/fold record so the caller can fall back to VerifyJournal.
func VerifyJournalAppended(prev VerifyReport, file string, oldSize int64, opts VerifyOptions) (VerifyReport, int64, bool) {
	if !prev.OK || oldSize <= 0 || prev.Head == nil ||
		prev.Head.Seq != prev.LastSeq || prev.Head.Hash == "" {
		return VerifyReport{}, 0, false
	}
	f, err := os.Open(file)
	if err != nil {
		return VerifyReport{}, 0, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() <= oldSize {
		return VerifyReport{}, 0, false
	}
	size := info.Size()
	var one [1]byte
	if _, err := f.ReadAt(one[:], oldSize-1); err != nil || one[0] != '\n' {
		return VerifyReport{}, 0, false
	}
	buf := make([]byte, size-oldSize)
	if _, err := f.ReadAt(buf, oldSize); err != nil {
		return VerifyReport{}, 0, false
	}
	if len(buf) == 0 || buf[len(buf)-1] != '\n' {
		return VerifyReport{}, 0, false
	}
	after, err := f.Stat()
	if err != nil || after.Size() != size {
		return VerifyReport{}, 0, false
	}
	lines := splitJournalLines(string(buf))
	if len(lines) == 0 {
		return VerifyReport{}, 0, false
	}

	report := prev
	report.Problems = append([]string(nil), prev.Problems...)
	report.Warnings = append([]string(nil), prev.Warnings...)
	report.Folded = append([]FoldedSegment(nil), prev.Folded...)
	if prev.Head != nil {
		h := *prev.Head
		report.Head = &h
	}
	prevSeq := report.LastSeq
	runningHash := prev.Head.Hash
	for _, line := range lines {
		rawMap, mapErr := decodeJournalMap([]byte(line))
		var entry JournalEntry
		entryErr := json.Unmarshal([]byte(line), &entry)
		if mapErr != nil || entryErr != nil {
			return VerifyReport{}, 0, false
		}
		if entry.V != JournalVersion || entry.Hash == "" ||
			entry.Type == JournalCheckpointType || entry.Type == JournalFoldType ||
			entry.Type == JournalGenesisType {
			return VerifyReport{}, 0, false
		}
		if entry.Seq != prevSeq+1 {
			if entry.Seq <= prevSeq {
				report.problem("duplicate seq %d", entry.Seq)
			} else {
				report.problem("seq %d does not follow %d", entry.Seq, prevSeq)
			}
			report.OK = false
			return report, size, true
		}
		if entry.Prev != runningHash {
			report.problem("seq %d prev does not match the previous hash", entry.Seq)
			report.OK = false
			return report, size, true
		}
		if computed := hashJournalMap(rawMap); computed != entry.Hash {
			report.problem("seq %d hash mismatch", entry.Seq)
			report.OK = false
			return report, size, true
		}
		report.Entries++
		report.Chained++
		if report.LastSeq == 0 {
			report.FirstSeq = entry.Seq
		}
		report.LastSeq = entry.Seq
		prevSeq = entry.Seq
		runningHash = entry.Hash
	}

	head, ok := readJournalHead(file)
	if !ok || head.Seq != report.LastSeq || head.Hash != runningHash {
		return VerifyReport{}, 0, false
	}
	if head.Seq <= 0 || head.Hash == "" {
		report.problem("journal head is empty")
	}
	h := head
	report.Head = &h
	report.HeadChecked = true
	report.OK = len(report.Problems) == 0
	_ = opts
	return report, size, true
}

func verifyCheckpointRoot(report *VerifyReport, entry JournalEntry, pending []journalRecord, known map[int64]string) {
	if len(pending) == 0 {
		return
	}
	from, _ := payloadInt64(entry.Payload, "from_seq")
	to, _ := payloadInt64(entry.Payload, "to_seq")
	if pending[0].Entry.Seq != from || pending[len(pending)-1].Entry.Seq != to {
		report.problem("checkpoint at seq %d does not align with the entries before it", entry.Seq)
		return
	}
	fingerprints := make([]string, len(pending))
	for i, record := range pending {
		fingerprints[i] = known[record.Entry.Seq]
	}
	want := merkleRoot(fingerprints)
	got, _ := entry.Payload["root"].(string)
	if got != want {
		report.problem("checkpoint at seq %d: root does not match its entries (%s vs %s)", entry.Seq, got, want)
	}
	if n, ok := payloadInt(entry.Payload, "count"); !ok || n != len(pending) {
		report.problem("checkpoint at seq %d: entry count does not match (%v, want %d)", entry.Seq, entry.Payload["count"], len(pending))
	}
}

func verifyJournalProofs(report *VerifyReport, file string, fingerprints map[int64]string, seen map[int64]bool, roots map[string]checkpointRun) []JournalProof {
	proofFile := filepath.Join(filepath.Dir(file), "journal.proofs.jsonl")
	proofs := make([]JournalProof, 0)
	for _, line := range readJournalLines(proofFile) {
		var proof JournalProof
		if err := json.Unmarshal([]byte(line), &proof); err != nil {
			report.problem("journal.proofs.jsonl: unparseable line")
			continue
		}
		report.Proofs++
		proofs = append(proofs, proof)
		run, ok := roots[proof.Root]
		if !ok {
			report.problem("proof for seq %d references a root with no checkpoint", proof.Seq)
			continue
		}
		if proof.Seq < run.From || proof.Seq > run.To {
			report.problem("proof for seq %d is outside its checkpoint run %d..%d", proof.Seq, run.From, run.To)
		}
		if proof.Index != int(proof.Seq-run.From) {
			report.problem("proof for seq %d has a wrong leaf index", proof.Seq)
		}
		if !VerifyMerkleProof(proof.Leaf, proof.Proof, proof.Root) {
			report.problem("proof for seq %d does not reach its root", proof.Seq)
		}
		if seen[proof.Seq] && fingerprints[proof.Seq] != proof.Leaf {
			report.problem("proof leaf does not match retained seq %d", proof.Seq)
		}
	}
	return proofs
}

// verifyDecisionAnchors cross-checks decision records against the journal head
// they captured at approval time. A rewritten journal then has to rewrite the
// decision files too, and vice versa.
func verifyDecisionAnchors(report *VerifyReport, file string, entries map[int64]JournalEntry, proofs []JournalProof) {
	dir := filepath.Join(filepath.Dir(file), "decisions")
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return
	}
	proofBySeq := make(map[int64]JournalProof, len(proofs))
	for _, proof := range proofs {
		proofBySeq[proof.Seq] = proof
	}
	for _, decisionFile := range files {
		raw, err := os.ReadFile(decisionFile)
		if err != nil {
			continue
		}
		var decision DecisionRecord
		if json.Unmarshal(raw, &decision) != nil || decision.JournalHash == "" {
			continue
		}
		report.Decisions++
		seq := decision.JournalSeq + 1
		if entry, ok := entries[seq]; ok {
			if entry.Prev != decision.JournalHash {
				report.problem("decision %s anchors journal seq %d, whose prev does not match", decision.Nonce, seq)
			}
			if entry.Subject != decision.ID {
				report.problem("decision %s is anchored to the wrong journal subject", decision.Nonce)
			}
			if nonce, _ := entry.Payload["nonce"].(string); nonce != decision.Nonce {
				report.problem("decision %s is anchored to a different journal nonce", decision.Nonce)
			}
			if entry.Type != "decision."+decision.Verb {
				report.problem("decision %s is anchored to a different journal verb", decision.Nonce)
			}
			continue
		}
		proof, ok := proofBySeq[seq]
		if !ok || proof.Prev != decision.JournalHash {
			report.problem("decision %s anchors journal seq %d, which is neither retained nor proven", decision.Nonce, seq)
		}
	}
}

func runOldEnough(run checkpointRun, floor time.Duration) bool {
	spine, ok := run.Entry.Payload["spine"].(map[string]any)
	if !ok {
		return false
	}
	lastTs, _ := spine["last_ts"].(string)
	t, ok := parseJournalTime(lastTs)
	if !ok {
		return false
	}
	return time.Since(t) >= floor
}

func readJournalHead(file string) (JournalHead, bool) {
	raw, err := os.ReadFile(headPath(file))
	if err != nil {
		return JournalHead{}, false
	}
	var head JournalHead
	if err := json.Unmarshal(raw, &head); err != nil {
		return JournalHead{}, false
	}
	return head, true
}

/* ── range helpers ─────────────────────────────────────── */

type seqRange struct {
	from int64
	to   int64
}

func mergeRanges(ranges []seqRange) []seqRange {
	if len(ranges) == 0 {
		return nil
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].from == ranges[j].from {
			return ranges[i].to < ranges[j].to
		}
		return ranges[i].from < ranges[j].from
	})
	out := []seqRange{ranges[0]}
	for _, r := range ranges[1:] {
		last := &out[len(out)-1]
		if r.from <= last.to+1 {
			if r.to > last.to {
				last.to = r.to
			}
			continue
		}
		out = append(out, r)
	}
	return out
}

func coveredByRange(ranges []seqRange, seq int64) bool {
	for _, r := range ranges {
		if seq >= r.from && seq <= r.to {
			return true
		}
	}
	return false
}

func rangeCovered(ranges []seqRange, from, to int64) bool {
	if from > to {
		return true
	}
	for _, r := range ranges {
		if r.from <= from && r.to >= to {
			return true
		}
	}
	return false
}

func uncovered(gap seqRange, covered []seqRange) []seqRange {
	out := []seqRange{}
	cur := gap.from
	for _, r := range covered {
		if r.to < cur {
			continue
		}
		if r.from > gap.to {
			break
		}
		if r.from > cur {
			end := r.from - 1
			if end > gap.to {
				end = gap.to
			}
			out = append(out, seqRange{from: cur, to: end})
		}
		if r.to+1 > cur {
			cur = r.to + 1
		}
		if cur > gap.to {
			break
		}
	}
	if cur <= gap.to {
		out = append(out, seqRange{from: cur, to: gap.to})
	}
	return out
}

/* ── Merkle tree ───────────────────────────────────────── */

// merkleRoot builds a binary Merkle tree over leaf fingerprints, promoting an
// unpaired node to the next level.
func merkleRoot(leaves []string) string {
	return levelsRoot(merkleLevels(leaves))
}

// merkleLevels builds every tree level once so many proofs in one run can share
// the internal nodes instead of rebuilding the tree per leaf.
func merkleLevels(leaves []string) [][]string {
	if len(leaves) == 0 {
		return nil
	}
	level := append([]string(nil), leaves...)
	levels := [][]string{level}
	for len(level) > 1 {
		next := make([]string, 0, (len(level)+1)/2)
		for i := 0; i+1 < len(level); i += 2 {
			next = append(next, merkleNode(level[i], level[i+1]))
		}
		if len(level)%2 == 1 {
			next = append(next, level[len(level)-1])
		}
		level = next
		levels = append(levels, level)
	}
	return levels
}

func levelsRoot(levels [][]string) string {
	if len(levels) == 0 || len(levels[0]) == 0 {
		return ""
	}
	return levels[len(levels)-1][0]
}

func merkleNode(left, right string) string {
	return Sha256Bytes([]byte(journalNodeTag + "\n" + left + "\n" + right))
}

// merkleProof returns the sibling path for one leaf at index.
func merkleProof(leaves []string, index int) []MerkleStep {
	return merkleProofFromLevels(merkleLevels(leaves), index)
}

func merkleProofFromLevels(levels [][]string, index int) []MerkleStep {
	steps := make([]MerkleStep, 0)
	if len(levels) == 0 {
		return steps
	}
	i := index
	for l := 0; l+1 < len(levels); l++ {
		level := levels[l]
		if i%2 == 0 {
			if i+1 < len(level) {
				steps = append(steps, MerkleStep{Side: "right", Hash: level[i+1]})
			}
		} else if i-1 >= 0 && i-1 < len(level) {
			steps = append(steps, MerkleStep{Side: "left", Hash: level[i-1]})
		}
		i /= 2
	}
	return steps
}

// VerifyMerkleProof recomputes the root from a leaf and its sibling path.
func VerifyMerkleProof(leaf string, steps []MerkleStep, root string) bool {
	hash := leaf
	for _, step := range steps {
		switch step.Side {
		case "left":
			hash = merkleNode(step.Hash, hash)
		case "right":
			hash = merkleNode(hash, step.Hash)
		default:
			return false
		}
	}
	return hash == root
}

// VerifyJournalProof checks one stored proof against its root.
func VerifyJournalProof(proof JournalProof) bool {
	return VerifyMerkleProof(proof.Leaf, proof.Proof, proof.Root)
}

/* ── parsing ───────────────────────────────────────────── */

// decodeJournalMap parses one line into a JSON object without losing number
// precision or unknown fields.
func decodeJournalMap(raw []byte) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var out map[string]any
	if err := decoder.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func parseJournalRecords(lines []string) []journalRecord {
	out := make([]journalRecord, 0, len(lines))
	for _, line := range lines {
		rawMap, err := decodeJournalMap([]byte(line))
		if err != nil {
			continue
		}
		var entry JournalEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		out = append(out, journalRecord{Line: line, Entry: entry, Map: rawMap})
	}
	return out
}
