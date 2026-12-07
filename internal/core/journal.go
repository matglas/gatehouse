package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// JournalEntry is one append-only audit record.
//
// Entries written by the v2 ledger carry V, Prev, and Hash. Entries written
// before the ledger existed have V == 0 and no chain fields; they are kept as
// an explicitly unverified prefix and bound by the journal.genesis record.
type JournalEntry struct {
	Seq         int64          `json:"seq"`
	Ts          string         `json:"ts"`
	Type        string         `json:"type"`
	Actor       string         `json:"actor"`
	Subject     string         `json:"subject"`
	Payload     map[string]any `json:"payload"`
	NonoSession string         `json:"nono_session,omitempty"`
	Mode        ExecMode       `json:"mode,omitempty"`
	V           int            `json:"v,omitempty"`
	Prev        string         `json:"prev,omitempty"`
	Hash        string         `json:"hash,omitempty"`
}

const (
	// JournalVersion is the chain format written by this build.
	JournalVersion = 2

	// JournalGenesisType is the first chained record in a journal that had
	// unhashed entries; its payload binds the legacy bytes.
	JournalGenesisType = "journal.genesis"
	// JournalCheckpointType closes a run of entries with a Merkle root over
	// them. Checkpoints are never folded away: they are the durable index.
	JournalCheckpointType = "journal.checkpoint"
	// JournalFoldType records that a checkpointed run was dropped after its
	// retention floor elapsed. It may itself be folded later.
	JournalFoldType = "journal.fold"

	journalHashTag = "gatehouse-journal-v2"
	journalLeafTag = "gatehouse-journal-leaf-v1"
	journalNodeTag = "gatehouse-journal-node-v1"
)

// ZeroHash is the prev value of the first chained entry.
var ZeroHash = strings.Repeat("0", 64)

// JournalPolicy controls checkpointing and folded-entry retention.
type JournalPolicy struct {
	// CheckpointEvery closes a run of this many entries with a checkpoint.
	// Zero disables checkpointing and folding.
	CheckpointEvery int
	// FoldAfter is the minimum age of a checkpointed run's newest event before
	// its entries may be dropped. Never lower than MinJournalFoldAfter unless
	// Dev is set.
	FoldAfter time.Duration
	// Dev relaxes the retention floor. Only the dev serve sets it.
	Dev bool
}

// MinJournalFoldAfter is the retention floor: journal data is never dropped
// sooner than this after it was recorded.
const MinJournalFoldAfter = 48 * time.Hour

// DefaultCheckpointEvery is the checkpoint threshold.
const DefaultCheckpointEvery = 1000

// DefaultJournalPolicy reads GATEHOUSE_JOURNAL_CHECKPOINT_EVERY and
// GATEHOUSE_JOURNAL_FOLD_AFTER, keeping the 48h floor outside dev mode.
func DefaultJournalPolicy() JournalPolicy {
	p := JournalPolicy{CheckpointEvery: DefaultCheckpointEvery, FoldAfter: MinJournalFoldAfter}
	if v := os.Getenv("GATEHOUSE_JOURNAL_CHECKPOINT_EVERY"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			p.CheckpointEvery = n
		}
	}
	if v := os.Getenv("GATEHOUSE_JOURNAL_FOLD_AFTER"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			p.FoldAfter = d
		}
	}
	p.Dev = devFlag()
	if p.FoldAfter < MinJournalFoldAfter && !p.Dev {
		p.FoldAfter = MinJournalFoldAfter
	}
	return p
}

func devFlag() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("GATEHOUSE_DEV"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

var journalMu sync.Mutex

// journalRecord is one parsed line, kept both as typed data and as the exact
// JSON object so fingerprints survive fields a future version may add.
type journalRecord struct {
	Line  string
	Entry JournalEntry
	Map   map[string]any
}

// ReadJournal reads the journal. Blank and unparseable lines are skipped, so a
// crash can tear only the final line. Verification uses a strict reader.
func ReadJournal(file string) []JournalEntry {
	out := make([]JournalEntry, 0)
	for _, line := range readJournalLines(file) {
		var entry JournalEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// AppendJournal appends one fsync'd JSONL line using the default policy.
func AppendJournal(entry JournalEntry, file string) (JournalEntry, error) {
	return AppendJournalWithPolicy(entry, file, DefaultJournalPolicy())
}

// AppendJournalWithPolicy appends one fsync'd JSONL line, assigning the next
// monotonic seq unless entry.Seq is non-zero and a timestamp unless entry.Ts
// is set.
//
// The read-last-then-append critical section is guarded by an atomic lock
// directory so separate processes cannot choose the same seq. journalMu keeps
// goroutines in this process from spinning on the directory.
func AppendJournalWithPolicy(entry JournalEntry, file string, policy JournalPolicy) (JournalEntry, error) {
	journalMu.Lock()
	defer journalMu.Unlock()

	var result JournalEntry
	err := withJournalLock(file, func() error {
		if err := repairTornTail(file); err != nil {
			return err
		}
		st, err := journalStateOf(file)
		if err != nil {
			return err
		}
		if st.legacy {
			genesis := JournalEntry{
				Type:    JournalGenesisType,
				Actor:   "gatehouse",
				Payload: legacyBinding(file, st.lastSeq),
			}
			if _, err := appendChainedLocked(genesis, file, st); err != nil {
				return err
			}
			st.legacy = false
		}
		written, err := appendChainedLocked(entry, file, st)
		if err != nil {
			return err
		}
		result = written
		if err := checkpointIfNeededLocked(file, policy, st); err != nil {
			return err
		}
		return foldCheckpointsLocked(file, policy, st)
	})
	return result, err
}

// FoldJournal applies retention to checkpointed runs without appending an
// event. serve calls it on a ticker; `gatehouse journal fold` calls it by hand.
func FoldJournal(file string, policy JournalPolicy) (int, error) {
	journalMu.Lock()
	defer journalMu.Unlock()

	folded := 0
	err := withJournalLock(file, func() error {
		st, err := journalStateOf(file)
		if err != nil {
			return err
		}
		if st.legacy {
			return nil
		}
		before := countRetained(file)
		if err := foldCheckpointsLocked(file, policy, st); err != nil {
			return err
		}
		folded = before - countRetained(file)
		return nil
	})
	return folded, err
}

func countRetained(file string) int {
	n := 0
	for _, record := range parseJournalRecords(readJournalLines(file)) {
		if record.Entry.Type != JournalCheckpointType && record.Entry.Type != JournalFoldType {
			n++
		}
	}
	return n
}

type journalState struct {
	lastSeq  int64
	lastHash string
	legacy   bool
}

func journalStateOf(file string) (*journalState, error) {
	st := &journalState{lastHash: ZeroHash}
	entries := ReadJournal(file)
	if len(entries) == 0 {
		return st, nil
	}
	last := entries[len(entries)-1]
	st.lastSeq = last.Seq
	if last.V >= JournalVersion && last.Hash != "" {
		st.lastHash = last.Hash
		return st, nil
	}
	st.legacy = true
	return st, nil
}

func appendChainedLocked(entry JournalEntry, file string, st *journalState) (JournalEntry, error) {
	if entry.Seq == 0 {
		entry.Seq = st.lastSeq + 1
	} else if entry.Seq != st.lastSeq+1 {
		return entry, &Invalid{Msg: "journal seq " + strconv.FormatInt(entry.Seq, 10) + " does not follow " + strconv.FormatInt(st.lastSeq, 10)}
	}
	if entry.Ts == "" {
		entry.Ts = isoTimestamp(time.Now())
	}
	if entry.Payload == nil {
		entry.Payload = map[string]any{}
	}
	entry.V = JournalVersion
	entry.Prev = st.lastHash
	hash, err := journalEntryHash(entry)
	if err != nil {
		return entry, err
	}
	entry.Hash = hash

	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return entry, err
	}
	line, err := marshalJSON(entry)
	if err != nil {
		return entry, err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return entry, err
	}
	if _, err := f.Write(line); err != nil {
		f.Close()
		return entry, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return entry, err
	}
	if err := f.Close(); err != nil {
		return entry, err
	}

	st.lastSeq = entry.Seq
	st.lastHash = entry.Hash
	return entry, writeJournalHead(file, entry)
}

// checkpointIfNeededLocked closes the run of entries since the last checkpoint
// once it reaches the threshold. The checkpoint is a normal chained entry, so
// it both indexes the run and stays anchored to everything after it.
func checkpointIfNeededLocked(file string, policy JournalPolicy, st *journalState) error {
	if policy.CheckpointEvery <= 0 {
		return nil
	}
	records := parseJournalRecords(readJournalLines(file))
	start := 0
	for i, record := range records {
		if record.Entry.Type == JournalCheckpointType {
			start = i + 1
		}
	}
	run := records[start:]
	if len(run) < policy.CheckpointEvery {
		return nil
	}
	fingerprints := journalFingerprints(run)
	segment := 1
	for _, record := range records {
		if record.Entry.Type == JournalCheckpointType {
			segment++
		}
	}
	_, err := appendChainedLocked(JournalEntry{
		Type:  JournalCheckpointType,
		Actor: "gatehouse",
		Payload: map[string]any{
			"segment":  segment,
			"from_seq": run[0].Entry.Seq,
			"to_seq":   run[len(run)-1].Entry.Seq,
			"count":    len(run),
			"root":     merkleRoot(fingerprints),
			"spine":    journalSpine(run),
		},
	}, file, st)
	return err
}

// foldCheckpointsLocked drops the entries of each checkpointed run whose newest
// event is older than the retention floor. It keeps the checkpoint itself, its
// Merkle root, and an inclusion proof for every decision and execution.
func foldCheckpointsLocked(file string, policy JournalPolicy, st *journalState) error {
	if policy.FoldAfter <= 0 || policy.CheckpointEvery <= 0 {
		return nil
	}
	records := parseJournalRecords(readJournalLines(file))
	if len(records) == 0 {
		return nil
	}
	present := make(map[int64]bool, len(records))
	foldRecorded := make(map[int64]bool)
	for _, record := range records {
		present[record.Entry.Seq] = true
		if record.Entry.Type == JournalFoldType {
			if seq, ok := payloadInt64(record.Entry.Payload, "checkpoint_seq"); ok {
				foldRecorded[seq] = true
			}
		}
	}

	removed := make(map[int64]bool)
	for _, record := range records {
		entry := record.Entry
		if entry.Type != JournalCheckpointType {
			continue
		}
		from, okFrom := payloadInt64(entry.Payload, "from_seq")
		to, okTo := payloadInt64(entry.Payload, "to_seq")
		if !okFrom || !okTo || to < from {
			continue
		}
		// A crash can leave a fold record without the rewrite. Finish the job
		// without writing a second record, and make sure the proofs the fold
		// record implies exist before the entries go away.
		if foldRecorded[entry.Seq] {
			if rangePresent(present, from, to) {
				if err := writeRangeProofs(filepath.Dir(file), entry, records, from, to); err != nil {
					return err
				}
				for seq := from; seq <= to; seq++ {
					removed[seq] = true
				}
			}
			continue
		}
		if !rangePresent(present, from, to) {
			continue
		}
		if !rangeEligible(records, from, to, policy, time.Now()) {
			continue
		}
		if err := writeRangeProofs(filepath.Dir(file), entry, records, from, to); err != nil {
			return err
		}
		payload := map[string]any{
			"from_seq":        from,
			"to_seq":          to,
			"count":           int(to - from + 1),
			"checkpoint_seq":  entry.Seq,
			"checkpoint_hash": entry.Hash,
			"root":            entry.Payload["root"],
		}
		if segment, ok := payloadInt(entry.Payload, "segment"); ok {
			payload["segment"] = segment
		}
		if _, err := appendChainedLocked(JournalEntry{
			Type:    JournalFoldType,
			Actor:   "gatehouse",
			Payload: payload,
		}, file, st); err != nil {
			return err
		}
		for seq := from; seq <= to; seq++ {
			removed[seq] = true
		}
	}
	if len(removed) == 0 {
		return nil
	}

	// Rewrite the file keeping every record whose seq was not dropped. New
	// fold records were appended above, so re-read rather than reuse records.
	kept := make([]string, 0)
	for _, record := range parseJournalRecords(readJournalLines(file)) {
		if removed[record.Entry.Seq] {
			continue
		}
		kept = append(kept, record.Line)
	}
	body := []byte{}
	if len(kept) > 0 {
		body = []byte(strings.Join(kept, "\n") + "\n")
	}
	return writeFileAtomic(file, body)
}

func rangePresent(present map[int64]bool, from, to int64) bool {
	for seq := from; seq <= to; seq++ {
		if !present[seq] {
			return false
		}
	}
	return true
}

func rangeEligible(records []journalRecord, from, to int64, policy JournalPolicy, now time.Time) bool {
	foldAfter := policy.FoldAfter
	if foldAfter < MinJournalFoldAfter && !policy.Dev {
		foldAfter = MinJournalFoldAfter
	}
	var newest time.Time
	for _, record := range records {
		seq := record.Entry.Seq
		if seq < from || seq > to {
			continue
		}
		if record.Entry.Type == JournalCheckpointType || record.Entry.Type == JournalGenesisType {
			continue
		}
		t, ok := parseJournalTime(record.Entry.Ts)
		if !ok {
			continue
		}
		if t.After(newest) {
			newest = t
		}
	}
	if newest.IsZero() {
		return true
	}
	return now.Sub(newest) >= foldAfter
}

func parseJournalTime(value string) (time.Time, bool) {
	if t, err := time.Parse("2006-01-02T15:04:05.000Z", value); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func writeRangeProofs(dir string, checkpoint JournalEntry, records []journalRecord, from, to int64) error {
	file := filepath.Join(dir, "journal.proofs.jsonl")
	existing := make(map[int64]bool)
	for _, line := range readJournalLines(file) {
		var proof JournalProof
		if json.Unmarshal([]byte(line), &proof) == nil {
			existing[proof.Seq] = true
		}
	}
	run := make([]journalRecord, 0, to-from+1)
	for _, record := range records {
		if record.Entry.Seq >= from && record.Entry.Seq <= to {
			run = append(run, record)
		}
	}
	if len(run) == 0 {
		return nil
	}
	fingerprints := journalFingerprints(run)
	root := merkleRoot(fingerprints)
	if want, _ := checkpoint.Payload["root"].(string); want != "" && want != root {
		return &Invalid{Msg: "journal checkpoint root does not match its entries"}
	}
	segment, _ := payloadInt(checkpoint.Payload, "segment")
	var body []byte
	for i, record := range run {
		if !proofWorthy(record.Entry.Type) || existing[record.Entry.Seq] {
			continue
		}
		line, err := marshalJSON(JournalProof{
			Seq:     record.Entry.Seq,
			Segment: segment,
			Count:   len(run),
			Index:   i,
			Root:    root,
			Leaf:    fingerprints[i],
			Prev:    record.Entry.Prev,
			Ts:      record.Entry.Ts,
			Type:    record.Entry.Type,
			Proof:   merkleProof(fingerprints, i),
		})
		if err != nil {
			return err
		}
		body = append(body, line...)
		body = append(body, '\n')
	}
	if len(body) == 0 {
		return nil
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func proofWorthy(eventType string) bool {
	return strings.HasPrefix(eventType, "decision.") || strings.HasPrefix(eventType, "execution.")
}

func journalSpine(records []journalRecord) map[string]any {
	spine := map[string]any{"by_type": map[string]int{}, "by_actor": map[string]int{}}
	byType := spine["by_type"].(map[string]int)
	byActor := spine["by_actor"].(map[string]int)
	for _, record := range records {
		entry := record.Entry
		if entry.Type == JournalCheckpointType || entry.Type == JournalGenesisType {
			continue
		}
		if spine["first_ts"] == nil {
			spine["first_ts"] = entry.Ts
		}
		spine["last_ts"] = entry.Ts
		byType[entry.Type]++
		byActor[entry.Actor]++
	}
	return spine
}

func legacyBinding(file string, lastSeq int64) map[string]any {
	count, digest := legacyDigest(journalRawLines(file))
	return map[string]any{
		"version":         JournalVersion,
		"legacy_entries":  count,
		"legacy_sha256":   digest,
		"last_legacy_seq": lastSeq,
	}
}

func legacyDigest(lines []string) (int, string) {
	h := sha256.New()
	n := 0
	for _, line := range lines {
		var entry JournalEntry
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue
		}
		if entry.V != 0 {
			continue
		}
		n++
		h.Write([]byte(line))
		h.Write([]byte("\n"))
	}
	return n, hex.EncodeToString(h.Sum(nil))
}

func journalEntryHash(entry JournalEntry) (string, error) {
	raw, err := journalEntryMap(entry)
	if err != nil {
		return "", err
	}
	return hashJournalMap(raw), nil
}

func journalEntryMap(entry JournalEntry) (map[string]any, error) {
	encoded, err := marshalJSON(entry)
	if err != nil {
		return nil, err
	}
	return decodeJournalMap(encoded)
}

func hashJournalMap(m map[string]any) string {
	filtered := make(map[string]any, len(m))
	for key, value := range m {
		if key != "hash" {
			filtered[key] = value
		}
	}
	return Sha256Bytes([]byte(journalHashTag + "\n" + Canonical(filtered)))
}

func journalFingerprint(m map[string]any) string {
	return Sha256Bytes([]byte(journalLeafTag + "\n" + Canonical(m)))
}

func journalFingerprints(records []journalRecord) []string {
	out := make([]string, 0, len(records))
	for _, record := range records {
		out = append(out, journalFingerprint(record.Map))
	}
	return out
}

func payloadInt(payload map[string]any, key string) (int, bool) {
	n, ok := payloadInt64(payload, key)
	return int(n), ok
}

func payloadInt64(payload map[string]any, key string) (int64, bool) {
	v, ok := payload[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case float64:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

// readJournalLines returns the non-blank lines of one file.
func readJournalLines(file string) []string {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	return splitJournalLines(string(raw))
}

func journalRawLines(file string) []string {
	return readJournalLines(file)
}

// repairTornTail removes a partially written final line before an append. A
// crash can leave a line without its trailing newline; if the next append went
// after it, those bytes would no longer be the final line and verification
// would flag them forever. A parseable final line without a newline is
// completed instead of dropped.
func repairTornTail(file string) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if len(raw) == 0 || raw[len(raw)-1] == '\n' {
		return nil
	}
	cut := bytes.LastIndexByte(raw, '\n') + 1
	var entry JournalEntry
	if json.Unmarshal(raw[cut:], &entry) == nil {
		return appendJournalNewline(file)
	}
	return os.Truncate(file, int64(cut))
}

func appendJournalNewline(file string) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write([]byte("\n")); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func splitJournalLines(body string) []string {
	out := make([]string, 0)
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}

func writeJournalHead(file string, entry JournalEntry) error {
	return writeJSONAtomic(headPath(file), JournalHead{
		Seq:     entry.Seq,
		Hash:    entry.Hash,
		Ts:      entry.Ts,
		Updated: isoTimestamp(time.Now()),
	})
}

func headPath(file string) string {
	return filepath.Join(filepath.Dir(file), "journal.head.json")
}

// withJournalLock serializes the read-last-then-append section across
// processes with an atomic lock directory.
func withJournalLock(file string, fn func() error) error {
	lock := file + ".lock"
	deadline := time.Now().Add(20 * time.Second)
	for {
		err := os.Mkdir(lock, 0o700)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return err
		}
		// A crashed writer leaves a stale lock. Reclaim it after 60s; a live
		// writer's critical section is bounded but can include a fold rewrite.
		if info, statErr := os.Stat(lock); statErr == nil && time.Since(info.ModTime()) > 60*time.Second {
			_ = os.Remove(lock)
		}
		if time.Now().After(deadline) {
			return &Invalid{Msg: "journal is locked by another writer"}
		}
		time.Sleep(5 * time.Millisecond)
	}
	defer func() { _ = os.Remove(lock) }()
	return fn()
}

// isoTimestamp formats like JavaScript's Date#toISOString (milliseconds).
func isoTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}
