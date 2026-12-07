// Package admin implements local, human-only maintenance commands. It talks
// directly to the state directory and never to the running UI, so it stays
// usable when the incident state must be removed outside nono.
package admin

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
)

const usage = `gatehouse admin — local state maintenance

  gatehouse admin drop <id>... [--yes]
      Remove requests, statuses, decisions, outputs, leases, and profile
      drafts for the given ids. The journal is not rewritten: its entries stay
      until the retention floor (48h) folds them away. Without --yes it prints
      the plan and changes nothing. Run this outside nono against the real
      state directory.

  gatehouse admin help
      Show this help.`

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Counts records what a drop removed or would remove.
type Counts struct {
	Requests  int `json:"requests"`
	Statuses  int `json:"statuses"`
	Decisions int `json:"decisions"`
	Drafts    int `json:"profileDrafts"`
	Outputs   int `json:"outputs"`
	Leases    int `json:"leases"`
}

// Plan is the set of paths and journal records a drop targets.
type Plan struct {
	IDs       []string
	Files     []string
	Outputs   []string
	Leases    []string
	Counts    Counts
	LiveServe bool
	Warnings  []string
}

// Run dispatches the admin subcommands.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 1
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(stdout, usage)
		return 0
	case "drop":
		return runDrop(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "gatehouse admin: unknown command %s\n", args[0])
		return 1
	}
}

func runDrop(args []string, stdout, stderr io.Writer) int {
	yes := false
	ids := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "--yes", "-y":
			yes = true
		case "--help", "-h":
			fmt.Fprintln(stdout, usage)
			return 0
		default:
			if strings.HasPrefix(a, "-") {
				fmt.Fprintf(stderr, "gatehouse admin drop: unknown flag %s\n", a)
				return 1
			}
			ids = append(ids, a)
		}
	}
	if len(ids) == 0 {
		fmt.Fprintln(stderr, "gatehouse admin drop: at least one request id is required")
		return 1
	}

	result, err := Drop(core.DefaultPaths(), ids, yes, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "gatehouse admin drop: %v\n", err)
		return 1
	}
	if !yes {
		fmt.Fprintln(stdout, "no changes made; re-run with --yes to remove these records")
		_ = result
	}
	return 0
}

// Drop plans and, when yes is true, applies a removal for ids. It is safe to
// call with a temp state root in tests.
func Drop(paths core.Paths, ids []string, yes bool, out io.Writer) (Counts, error) {
	ids, err := normalizeIDs(ids)
	if err != nil {
		return Counts{}, err
	}
	plan, err := buildPlan(paths, ids)
	if err != nil {
		return Counts{}, err
	}
	printPlan(out, plan, yes)
	if !yes {
		return plan.Counts, nil
	}
	if err := applyPlan(paths, plan); err != nil {
		return Counts{}, err
	}
	fmt.Fprintf(out, "removed %d file(s), %d output dir(s), %d lease(s)\n",
		len(plan.Files), len(plan.Outputs), len(plan.Leases))
	fmt.Fprintf(out, "journal entries stay until the 48h retention floor folds them\n")
	return plan.Counts, nil
}

func normalizeIDs(ids []string) ([]string, error) {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if !idPattern.MatchString(id) || strings.Contains(id, "..") {
			return nil, fmt.Errorf("invalid request id %q", raw)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no request ids supplied")
	}
	sort.Strings(out)
	return out, nil
}

func buildPlan(paths core.Paths, ids []string) (*Plan, error) {
	plan := &Plan{IDs: ids}
	idSet := make(map[string]bool, len(ids))
	for _, id := range ids {
		idSet[id] = true
	}

	for _, id := range ids {
		if fileExists(filepath.Join(paths.Requests, id+".json")) {
			plan.Files = append(plan.Files, filepath.Join(paths.Requests, id+".json"))
			plan.Counts.Requests++
		}
		if fileExists(filepath.Join(paths.Status, id+".json")) {
			plan.Files = append(plan.Files, filepath.Join(paths.Status, id+".json"))
			plan.Counts.Statuses++
		}
		if fileExists(filepath.Join(paths.Drafts, id+".json")) {
			plan.Files = append(plan.Files, filepath.Join(paths.Drafts, id+".json"))
			plan.Counts.Drafts++
		}
		decisions, err := filepath.Glob(filepath.Join(paths.Decisions, id+"-*.json"))
		if err != nil {
			return nil, err
		}
		for _, file := range decisions {
			plan.Files = append(plan.Files, file)
			plan.Counts.Decisions++
			var record struct {
				Nonce string `json:"nonce"`
			}
			if raw, readErr := os.ReadFile(file); readErr == nil {
				if json.Unmarshal(raw, &record) == nil && record.Nonce != "" {
					lease := filepath.Join(paths.Leases, record.Nonce+".json")
					if fileExists(lease) {
						plan.Leases = append(plan.Leases, lease)
					}
				}
			}
		}
		output := filepath.Join(paths.Outputs, id)
		if info, statErr := os.Stat(output); statErr == nil && info.IsDir() {
			plan.Outputs = append(plan.Outputs, output)
		}
	}

	// Also catch leases whose decision file was already removed.
	leaseFiles, err := filepath.Glob(filepath.Join(paths.Leases, "*.json"))
	if err != nil {
		return nil, err
	}
	leaseSet := make(map[string]bool, len(plan.Leases))
	for _, file := range plan.Leases {
		leaseSet[file] = true
	}
	for _, file := range leaseFiles {
		if leaseSet[file] {
			continue
		}
		raw, readErr := os.ReadFile(file)
		if readErr != nil {
			continue
		}
		var record struct {
			Request string `json:"request"`
		}
		if json.Unmarshal(raw, &record) == nil && idSet[record.Request] {
			plan.Leases = append(plan.Leases, file)
		}
	}
	sort.Strings(plan.Leases)

	plan.Counts.Leases = len(plan.Leases)
	plan.Counts.Outputs = len(plan.Outputs)

	if conn, dialErr := net.DialTimeout("unix", paths.Socket, 250*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		plan.LiveServe = true
		plan.Warnings = append(plan.Warnings, "a gatehouse serve appears to be listening on the UI socket")
	}
	if len(plan.Leases) > 0 {
		plan.Warnings = append(plan.Warnings, fmt.Sprintf("%d matching lease(s) exist; a request may be executing", len(plan.Leases)))
	}
	return plan, nil
}

func printPlan(out io.Writer, plan *Plan, apply bool) {
	verb := "would remove"
	if apply {
		verb = "removing"
	}
	fmt.Fprintf(out, "admin drop: %s\n", strings.Join(plan.IDs, " "))
	fmt.Fprintf(out, "  requests:       %d\n", plan.Counts.Requests)
	fmt.Fprintf(out, "  statuses:       %d\n", plan.Counts.Statuses)
	fmt.Fprintf(out, "  decisions:      %d\n", plan.Counts.Decisions)
	fmt.Fprintf(out, "  profile drafts: %d\n", plan.Counts.Drafts)
	fmt.Fprintf(out, "  outputs:        %d\n", plan.Counts.Outputs)
	fmt.Fprintf(out, "  leases:         %d\n", plan.Counts.Leases)
	for _, warning := range plan.Warnings {
		fmt.Fprintf(out, "warning: %s\n", warning)
	}
	if !apply {
		for _, file := range plan.Files {
			fmt.Fprintf(out, "  remove file  %s\n", file)
		}
		for _, dir := range plan.Outputs {
			fmt.Fprintf(out, "  remove dir   %s\n", dir)
		}
		for _, lease := range plan.Leases {
			fmt.Fprintf(out, "  remove lease %s\n", lease)
		}
		fmt.Fprintf(out, "%s the records above; runbooks and journal entries are preserved, and the journal is not rewritten (entries fold only after the 48h retention floor)\n", verb)
	}
}

func applyPlan(paths core.Paths, plan *Plan) error {
	for _, file := range plan.Files {
		if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	for _, dir := range plan.Outputs {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
	}
	for _, lease := range plan.Leases {
		if err := os.Remove(lease); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func fileExists(file string) bool {
	_, err := os.Stat(file)
	return err == nil
}
