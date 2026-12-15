// Package seed writes the realistic demo requests used for the walkthrough,
// mirroring src/seed.ts. Nothing is approved and no step is executed: the host
// runbook and the sandboxed write step only echo inert text.
package seed

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"strconv"

	"github.com/matglas/gatehouse/internal/core"
)

const needsInfoQuestion = "Which environment is this checkout bound to — apps-staging or staging-eu? " +
	"I don't want to rotate the token against the live environment by mistake."

const demoScriptBody = `set -e;if true; then
echo 'checkout ok'
fi
python3 - <<'PY'
import os
if os.path.isdir('.'):
      print('python ok:', os.getcwd())
PY
node <<'JS'
if (process.cwd()) {
console.log('node ok:', process.cwd());
}
JS`

// Seed creates the demo requests in store and returns their ids in the same
// order as src/seed.ts: sandboxed denial escalation, host-mode checkpoint, the
// needs-info thread, and a bash -c script with embedded python/node heredocs.
func Seed(store *core.Store) ([]string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("seed: current directory: %w", err)
	}

	prov := provenance(cwd)

	sandboxed, err := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   "Inspect the worktree before the refactor",
		"rationale": "nono blocked reading the project checkout from my sandbox while I was preparing the parser " +
			"refactor. I only need to see whether the worktree is clean and which files are already " +
			"modified; I will not touch anything. This is a read-only grant for the project path.",
		"mode": "sandboxed",
		"cwd":  cwd,
		"ttl":  "15m",
		"steps": []any{
			map[string]any{
				"name":    "Show the current worktree status",
				"run":     []string{"git", "status", "--short", "--branch"},
				"timeout": "30s",
				"grant":   map[string]any{"read": []string{cwd}},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("seed: encode sandboxed runbook: %w", err)
	}

	host, err := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   "Restart the backup agent after the config change",
		"rationale": "I updated the schedule in the backup agent's plist, but the running process still holds " +
			"the old configuration. Restarting a launchd user service means talking to the user's " +
			"launchd domain, which cannot be expressed as a filesystem or network grant, so this has " +
			"to run outside nono. Step 1 restarts it and pauses; step 2 only confirms it came back.",
		"mode": "host",
		"cwd":  cwd,
		"ttl":  "15m",
		"steps": []any{
			map[string]any{
				"name":       "Restart gui/501/com.example.backup-agent",
				"run":        []string{"/bin/echo", "launchctl kickstart -k gui/501/com.example.backup-agent"},
				"timeout":    "30s",
				"checkpoint": true,
			},
			map[string]any{
				"name":    "Confirm the agent is running",
				"run":     []string{"/bin/echo", "launchctl print gui/501/com.example.backup-agent"},
				"timeout": "30s",
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("seed: encode host runbook: %w", err)
	}

	needsInfo, err := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   "Rotate the staging deploy token in .env.staging",
		"rationale": "The current staging deploy token expired overnight and the deploy job is failing auth. " +
			"I can rewrite .env.staging in the project, but I cannot tell whether this checkout deploys " +
			"to apps-staging or to staging-eu. Rotating the wrong target would break a live environment, " +
			"so I would rather ask before writing anything.",
		"mode": "sandboxed",
		"cwd":  cwd,
		"ttl":  "15m",
		"steps": []any{
			map[string]any{
				"name":    "Rewrite the staging token",
				"run":     []string{"/bin/echo", "update .env.staging with the rotated deploy token"},
				"timeout": "30s",
				"grant":   map[string]any{"write": []string{cwd}},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("seed: encode needs-info runbook: %w", err)
	}

	scripted, err := json.Marshal(map[string]any{
		"gatehouse": 1,
		"summary":   "Check the checkout with the shell smoke script",
		"rationale": "The refactor checklist runs one compact bash -c script: it verifies the checkout, then " +
			"runs small python3 and node heredocs to print the working directory. I only need read access " +
			"to the project; the script does not write anything.",
		"mode": "sandboxed",
		"cwd":  cwd,
		"ttl":  "15m",
		"steps": []any{
			map[string]any{
				"name":    "Run the compact shell smoke script",
				"run":     []string{"/bin/bash", "-c", demoScriptBody},
				"timeout": "30s",
				"grant":   map[string]any{"read": []string{cwd}},
			},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("seed: encode scripted runbook: %w", err)
	}

	sandboxedResult, err := store.Create(core.RequestInput{
		Doc:        string(sandboxed),
		Provenance: prov,
		Source:     "denial",
		Trigger: &core.Trigger{
			Kind:  "denial",
			Label: "read the project checkout",
			Rule:  "fs.read",
			Detail: "nono denied reading the checkout from the agent sandbox while the agent was preparing a " +
				"refactor. A read grant for the project path is enough to run git status.",
		},
	})
	if err != nil {
		return nil, fmt.Errorf("seed: create sandboxed request: %w", err)
	}

	hostResult, err := store.Create(core.RequestInput{
		Doc:        string(host),
		Provenance: prov,
		ModeReason: "restarting a launchd user service needs control of gui/501; it is not expressible as a " +
			"filesystem or network grant",
	})
	if err != nil {
		return nil, fmt.Errorf("seed: create host request: %w", err)
	}

	needsInfoResult, err := store.Create(core.RequestInput{
		Doc:        string(needsInfo),
		Provenance: prov,
	})
	if err != nil {
		return nil, fmt.Errorf("seed: create needs-info request: %w", err)
	}

	actor := envOr("GATEHOUSE_USER", core.DefaultUser())
	decided := store.Decide(needsInfoResult.ID, core.DecideInput{
		Verb:     "needs-info",
		Note:     needsInfoQuestion,
		Actor:    actor,
		Ceremony: core.CeremonyClick,
	})
	if !decided.OK {
		return nil, fmt.Errorf("seed: could not open the needs-info thread: %s", decided.Message)
	}

	scriptedResult, err := store.Create(core.RequestInput{
		Doc:        string(scripted),
		Provenance: prov,
	})
	if err != nil {
		return nil, fmt.Errorf("seed: create scripted request: %w", err)
	}

	return []string{sandboxedResult.ID, hostResult.ID, needsInfoResult.ID, scriptedResult.ID}, nil
}

func provenance(cwd string) core.Provenance {
	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "localhost"
	}
	uid := 0
	if u, err := user.Current(); err == nil {
		if n, err := strconv.Atoi(u.Uid); err == nil {
			uid = n
		}
	}
	return core.Provenance{
		Agent:     "opencode",
		Pane:      envOr("HERDR_PANE_ID", "w1:p3"),
		Workspace: envOr("HERDR_WORKSPACE_ID", "gatehouse"),
		Session:   envOr("OPENCODE_SESSION_ID", "ses-demo-gatehouse"),
		Host:      envOr("HOSTNAME", host),
		Cwd:       cwd,
		CapSha:    core.Sha256("gatehouse-demo:" + cwd),
		UID:       uid,
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
