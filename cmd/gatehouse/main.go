// Command gatehouse is the single entry point for the human gate: one `serve`
// process supervises the HTTP UI (with its Unix socket) and the executor, while
// every other subcommand runs in the caller's process and talks to that UI over
// the socket.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/matglas/gatehouse/internal/admin"
	"github.com/matglas/gatehouse/internal/cli"
	"github.com/matglas/gatehouse/internal/config"
	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/executor"
	"github.com/matglas/gatehouse/internal/notifier"
	"github.com/matglas/gatehouse/internal/openui"
	"github.com/matglas/gatehouse/internal/seed"
	"github.com/matglas/gatehouse/internal/service"
	"github.com/matglas/gatehouse/internal/supervisor"
	"github.com/matglas/gatehouse/internal/ui"
)

// version is the build version. Override with -ldflags "-X main.version=...".
var version = "0.0.1"

const usage = `gatehouse — ask a human, once

  gatehouse serve [--dev] [--open-if-unconfigured]
      Start the UI (HTTP + Unix socket) and the executor in one process.
      The listening address and default nono profile come from
      $GATEHOUSE_STATE/config.json, then HOST/PORT/GATEHOUSE_PROFILE; HOST may
      be a comma-separated list. Change them, and the optional native approval
      popup, on the loopback-only /config page.
      --dev (or GATEHOUSE_DEV=1) permits the local-confirm checkbox instead of
      WebAuthn proof for dangerous approvals and refuses a non-loopback HOST.
      Only use it with temp state; never for production approvals.
      --open-if-unconfigured (or GATEHOUSE_OPEN_IF_UNCONFIGURED=1) opens /setup
      after startup only when no shared passphrase is enrolled.
  gatehouse open
      Open the running UI in the default browser at http://localhost:<PORT>.
      PORT comes from config.json or the environment; 0 cannot be resolved.
  gatehouse seed
      Create the demo requests in the state directory.
  gatehouse admin drop <id>... [--yes]
      Remove incident requests, statuses, decisions, outputs, leases, and
      profile drafts (run outside nono). Journal entries are kept until the
      retention floor folds them.
  gatehouse journal verify [--deep] [--json]
      Verify the journal hash chain, segment checkpoints, fold records, and the
      head anchor. --deep also checks folded-segment inclusion proofs.
  gatehouse journal fold
      Apply the 48h retention floor to sealed segments, recording each fold in
      the journal before its entries are dropped. Run it outside nono.
  gatehouse service install|uninstall|restart|status
      Install a macOS launchd LaunchAgent named "gatehouse" so 'serve' starts at
      login, remove it, restart the running job, or report whether it is loaded.
      Run install and restart outside nono and outside the job.
  gatehouse version
      Print the version.
  gatehouse help
      Show this help.

Agent commands (talk to a running 'gatehouse serve' over its socket):

  gatehouse request [runbook.yaml] [--file -] [--denial GH-…] [--wait [--output]]
  gatehouse status <id> [--json]
  gatehouse wait <id> [--timeout 300] [--output]
  gatehouse reply <id> --text "…"
  gatehouse cancel <id>
  gatehouse whoami
  gatehouse wrap -- <command…>

  Help and exit codes: gatehouse <command> --help`

func main() {
	os.Exit(run())
}

func run() int {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprintln(os.Stdout, usage)
		return 0
	}

	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(os.Stdout, usage)
		return 0
	case "version", "--version":
		fmt.Fprintf(os.Stdout, "gatehouse %s\n", version)
		return 0
	case "serve":
		return serve(args[1:])
	case "open":
		return openCommand(args[1:])
	case "admin":
		return admin.Run(args[1:], os.Stdout, os.Stderr)
	case "journal":
		return journalCommand(args[1:])
	case "service":
		return serviceCommand(args[1:])
	case "seed":
		return seedDemo()
	default:
		return cli.Run(context.Background(), args, os.Stdout, os.Stderr)
	}
}

func serve(args []string) int {
	dev := envTruthy(os.Getenv("GATEHOUSE_DEV"))
	openIfUnconfigured := envTruthy(os.Getenv("GATEHOUSE_OPEN_IF_UNCONFIGURED"))
	for _, arg := range args {
		switch arg {
		case "--dev", "-dev":
			dev = true
		case "--open-if-unconfigured", "-open-if-unconfigured":
			openIfUnconfigured = true
		case "--help", "-h":
			fmt.Fprintln(os.Stdout, usage)
			return 0
		default:
			fmt.Fprintf(os.Stderr, "gatehouse: unknown serve flag %s\n", arg)
			return 1
		}
	}

	settings, _, err := config.Resolve(core.Root, config.EnvFromOS())
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	if dev && !config.AllLoopback(settings.Hosts) {
		fmt.Fprintf(os.Stderr, "gatehouse: --dev refuses non-loopback HOST %q; use loopback hosts only\n", settings.Host)
		return 1
	}

	store, err := core.New(core.Root, settings.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	port := settings.Port
	user := envOr("GATEHOUSE_USER", core.DefaultUser())
	interval, err := pollInterval()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}

	logf := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "%s %s\n", time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			fmt.Sprintf(format, args...))
	}
	logf("config: host %s (%s) · port %d (%s) · profile %s (%s)",
		settings.Host, settings.HostSource, port, settings.PortSource, settings.Profile, settings.ProfileSource)
	if !profileInstalled(settings.Profile) {
		logf("WARNING: nono profile %q is not installed under %s; sandboxed steps will fail until it exists",
			settings.Profile, core.HomeShort(config.ProfileDir(core.Home)))
	}
	if dev {
		logf("WARNING: DEV MODE — human-presence proof is disabled; dangerous approvals accept a checkbox")
	}

	var uiServer *ui.Server
	notifierComp := notifier.New(notifier.Config{
		URL: func() string {
			if uiServer == nil {
				return ""
			}
			return notifierOrigin(uiServer.Addrs())
		},
		Logf: logf,
	})
	uiServer = ui.New(store, ui.Config{
		Hosts:      settings.Hosts,
		Port:       port,
		User:       user,
		SocketPath: core.Socket,
		Dev:        dev,
		Notifier:   notifierComp,
	})
	exec := executor.New(store, executor.Config{Interval: interval, Logf: logf})

	if settings.Notify {
		if err := notifierComp.SetEnabled(true); err != nil {
			logf("WARNING: notifier: %v", err)
		}
	}

	sup := supervisor.New(uiServer, exec, notifierComp)
	sup.Logf = logf

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	supErr := make(chan error, 1)
	go func() { supErr <- sup.Run(ctx) }()

	select {
	case <-uiServer.Ready():
	case err := <-supErr:
		if err != nil {
			fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
			return 1
		}
		return 0
	case <-time.After(5 * time.Second):
		stop()
		fmt.Fprintln(os.Stderr, "gatehouse: UI did not become ready within 5s")
		return 1
	}

	addrs := uiServer.Addrs()
	if len(addrs) == 0 {
		addrs = []string{uiServer.Addr()}
	}
	for i, addr := range addrs {
		if i == 0 {
			fmt.Fprintf(os.Stdout, "gatehouse → http://%s\n", displayAddr(addr))
			continue
		}
		fmt.Fprintf(os.Stdout, "           + http://%s\n", displayAddr(addr))
	}
	fmt.Fprintf(os.Stdout, "socket → %s\n", uiServer.SocketPath())
	fmt.Fprintf(os.Stdout, "nono approvals → %s (host approvals, no proof)\n", uiServer.ApprovalSocketPath())
	fmt.Fprintln(os.Stdout, "executor → running (single supervised process)")
	if settings.Notify {
		fmt.Fprintf(os.Stdout, "notifier → %s\n", notifierComp.Detail())
	}
	if dev {
		fmt.Fprintln(os.Stdout, "DEV MODE — human-presence proof disabled; temp state and loopback only")
	} else {
		_, httpPort, _ := net.SplitHostPort(uiServer.Addr())
		fmt.Fprintf(os.Stdout, "dangerous approvals require a WebAuthn passkey on http://localhost:%s/setup/passkey\n", httpPort)
	}
	if openIfUnconfigured {
		openFirstRunSetup(uiServer, store, dev, logf)
	}

	if err := <-supErr; err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	return 0
}

// notifierOrigin picks the origin the managed notifier polls and opens. It uses
// "localhost" rather than the bound IP literal because gatehouse registers its
// passkey for the localhost RP ID: a request opened on 127.0.0.1 gets the "open
// on localhost" interstitial instead of a working approval page. The notifier's
// HTTP client tries every resolved address, so a dual-stack resolver does not
// strand a listener bound to only one loopback family.
func notifierOrigin(addrs []string) string {
	for _, addr := range addrs {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || host == "" || port == "" || port == "0" {
			continue
		}
		if config.IsLoopback(host) {
			return "http://" + net.JoinHostPort("localhost", port)
		}
	}
	return ""
}

// openFirstRunSetup opens /setup asynchronously when no valid shared passphrase
// exists. It never blocks startup, never opens in dev mode, and puts no secret
// in the URL.
func openFirstRunSetup(uiServer *ui.Server, store *core.Store, dev bool, logf func(string, ...any)) {
	if !openui.ShouldOpen(dev, store.Paths().Passphrase) {
		return
	}
	setupURL, err := openui.SetupURLForAddr(uiServer.Addr())
	if err != nil {
		logf("first-run setup: cannot build setup URL: %v", err)
		return
	}
	go func() {
		if err := openui.Open(setupURL, openui.Exec); err != nil {
			logf("first-run setup: could not open %s: %v", setupURL, err)
			return
		}
		logf("first-run setup: opened %s", setupURL)
	}()
}

// openCommand opens the running UI at http://localhost:<PORT>.
func openCommand(args []string) int {
	return openCommandWith(args, os.Stdout, os.Stderr, openui.Exec)
}

func openCommandWith(args []string, stdout, stderr io.Writer, opener openui.Runner) int {
	if len(args) > 0 {
		switch args[0] {
		case "--help", "-h":
			fmt.Fprintln(stdout, usage)
			return 0
		default:
			fmt.Fprintf(stderr, "gatehouse: open takes no arguments (got %q)\n", args[0])
			return 1
		}
	}
	settings, _, err := config.Resolve(core.Root, config.EnvFromOS())
	if err != nil {
		fmt.Fprintf(stderr, "gatehouse: %v\n", err)
		return 1
	}
	uiPort := settings.Port
	if uiPort == 0 {
		fmt.Fprintln(stderr, "gatehouse: cannot determine the UI port because PORT=0; set PORT to the actual port or use the address printed by serve")
		return 1
	}
	rawURL := openui.URL(uiPort)
	fmt.Fprintln(stdout, rawURL)
	if err := openui.Open(rawURL, opener); err != nil {
		fmt.Fprintf(stderr, "gatehouse: could not open %s: %v\n", rawURL, err)
		return 1
	}
	return 0
}

const journalUsage = `gatehouse journal — verify and fold the audit ledger

  gatehouse journal verify [--deep] [--json]
      Check the entry hash chain, segment checkpoints, fold coverage, and the
      head anchor. --deep also verifies folded-segment inclusion proofs.
      Exit status is 1 when a problem is found.

  gatehouse journal fold
      Drop sealed segments older than the retention floor (48h), recording a
      journal.fold entry first. serve does this automatically; run it by hand
      outside nono after downtime.

Outside dev mode, journal data is never dropped before 48h. Checkpoints, fold
records, and decision/execution proofs are kept after their segment entries are
gone; a fold record may itself be folded once a later checkpoint covers it.`

func journalCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, journalUsage)
		return 1
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(os.Stdout, journalUsage)
		return 0
	case "verify":
		return journalVerify(args[1:])
	case "fold":
		return journalFold(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "gatehouse journal: unknown command %s\n", args[0])
		return 1
	}
}

func journalVerify(args []string) int {
	return journalVerifyWith(args, os.Stdout, os.Stderr)
}

func journalVerifyWith(args []string, stdout, stderr io.Writer) int {
	deep := false
	asJSON := false
	for _, arg := range args {
		switch arg {
		case "--deep", "-deep":
			deep = true
		case "--json", "-json":
			asJSON = true
		case "--help", "-h":
			fmt.Fprintln(stdout, journalUsage)
			return 0
		default:
			fmt.Fprintf(stderr, "gatehouse journal verify: unknown flag %s\n", arg)
			return 1
		}
	}

	report := core.VerifyJournal(core.DefaultPaths().Journal, core.VerifyOptions{
		Deep:   deep,
		Policy: core.DefaultJournalPolicy(),
	})
	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		if err := encoder.Encode(report); err != nil {
			fmt.Fprintf(stderr, "gatehouse journal verify: %v\n", err)
			return 1
		}
	} else {
		fmt.Fprintf(stdout, "journal: %s\n", report.Path)
		fmt.Fprintf(stdout, "  entries      %d (%d chained, %d legacy)\n", report.Entries, report.Chained, report.Legacy)
		fmt.Fprintf(stdout, "  seq          %d..%d\n", report.FirstSeq, report.LastSeq)
		fmt.Fprintf(stdout, "  checkpoints  %d\n", report.Checkpoints)
		foldedEntries := 0
		for _, folded := range report.Folded {
			foldedEntries += folded.Count
		}
		fmt.Fprintf(stdout, "  folded       %d segment(s), %d entries dropped\n", len(report.Folded), foldedEntries)
		if report.Head != nil {
			fmt.Fprintf(stdout, "  head         seq %d %s\n", report.Head.Seq, shortHash(report.Head.Hash))
		} else {
			fmt.Fprintln(stdout, "  head         none")
		}
		if deep {
			fmt.Fprintf(stdout, "  proofs       %d\n", report.Proofs)
			fmt.Fprintf(stdout, "  decisions    %d anchored\n", report.Decisions)
		}
		for _, warning := range report.Warnings {
			fmt.Fprintf(stdout, "warning: %s\n", warning)
		}
		for _, problem := range report.Problems {
			fmt.Fprintf(stdout, "problem: %s\n", problem)
		}
	}

	if !report.OK {
		if !asJSON {
			fmt.Fprintf(stderr, "journal verification failed: %d problem(s)\n", len(report.Problems))
		}
		return 1
	}
	if !asJSON {
		fmt.Fprintln(stdout, "ok")
	}
	return 0
}

func journalFold(args []string) int {
	for _, arg := range args {
		switch arg {
		case "--help", "-h":
			fmt.Fprintln(os.Stdout, journalUsage)
			return 0
		default:
			fmt.Fprintf(os.Stderr, "gatehouse journal fold: unknown flag %s\n", arg)
			return 1
		}
	}
	policy := core.DefaultJournalPolicy()
	folded, err := core.FoldJournal(core.DefaultPaths().Journal, policy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse journal fold: %v\n", err)
		return 1
	}
	if folded == 0 {
		fmt.Fprintf(os.Stdout, "nothing to fold; sealed segments must be older than %s\n", policy.FoldAfter)
		return 0
	}
	fmt.Fprintf(os.Stdout, "folded %d segment(s); checkpoints, fold records, and proofs were kept\n", folded)
	return 0
}

func shortHash(hash string) string {
	if len(hash) <= 16 {
		return hash
	}
	return hash[:16] + "…"
}

func seedDemo() int {
	settings, _, err := config.Resolve(core.Root, config.EnvFromOS())
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	store, err := core.New(core.Root, settings.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}

	ids, err := seed.Seed(store)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}

	labels := []string{
		"sandboxed · read-only escalation",
		"host · checkpoint at step 1",
		"needs info · 1 message in thread",
		"sandboxed · bash -c script with heredocs",
	}
	fmt.Fprintf(os.Stdout, "Seeded %d requests in %s\n", len(ids), store.Paths().Root)
	for i, id := range ids {
		label := ""
		if i < len(labels) {
			label = labels[i]
		}
		fmt.Fprintf(os.Stdout, "  %s  %s\n", id, label)
	}
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "Nothing was approved and no step was executed.")
	return 0
}

const serviceUsage = `gatehouse service — macOS launchd LaunchAgent

  gatehouse service install [flags]
      Write ~/Library/LaunchAgents/gatehouse.plist and load it with launchctl.
      Run this yourself in a terminal outside nono; the service itself runs
      outside nono and starts at login.
      --dry-run, --print   Print the plist and launchctl commands; write nothing.
      --force              Overwrite an existing plist.
      --host HOST          HOST for the service; a comma-separated list is allowed
                           (default: current value/127.0.0.1).
      --port PORT          PORT for the service (default: current value/4137).
      --profile NAME       GATEHOUSE_PROFILE (default: current value/default).
      --state DIR          GATEHOUSE_STATE (default: current value).
      --socket PATH        GATEHOUSE_SOCKET (default: <state>/ui.sock).

  gatehouse service uninstall
      Stop the LaunchAgent and remove its plist.

  gatehouse service restart [--dry-run] [--force]
      Replace the running LaunchAgent process with a fresh serve and wait up to
      5s for the new pid. Run it from a terminal outside the job: kickstart
      kills the caller and any step it is running. --force overrides the
      inside-job refusal (dangerous).

  gatehouse service status
      Report whether the plist exists and whether launchd has the job loaded.
      A plist that is unreadable in the current sandbox is reported as not
      visible instead of an error.`

func serviceCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, serviceUsage)
		return 1
	}
	switch args[0] {
	case "help", "--help", "-h":
		fmt.Fprintln(os.Stdout, serviceUsage)
		return 0
	case "install":
		return serviceInstall(args[1:])
	case "uninstall":
		return serviceUninstall(args[1:])
	case "restart":
		return serviceRestart(args[1:])
	case "status":
		return serviceStatus(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "gatehouse: unknown service command %q\n\n%s\n", args[0], serviceUsage)
		return 1
	}
}

func serviceInstall(args []string) int {
	fs := flag.NewFlagSet("gatehouse service install", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), serviceUsage) }

	var opts service.Options
	dryRun := fs.Bool("dry-run", false, "print the plist and commands without writing or loading")
	printOnly := fs.Bool("print", false, "print the plist and commands without writing or loading")
	fs.BoolVar(&opts.Force, "force", false, "overwrite an existing plist")
	fs.StringVar(&opts.Host, "host", "", "HOST for the service (comma-separated list allowed)")
	fs.StringVar(&opts.Port, "port", "", "PORT for the service")
	fs.StringVar(&opts.Profile, "profile", "", "GATEHOUSE_PROFILE for the service")
	fs.StringVar(&opts.State, "state", "", "GATEHOUSE_STATE for the service")
	fs.StringVar(&opts.Socket, "socket", "", "GATEHOUSE_SOCKET for the service")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "gatehouse: unexpected service install argument %q\n", fs.Arg(0))
		return 1
	}
	opts.DryRun = *dryRun || *printOnly

	configRoot := opts.State
	if configRoot == "" {
		configRoot = core.Root
	}
	settings, _, err := config.Resolve(configRoot, config.EnvFromOS())
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	if opts.Host == "" {
		opts.Host = settings.Host
	}
	if opts.Port == "" {
		opts.Port = strconv.Itoa(settings.Port)
	}
	if opts.Profile == "" {
		opts.Profile = settings.Profile
	}

	paths, err := service.PathsFor(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	plist, err := service.Plist(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}

	path, commands, err := service.Install(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		if len(commands) > 0 {
			printCommands(commands)
		}
		return 1
	}

	if opts.DryRun {
		fmt.Fprintf(os.Stdout, "dry run: nothing written or loaded\n")
		fmt.Fprintf(os.Stdout, "plist: %s\n", path)
		fmt.Fprintf(os.Stdout, "logs:  %s\n       %s\n", paths.StdoutLog, paths.StderrLog)
		printCommands(commands)
		fmt.Fprintln(os.Stdout)
		fmt.Fprint(os.Stdout, string(plist))
		return 0
	}

	fmt.Fprintf(os.Stdout, "installed plist: %s\n", path)
	fmt.Fprintf(os.Stdout, "logs:           %s\n", paths.StdoutLog)
	fmt.Fprintf(os.Stdout, "                %s\n", paths.StderrLog)
	fmt.Fprintln(os.Stdout, "service:        gatehouse (gui launch agent, starts at login)")
	fmt.Fprintln(os.Stdout, "commands run:")
	printCommands(commands)
	return 0
}

func serviceUninstall(args []string) int {
	fs := flag.NewFlagSet("gatehouse service uninstall", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), serviceUsage) }
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "gatehouse: unexpected service uninstall argument %q\n", fs.Arg(0))
		return 1
	}
	commands, err := service.Uninstall(service.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	fmt.Fprintln(os.Stdout, "removed LaunchAgent plist (if present)")
	printCommands(commands)
	return 0
}

func serviceStatus(args []string) int {
	fs := flag.NewFlagSet("gatehouse service status", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), serviceUsage) }
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "gatehouse: unexpected service status argument %q\n", fs.Arg(0))
		return 1
	}
	report, err := service.Status(service.Options{})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		return 1
	}
	plistState := "missing"
	switch {
	case !report.PlistVisible:
		plistState = "not visible in this sandbox"
	case report.PlistExists:
		plistState = "present"
	}
	loaded := "not loaded"
	if report.Loaded {
		loaded = "loaded"
	}
	fmt.Fprintf(os.Stdout, "plist:   %s (%s)\n", report.PlistPath, plistState)
	fmt.Fprintf(os.Stdout, "service: gatehouse (%s)\n", loaded)
	return 0
}

func serviceRestart(args []string) int {
	fs := flag.NewFlagSet("gatehouse service restart", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() { fmt.Fprintln(fs.Output(), serviceUsage) }

	var opts service.Options
	dryRun := fs.Bool("dry-run", false, "print the planned commands without restarting")
	fs.BoolVar(&opts.Force, "force", false, "restart even when invoked from inside the serve job (dangerous)")
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "gatehouse: unexpected service restart argument %q\n", fs.Arg(0))
		return 1
	}
	opts.DryRun = *dryRun
	if opts.Force && !opts.DryRun && service.InsideJob() {
		fmt.Fprintln(os.Stderr, "gatehouse: warning: --force inside the gatehouse job; kickstart will kill this process")
	}

	result, commands, err := service.Restart(opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gatehouse: %v\n", err)
		if len(commands) > 0 {
			printCommands(commands)
		}
		return 1
	}

	if opts.DryRun {
		fmt.Fprintln(os.Stdout, "dry run: nothing restarted")
		printCommands(commands)
		return 0
	}

	fmt.Fprintf(os.Stdout, "service: gatehouse (restarted, pid %d)\n", result.Pid)
	fmt.Fprintln(os.Stdout, "commands run:")
	printCommands(commands)
	paths, pathsErr := service.PathsFor(opts)
	if pathsErr == nil {
		fmt.Fprintf(os.Stdout, "logs:    %s\n", paths.StdoutLog)
		fmt.Fprintf(os.Stdout, "         %s\n", paths.StderrLog)
	}
	if result.Program != "" && result.Executable != "" && result.Program != result.Executable {
		fmt.Fprintf(os.Stdout, "note:    launchd runs %s\n", result.Program)
		fmt.Fprintf(os.Stdout, "         this command is %s\n", result.Executable)
		fmt.Fprintln(os.Stdout, "         the restart keeps the plist binary; run 'gatehouse service install --force' to change it")
	}
	return 0
}

func printCommands(commands []string) {
	for _, command := range commands {
		fmt.Fprintf(os.Stdout, "  %s\n", command)
	}
}

func pollInterval() (time.Duration, error) {
	raw := os.Getenv("GATEHOUSE_POLL_MS")
	if raw == "" {
		return time.Second, nil
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms < 0 {
		return 0, fmt.Errorf("invalid GATEHOUSE_POLL_MS %q", raw)
	}
	return time.Duration(ms) * time.Millisecond, nil
}

// displayAddr turns a wildcard listener address into one a browser can use.
func displayAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// profileInstalled reports whether nono can run the named profile. It asks the
// CLI so built-in and pack profiles are recognised, and falls back to the user
// profile directory when nono cannot be run.
func profileInstalled(name string) bool {
	profiles, _ := config.AvailableProfiles(context.Background(), config.ProfileDir(core.Home))
	for _, p := range profiles {
		if p.Name == name {
			return true
		}
	}
	return false
}

func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
