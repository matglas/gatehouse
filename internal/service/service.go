// Package service installs gatehouse as a macOS launchd LaunchAgent so that
// `gatehouse serve` starts at login outside the agent's nono sandbox.
//
// The LaunchAgent is deliberately named "gatehouse" (file and Label) so macOS
// shows it as "gatehouse" in Login Items and Allow in Background. Nothing in
// this package reads or records approval secrets: the plist only contains the
// executable, serve arguments, stable environment paths, and log locations.
package service

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	// Label is the launchd job label and the display name macOS uses.
	Label = "gatehouse"
	// PlistName is the LaunchAgent file name.
	PlistName = "gatehouse.plist"

	launchctlPath = "/bin/launchctl"
	defaultPATH   = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
)

// Runner runs a command and returns its combined output. It is a seam so tests
// never invoke the real launchctl.
type Runner interface {
	Run(name string, args ...string) ([]byte, error)
}

type execRunner struct{}

func (execRunner) Run(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	return cmd.CombinedOutput()
}

// Options describe the service install. Empty fields use current-user defaults
// or the current environment (GATEHOUSE_STATE, GATEHOUSE_SOCKET,
// GATEHOUSE_PROFILE, HOST, PORT).
type Options struct {
	// Platform overrides runtime.GOOS. Empty uses runtime.GOOS.
	Platform string
	// Executable is the absolute gatehouse binary. Empty uses os.Executable().
	Executable string
	// Home overrides the user's home directory. Empty uses os.UserHomeDir().
	Home string
	// UID overrides the launchd GUI domain uid. Zero uses os.Getuid().
	UID int
	// LaunchAgentsDir overrides ~/Library/LaunchAgents.
	LaunchAgentsDir string
	// LogDir overrides ~/Library/Logs/gatehouse.
	LogDir string
	// State is GATEHOUSE_STATE in the plist. Empty uses the current value or
	// <home>/.local/state/gatehouse.
	State string
	// Socket is GATEHOUSE_SOCKET in the plist. Empty uses the current value or
	// <state>/ui.sock.
	Socket string
	// Profile is GATEHOUSE_PROFILE in the plist. Empty uses the current value
	// or "default".
	Profile string
	// Host is HOST in the plist. Empty uses the current value or 127.0.0.1.
	Host string
	// Port is PORT in the plist. Empty uses the current value or 4137.
	Port string
	// DryRun prints/returns the plan without writing the plist, creating
	// directories, or running launchctl.
	DryRun bool
	// Force overwrites an existing plist.
	Force bool
	// Runner executes launchctl. Nil uses /bin/launchctl.
	Runner Runner
}

// Paths are the absolute paths used by the service.
type Paths struct {
	Plist     string
	StdoutLog string
	StderrLog string
}

type resolved struct {
	platform    string
	executable  string
	home        string
	uid         int
	plistPath   string
	logDir      string
	stdoutLog   string
	stderrLog   string
	state       string
	socket      string
	profile     string
	host        string
	port        string
	workingDir  string
	pathValue   string
	dryRun      bool
	force       bool
	runner      Runner
	agentDir    string
	launchAgent string
}

func (o Options) resolve() (resolved, error) {
	r := resolved{
		platform: o.Platform,
		dryRun:   o.DryRun,
		force:    o.Force,
		runner:   o.Runner,
	}
	if r.platform == "" {
		r.platform = runtime.GOOS
	}
	if r.platform != "darwin" {
		return r, fmt.Errorf("service: macOS launchd services are only supported on darwin (this is %s)", r.platform)
	}

	home := o.Home
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return r, fmt.Errorf("service: resolve home directory: %w", err)
		}
		if h == "" {
			return r, fmt.Errorf("service: resolve home directory: empty")
		}
		home = h
	}
	r.home = home

	executable := o.Executable
	if executable == "" {
		exe, err := os.Executable()
		if err != nil {
			return r, fmt.Errorf("service: resolve current executable: %w", err)
		}
		executable = exe
	}
	abs, err := filepath.Abs(executable)
	if err != nil {
		return r, fmt.Errorf("service: absolute executable path: %w", err)
	}
	r.executable = filepath.Clean(abs)

	r.uid = o.UID
	if r.uid == 0 {
		r.uid = os.Getuid()
	}

	launchAgentsDir := o.LaunchAgentsDir
	if launchAgentsDir == "" {
		launchAgentsDir = filepath.Join(home, "Library", "LaunchAgents")
	}
	r.agentDir = filepath.Clean(launchAgentsDir)
	r.plistPath = filepath.Join(r.agentDir, PlistName)
	r.launchAgent = "gui/" + strconv.Itoa(r.uid) + "/" + Label

	logDir := o.LogDir
	if logDir == "" {
		logDir = filepath.Join(home, "Library", "Logs", Label)
	}
	r.logDir = filepath.Clean(logDir)
	r.stdoutLog = filepath.Join(r.logDir, "serve.log")
	r.stderrLog = filepath.Join(r.logDir, "serve.err.log")

	r.state = firstNonEmpty(o.State, os.Getenv("GATEHOUSE_STATE"), filepath.Join(home, ".local", "state", Label))
	r.socket = firstNonEmpty(o.Socket, os.Getenv("GATEHOUSE_SOCKET"), filepath.Join(r.state, "ui.sock"))
	r.profile = firstNonEmpty(o.Profile, os.Getenv("GATEHOUSE_PROFILE"), "default")
	r.host = firstNonEmpty(o.Host, os.Getenv("HOST"), "127.0.0.1")
	r.port = firstNonEmpty(o.Port, os.Getenv("PORT"), "4137")
	r.workingDir = home
	r.pathValue = defaultPATH

	if err := validatePort(r.port); err != nil {
		return r, err
	}
	if r.runner == nil {
		r.runner = execRunner{}
	}
	return r, nil
}

func validatePort(raw string) error {
	port, err := strconv.Atoi(raw)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("service: invalid port %q", raw)
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// PathsFor returns the plist and log paths that Install would use. It does not
// touch the filesystem.
func PathsFor(opts Options) (Paths, error) {
	r, err := opts.resolve()
	if err != nil {
		return Paths{}, err
	}
	return Paths{Plist: r.plistPath, StdoutLog: r.stdoutLog, StderrLog: r.stderrLog}, nil
}

// Plist renders the LaunchAgent property list without writing it.
func Plist(opts Options) ([]byte, error) {
	r, err := opts.resolve()
	if err != nil {
		return nil, err
	}
	return renderPlist(r), nil
}

// Install writes the LaunchAgent and loads it with launchctl. In dry-run mode it
// writes nothing, runs nothing, and returns the path plus the commands that
// would be used.
func Install(opts Options) (path string, commands []string, err error) {
	r, err := opts.resolve()
	if err != nil {
		return "", nil, err
	}
	commands = loadCommands(r)
	if r.dryRun {
		return r.plistPath, commands, nil
	}

	if !r.force {
		if _, statErr := os.Stat(r.plistPath); statErr == nil {
			return r.plistPath, commands, fmt.Errorf("service: %s already exists; pass --force to overwrite", r.plistPath)
		} else if !os.IsNotExist(statErr) {
			return r.plistPath, commands, fmt.Errorf("service: inspect %s: %w", r.plistPath, statErr)
		}
	}

	if err := os.MkdirAll(r.logDir, 0o755); err != nil {
		return r.plistPath, commands, fmt.Errorf("service: create log directory: %w", err)
	}
	if err := os.MkdirAll(r.agentDir, 0o755); err != nil {
		return r.plistPath, commands, fmt.Errorf("service: create LaunchAgents directory: %w", err)
	}
	if err := writeFileAtomic(r.plistPath, renderPlist(r), 0o644); err != nil {
		return r.plistPath, commands, err
	}

	// Best effort: a stale or already-loaded job must not block bootstrap.
	_, _ = r.runner.Run(launchctlPath, "bootout", r.launchAgent)

	domain := "gui/" + strconv.Itoa(r.uid)
	if out, runErr := r.runner.Run(launchctlPath, "bootstrap", domain, r.plistPath); runErr != nil {
		return r.plistPath, commands, fmt.Errorf("service: launchctl bootstrap: %w: %s", runErr, strings.TrimSpace(string(out)))
	}
	if out, runErr := r.runner.Run(launchctlPath, "enable", r.launchAgent); runErr != nil {
		return r.plistPath, commands, fmt.Errorf("service: launchctl enable: %w: %s", runErr, strings.TrimSpace(string(out)))
	}
	if out, runErr := r.runner.Run(launchctlPath, "kickstart", "-k", r.launchAgent); runErr != nil {
		return r.plistPath, commands, fmt.Errorf("service: launchctl kickstart: %w: %s", runErr, strings.TrimSpace(string(out)))
	}
	return r.plistPath, commands, nil
}

// Uninstall stops the LaunchAgent and removes its plist. Stopping is best
// effort: if the job was not loaded, removal still succeeds.
func Uninstall(opts Options) (commands []string, err error) {
	r, err := opts.resolve()
	if err != nil {
		return nil, err
	}
	commands = []string{formatCommand(launchctlPath, "bootout", r.launchAgent)}
	if r.dryRun {
		return commands, nil
	}

	_, _ = r.runner.Run(launchctlPath, "bootout", r.launchAgent)
	if removeErr := os.Remove(r.plistPath); removeErr != nil && !os.IsNotExist(removeErr) {
		return commands, fmt.Errorf("service: remove %s: %w", r.plistPath, removeErr)
	}
	return commands, nil
}

// StatusReport is the observed LaunchAgent state.
type StatusReport struct {
	PlistPath   string
	PlistExists bool
	Loaded      bool
	Detail      string
}

// Status reports whether the plist exists and whether launchd has the job
// loaded. It never writes anything.
func Status(opts Options) (StatusReport, error) {
	r, err := opts.resolve()
	if err != nil {
		return StatusReport{}, err
	}
	report := StatusReport{PlistPath: r.plistPath}
	if _, statErr := os.Stat(r.plistPath); statErr == nil {
		report.PlistExists = true
	} else if !os.IsNotExist(statErr) {
		return report, fmt.Errorf("service: inspect %s: %w", r.plistPath, statErr)
	}

	if out, runErr := r.runner.Run(launchctlPath, "print", r.launchAgent); runErr == nil {
		report.Loaded = true
		report.Detail = strings.TrimSpace(string(out))
		return report, nil
	}
	// Older macOS releases are more reliable with `launchctl list <label>`.
	if out, runErr := r.runner.Run(launchctlPath, "list", Label); runErr == nil {
		report.Loaded = true
		report.Detail = strings.TrimSpace(string(out))
	}
	return report, nil
}

func loadCommands(r resolved) []string {
	domain := "gui/" + strconv.Itoa(r.uid)
	return []string{
		formatCommand(launchctlPath, "bootout", r.launchAgent),
		formatCommand(launchctlPath, "bootstrap", domain, r.plistPath),
		formatCommand(launchctlPath, "enable", r.launchAgent),
		formatCommand(launchctlPath, "kickstart", "-k", r.launchAgent),
	}
}

func renderPlist(r resolved) []byte {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	b.WriteString("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n")
	b.WriteString("<plist version=\"1.0\">\n")
	b.WriteString("<dict>\n")

	writeKeyString(&b, "Label", Label)

	b.WriteString("\t<key>ProgramArguments</key>\n\t<array>\n")
	writeString(&b, r.executable, 2)
	writeString(&b, "serve", 2)
	writeString(&b, "--open-if-unconfigured", 2)
	b.WriteString("\t</array>\n")

	writeKeyBool(&b, "RunAtLoad", true)
	writeKeyBool(&b, "KeepAlive", true)
	writeKeyInt(&b, "ThrottleInterval", 5)
	writeKeyString(&b, "ProcessType", "Background")
	writeKeyString(&b, "LimitLoadToSessionType", "Aqua")
	writeKeyString(&b, "WorkingDirectory", r.workingDir)
	writeKeyString(&b, "StandardOutPath", r.stdoutLog)
	writeKeyString(&b, "StandardErrorPath", r.stderrLog)

	b.WriteString("\t<key>EnvironmentVariables</key>\n\t<dict>\n")
	writeDictString(&b, "PATH", r.pathValue)
	writeDictString(&b, "GATEHOUSE_STATE", r.state)
	writeDictString(&b, "GATEHOUSE_SOCKET", r.socket)
	writeDictString(&b, "GATEHOUSE_PROFILE", r.profile)
	writeDictString(&b, "HOST", r.host)
	writeDictString(&b, "PORT", r.port)
	b.WriteString("\t</dict>\n")

	b.WriteString("</dict>\n</plist>\n")
	return []byte(b.String())
}

func writeKeyString(b *strings.Builder, key, value string) {
	b.WriteString("\t<key>")
	escapeXML(b, key)
	b.WriteString("</key>\n\t<string>")
	escapeXML(b, value)
	b.WriteString("</string>\n")
}

func writeDictString(b *strings.Builder, key, value string) {
	b.WriteString("\t\t<key>")
	escapeXML(b, key)
	b.WriteString("</key>\n\t\t<string>")
	escapeXML(b, value)
	b.WriteString("</string>\n")
}

func writeString(b *strings.Builder, value string, depth int) {
	b.WriteString(strings.Repeat("\t", depth))
	b.WriteString("<string>")
	escapeXML(b, value)
	b.WriteString("</string>\n")
}

func writeKeyBool(b *strings.Builder, key string, value bool) {
	b.WriteString("\t<key>")
	escapeXML(b, key)
	b.WriteString("</key>\n\t")
	if value {
		b.WriteString("<true/>\n")
	} else {
		b.WriteString("<false/>\n")
	}
}

func writeKeyInt(b *strings.Builder, key string, value int) {
	b.WriteString("\t<key>")
	escapeXML(b, key)
	b.WriteString("</key>\n\t<integer>")
	b.WriteString(strconv.Itoa(value))
	b.WriteString("</integer>\n")
}

func escapeXML(b *strings.Builder, value string) {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(value))
	b.WriteString(buf.String())
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".gatehouse-plist-*")
	if err != nil {
		return fmt.Errorf("service: create temporary plist: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("service: chmod temporary plist: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("service: write temporary plist: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("service: sync temporary plist: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("service: close temporary plist: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("service: install plist: %w", err)
	}
	return nil
}

func formatCommand(name string, args ...string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, quoteArg(name))
	for _, arg := range args {
		parts = append(parts, quoteArg(arg))
	}
	return strings.Join(parts, " ")
}

func quoteArg(arg string) string {
	if arg == "" {
		return "''"
	}
	if !strings.ContainsAny(arg, " \t\n'\"\\$`") {
		return arg
	}
	return "'" + strings.ReplaceAll(arg, "'", `'\''`) + "'"
}
