package service

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type runnerCall struct {
	name string
	args []string
}

type fakeRunner struct {
	calls []runnerCall
	fn    func(name string, args ...string) ([]byte, error)
}

func (f *fakeRunner) Run(name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, runnerCall{name: name, args: append([]string(nil), args...)})
	if f.fn != nil {
		return f.fn(name, args...)
	}
	return nil, nil
}

func testOptions(t *testing.T) Options {
	t.Helper()
	home := t.TempDir()
	return Options{
		Platform:        "darwin",
		Executable:      filepath.Join(home, "bin", "gatehouse"),
		Home:            home,
		UID:             501,
		LaunchAgentsDir: filepath.Join(home, "Library", "LaunchAgents"),
		LogDir:          filepath.Join(home, "Library", "Logs", "gatehouse"),
		State:           filepath.Join(home, ".local", "state", "gatehouse"),
		Socket:          filepath.Join(home, ".local", "state", "gatehouse", "ui.sock"),
		Profile:         "default",
		Host:            "127.0.0.1",
		Port:            "4137",
	}
}

func TestPlistLaunchAgent(t *testing.T) {
	opts := testOptions(t)
	opts.Executable = filepath.Join(opts.Home, "bin", "gate house & co")
	raw, err := Plist(opts)
	if err != nil {
		t.Fatalf("Plist: %v", err)
	}
	plist := string(raw)

	for _, want := range []string{
		"<key>Label</key>\n\t<string>gatehouse</string>",
		"<key>ProgramArguments</key>",
		"\t\t<string>" + escapeForTest(opts.Executable) + "</string>",
		"\t\t<string>serve</string>",
		"\t\t<string>--open-if-unconfigured</string>",
		"<key>RunAtLoad</key>\n\t<true/>",
		"<key>KeepAlive</key>\n\t<true/>",
		"<key>ThrottleInterval</key>\n\t<integer>5</integer>",
		"<key>ProcessType</key>\n\t<string>Background</string>",
		"<key>LimitLoadToSessionType</key>\n\t<string>Aqua</string>",
		"<key>WorkingDirectory</key>\n\t<string>" + opts.Home + "</string>",
		"<key>StandardOutPath</key>\n\t<string>" + filepath.Join(opts.Home, "Library", "Logs", "gatehouse", "serve.log") + "</string>",
		"<key>StandardErrorPath</key>\n\t<string>" + filepath.Join(opts.Home, "Library", "Logs", "gatehouse", "serve.err.log") + "</string>",
		"<key>PATH</key>\n\t\t<string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>",
		"<key>GATEHOUSE_STATE</key>\n\t\t<string>" + opts.State + "</string>",
		"<key>GATEHOUSE_SOCKET</key>\n\t\t<string>" + opts.Socket + "</string>",
		"<key>GATEHOUSE_PROFILE</key>\n\t\t<string>default</string>",
		"<key>HOST</key>\n\t\t<string>127.0.0.1</string>",
		"<key>PORT</key>\n\t\t<string>4137</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("plist missing %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "& co") {
		t.Fatalf("executable was not XML-escaped:\n%s", plist)
	}
	if strings.Contains(strings.ToLower(plist), "passphrase") || strings.Contains(strings.ToLower(plist), "secret") {
		t.Fatalf("plist contains a secret-like key:\n%s", plist)
	}
}

func escapeForTest(value string) string {
	replacer := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")
	return replacer.Replace(value)
}

func TestPathsForDefaults(t *testing.T) {
	home := t.TempDir()
	paths, err := PathsFor(Options{Platform: "darwin", Home: home, Executable: "/bin/gatehouse"})
	if err != nil {
		t.Fatalf("PathsFor: %v", err)
	}
	if want := filepath.Join(home, "Library", "LaunchAgents", "gatehouse.plist"); paths.Plist != want {
		t.Fatalf("plist path = %q, want %q", paths.Plist, want)
	}
	if want := filepath.Join(home, "Library", "Logs", "gatehouse", "serve.log"); paths.StdoutLog != want {
		t.Fatalf("stdout log = %q, want %q", paths.StdoutLog, want)
	}
	if want := filepath.Join(home, "Library", "Logs", "gatehouse", "serve.err.log"); paths.StderrLog != want {
		t.Fatalf("stderr log = %q, want %q", paths.StderrLog, want)
	}
}

func TestInstallDryRunWritesNothing(t *testing.T) {
	opts := testOptions(t)
	opts.DryRun = true
	runner := &fakeRunner{}
	opts.Runner = runner

	path, commands, err := Install(opts)
	if err != nil {
		t.Fatalf("Install dry run: %v", err)
	}
	if path != filepath.Join(opts.LaunchAgentsDir, "gatehouse.plist") {
		t.Fatalf("path = %q", path)
	}
	if len(commands) != 4 {
		t.Fatalf("commands = %#v, want bootout/bootstrap/enable/kickstart", commands)
	}
	if !strings.Contains(commands[1], "bootstrap") || !strings.Contains(commands[1], path) {
		t.Fatalf("bootstrap command = %q", commands[1])
	}
	if len(runner.calls) != 0 {
		t.Fatalf("dry run ran commands: %#v", runner.calls)
	}
	for _, p := range []string{path, opts.LogDir} {
		if _, statErr := os.Stat(p); !os.IsNotExist(statErr) {
			t.Fatalf("dry run created %s", p)
		}
	}
}

func TestInstallWritesPlistAndLoads(t *testing.T) {
	opts := testOptions(t)
	runner := &fakeRunner{}
	opts.Runner = runner

	path, commands, err := Install(opts)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(commands) != 4 {
		t.Fatalf("commands = %#v", commands)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat plist: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("plist mode = %o, want 644", info.Mode().Perm())
	}
	if _, err := os.Stat(opts.LogDir); err != nil {
		t.Fatalf("log directory: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "<string>serve</string>\n\t\t<string>--open-if-unconfigured</string>") {
		t.Fatalf("plist missing serve --open-if-unconfigured arguments:\n%s", raw)
	}

	if len(runner.calls) != 4 {
		t.Fatalf("launchctl calls = %#v", runner.calls)
	}
	want := []string{"bootout", "bootstrap", "enable", "kickstart"}
	for i, call := range runner.calls {
		if call.name != "/bin/launchctl" {
			t.Fatalf("call %d name = %q", i, call.name)
		}
		if len(call.args) == 0 || call.args[0] != want[i] {
			t.Fatalf("call %d = %#v, want %s", i, call.args, want[i])
		}
	}
	if got := runner.calls[1].args; len(got) != 3 || got[1] != "gui/501" || got[2] != path {
		t.Fatalf("bootstrap args = %#v", got)
	}
}

func TestInstallRefusesExistingWithoutForce(t *testing.T) {
	opts := testOptions(t)
	runner := &fakeRunner{}
	opts.Runner = runner

	if _, _, err := Install(opts); err != nil {
		t.Fatalf("first install: %v", err)
	}
	runner.calls = nil
	if _, _, err := Install(opts); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("second install err = %v, want --force", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("second install ran launchctl: %#v", runner.calls)
	}

	opts.Force = true
	if _, _, err := Install(opts); err != nil {
		t.Fatalf("forced install: %v", err)
	}
	if len(runner.calls) != 4 {
		t.Fatalf("forced install calls = %#v", runner.calls)
	}
}

func TestInstallReportsBootstrapFailure(t *testing.T) {
	opts := testOptions(t)
	opts.Runner = &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "bootstrap" {
			return []byte("Bootstrap failed: 5: Input/output error"), errors.New("exit status 5")
		}
		return nil, nil
	}}
	_, _, err := Install(opts)
	if err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Fatalf("Install err = %v, want bootstrap failure", err)
	}
}

func TestUninstallRemovesPlistAndBootsOut(t *testing.T) {
	opts := testOptions(t)
	runner := &fakeRunner{}
	opts.Runner = runner
	path, _, err := Install(opts)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	runner.calls = nil

	commands, err := Uninstall(opts)
	if err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if len(commands) != 1 || !strings.Contains(commands[0], "bootout") {
		t.Fatalf("commands = %#v", commands)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("plist still exists: %v", err)
	}
	if len(runner.calls) != 1 || runner.calls[0].args[0] != "bootout" {
		t.Fatalf("launchctl calls = %#v", runner.calls)
	}

	// Uninstalling again is harmless.
	if _, err := Uninstall(opts); err != nil {
		t.Fatalf("second Uninstall: %v", err)
	}
}

func TestStatusUsesLaunchctlWithoutTouchingIt(t *testing.T) {
	opts := testOptions(t)
	runner := &fakeRunner{}
	opts.Runner = runner
	if _, _, err := Install(opts); err != nil {
		t.Fatalf("Install: %v", err)
	}
	runner.calls = nil

	report, err := Status(opts)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !report.PlistExists || !report.Loaded {
		t.Fatalf("report = %+v", report)
	}
	if len(runner.calls) != 1 || runner.calls[0].args[0] != "print" {
		t.Fatalf("calls = %#v", runner.calls)
	}

	// No plist, print fails, list fails: not loaded.
	empty := testOptions(t)
	empty.Runner = &fakeRunner{fn: func(string, ...string) ([]byte, error) {
		return nil, errors.New("not found")
	}}
	report, err = Status(empty)
	if err != nil {
		t.Fatalf("Status missing: %v", err)
	}
	if report.PlistExists || report.Loaded {
		t.Fatalf("report = %+v, want missing and unloaded", report)
	}
}

func TestStatusFallsBackToList(t *testing.T) {
	opts := testOptions(t)
	opts.Runner = &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "print" {
			return nil, errors.New("unsupported")
		}
		return []byte("1234\t0\tgatehouse"), nil
	}}
	report, err := Status(opts)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !report.Loaded {
		t.Fatalf("report = %+v, want loaded", report)
	}
}

func TestStatusToleratesUnreadablePlist(t *testing.T) {
	opts := testOptions(t)
	opts.Stat = func(string) (os.FileInfo, error) { return nil, os.ErrPermission }
	opts.Runner = &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		return []byte("\tpid = 42\n\tstate = running\n"), nil
	}}

	report, err := Status(opts)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if report.PlistExists || report.PlistVisible {
		t.Fatalf("report = %+v, want plist not visible", report)
	}
	if !report.Loaded {
		t.Fatalf("report = %+v, want launchd loaded", report)
	}
}

func TestRestartKickstartsLoadedJob(t *testing.T) {
	opts := testOptions(t)
	opts.RestartTimeout = time.Second
	kicked := false
	opts.Runner = &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		switch {
		case len(args) > 0 && args[0] == "print" && !kicked:
			return []byte("\tpid = 111\n\tprogram = " + opts.Executable + "\n\tstate = running\n"), nil
		case len(args) > 1 && args[0] == "kickstart":
			kicked = true
			return nil, nil
		case len(args) > 0 && args[0] == "print":
			return []byte("\tpid = 222\n\tprogram = " + opts.Executable + "\n\tstate = running\n"), nil
		}
		return nil, nil
	}}

	result, commands, err := Restart(opts)
	if err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if !result.Loaded || result.Pid != 222 || result.Program != opts.Executable {
		t.Fatalf("result = %+v", result)
	}
	if len(commands) != 1 || !strings.Contains(commands[0], "kickstart -k gui/501/gatehouse") {
		t.Fatalf("commands = %#v", commands)
	}
	if len(opts.Runner.(*fakeRunner).calls) != 3 {
		t.Fatalf("calls = %#v, want print/kickstart/print", opts.Runner.(*fakeRunner).calls)
	}
}

func TestRestartBootstrapsWhenNotLoaded(t *testing.T) {
	opts := testOptions(t)
	opts.RestartTimeout = time.Second
	if err := os.MkdirAll(opts.LaunchAgentsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.LaunchAgentsDir, PlistName), []byte("<plist/>"), 0o644); err != nil {
		t.Fatal(err)
	}
	bootstrapped := false
	opts.Runner = &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		switch {
		case len(args) > 0 && (args[0] == "print" || args[0] == "list") && !bootstrapped:
			return nil, errors.New("not loaded")
		case len(args) > 0 && args[0] == "bootstrap":
			bootstrapped = true
			return nil, nil
		case len(args) > 0 && args[0] == "print":
			return []byte("\tpid = 333\n\tstate = running\n"), nil
		}
		return nil, nil
	}}

	result, commands, err := Restart(opts)
	if err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if !result.Loaded || result.Pid != 333 {
		t.Fatalf("result = %+v", result)
	}
	if len(commands) != 2 || !strings.Contains(commands[0], "bootstrap") || !strings.Contains(commands[1], "enable") {
		t.Fatalf("commands = %#v", commands)
	}
}

func TestRestartMissingPlistExplainsInstall(t *testing.T) {
	opts := testOptions(t)
	opts.Runner = &fakeRunner{fn: func(string, ...string) ([]byte, error) {
		return nil, errors.New("not loaded")
	}}

	_, _, err := Restart(opts)
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("Restart err = %v, want not installed", err)
	}
}

func TestRestartRefusesInsideJobUnlessForced(t *testing.T) {
	t.Setenv("XPC_SERVICE_NAME", Label)
	opts := testOptions(t)
	opts.RestartTimeout = time.Second
	kicked := false
	runner := &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		switch {
		case len(args) > 1 && args[0] == "kickstart":
			kicked = true
			return nil, nil
		case kicked:
			return []byte("\tpid = 777\n\tstate = running\n"), nil
		}
		return []byte("\tpid = 444\n\tstate = running\n"), nil
	}}
	opts.Runner = runner

	if _, _, err := Restart(opts); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("Restart err = %v, want refusal", err)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("refused restart ran commands: %#v", runner.calls)
	}

	opts.Force = true
	result, _, err := Restart(opts)
	if err != nil {
		t.Fatalf("forced Restart: %v", err)
	}
	if result.Pid != 777 {
		t.Fatalf("result = %+v", result)
	}
}

func TestRestartDryRunRunsNothing(t *testing.T) {
	t.Setenv("GATEHOUSE_STEP", "1")
	opts := testOptions(t)
	opts.DryRun = true
	runner := &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		return []byte("\tpid = 555\n\tstate = running\n"), nil
	}}
	opts.Runner = runner

	_, commands, err := Restart(opts)
	if err != nil {
		t.Fatalf("Restart dry run: %v", err)
	}
	if len(commands) != 1 || !strings.Contains(commands[0], "kickstart -k") {
		t.Fatalf("commands = %#v", commands)
	}
	if len(runner.calls) == 0 || runner.calls[0].args[0] != "print" {
		t.Fatalf("calls = %#v", runner.calls)
	}
	for _, call := range runner.calls {
		if call.args[0] != "print" && call.args[0] != "list" {
			t.Fatalf("dry run ran %#v", call)
		}
	}
}

func TestRestartTimesOutWithoutNewPID(t *testing.T) {
	opts := testOptions(t)
	opts.RestartTimeout = 50 * time.Millisecond
	opts.Runner = &fakeRunner{fn: func(name string, args ...string) ([]byte, error) {
		return []byte("\tpid = 666\n\tstate = running\n"), nil
	}}

	_, _, err := Restart(opts)
	if err == nil || !strings.Contains(err.Error(), "did not report a new pid") {
		t.Fatalf("Restart err = %v, want timeout", err)
	}
}

func TestParseJob(t *testing.T) {
	pid, program := parseJob([]byte("\tstate = running\n\tpid = 24733\n\tprogram = /Users/x/gatehouse\n"))
	if pid != 24733 || program != "/Users/x/gatehouse" {
		t.Fatalf("parseJob = %d, %q", pid, program)
	}
}

func TestNonDarwinReturnsClearError(t *testing.T) {
	opts := testOptions(t)
	opts.Platform = "linux"
	opts.Runner = &fakeRunner{}

	if _, err := Plist(opts); err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Fatalf("Plist err = %v", err)
	}
	if _, err := PathsFor(opts); err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Fatalf("PathsFor err = %v", err)
	}
	if _, _, err := Install(opts); err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Fatalf("Install err = %v", err)
	}
	if _, err := Uninstall(opts); err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Fatalf("Uninstall err = %v", err)
	}
	if _, err := Status(opts); err == nil || !strings.Contains(err.Error(), "darwin") {
		t.Fatalf("Status err = %v", err)
	}
}

func TestInstallRejectsInvalidPort(t *testing.T) {
	opts := testOptions(t)
	opts.Port = "not-a-port"
	if _, _, err := Install(opts); err == nil || !strings.Contains(err.Error(), "invalid port") {
		t.Fatalf("Install err = %v", err)
	}
}
