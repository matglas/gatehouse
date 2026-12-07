package ui

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/matglas/gatehouse/internal/config"
	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/passphrase"
)

// configFormLimit bounds the save form. It carries three short fields and at
// most one passphrase, so anything larger is malformed or hostile.
const configFormLimit = 16 * 1024

// handleConfigPage renders the loopback-only configuration form. A non-loopback
// peer is refused before any value is read: wider binding is a local decision,
// never a remote one.
func (s *Server) handleConfigPage(w http.ResponseWriter, r *http.Request, status int, message string) {
	if !isLocalAddr(remoteIP(r)) {
		http.Error(w, "configuration is loopback only", http.StatusForbidden)
		return
	}
	data := s.configPageData(r)
	data.ConfigNotice = strings.TrimSpace(r.URL.Query().Get("flash"))
	if message != "" {
		if data.ConfigError != "" {
			data.ConfigError = message + " " + data.ConfigError
		} else {
			data.ConfigError = message
		}
	}
	s.render(w, status, "config.html", data)
}

// handleConfigSave validates, persists, and applies a configuration change.
//
// A listen-address change is a deliberate exposure decision: it requires the
// loopback peer, a CSRF token, and the shared passphrase. A profile-only change
// needs neither a restart nor a proof; it applies to new requests immediately.
func (s *Server) handleConfigSave(w http.ResponseWriter, r *http.Request) {
	if !isLocalAddr(remoteIP(r)) {
		http.Error(w, "configuration is loopback only", http.StatusForbidden)
		return
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	r.Body = http.MaxBytesReader(w, r.Body, configFormLimit)
	if err := r.ParseForm(); err != nil {
		s.handleConfigPage(w, r, http.StatusBadRequest, "The form could not be read; reload and try again.")
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderRefused(w, r)
		return
	}

	host := config.NormalizeHost(r.PostForm.Get("host"))
	portRaw := strings.TrimSpace(r.PostForm.Get("port"))
	profile := strings.TrimSpace(r.PostForm.Get("profile"))
	secret := r.PostForm.Get("passphrase")

	if err := config.ValidateHost(host); err != nil {
		s.handleConfigPage(w, r, http.StatusBadRequest, "Host: "+err.Error()+".")
		return
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil {
		s.handleConfigPage(w, r, http.StatusBadRequest, "Port must be a whole number between 1 and 65535.")
		return
	}
	if err := config.ValidatePort(port); err != nil {
		s.handleConfigPage(w, r, http.StatusBadRequest, "Port: "+err.Error()+".")
		return
	}
	if err := config.ValidateProfileName(profile); err != nil {
		s.handleConfigPage(w, r, http.StatusBadRequest, "Profile: "+err.Error()+".")
		return
	}
	if !s.profileInstalled(profile) {
		s.handleConfigPage(w, r, http.StatusBadRequest, fmt.Sprintf(
			"Profile %q is not installed under %s. Add the profile first, then reload this page.",
			profile, core.HomeShort(s.cfg.ProfileDir)))
		return
	}
	if s.cfg.Dev && !config.IsLoopback(host) {
		s.handleConfigPage(w, r, http.StatusBadRequest,
			"Dev mode refuses a non-loopback host; use 127.0.0.1, ::1, or localhost.")
		return
	}

	curHost, curPort := s.listenAddr()
	curProfile := s.store.Profile()
	addrChanged := host != curHost || port != curPort
	profileChanged := profile != curProfile
	if !addrChanged && !profileChanged {
		redirect(w, "/config", "no changes")
		return
	}

	if addrChanged {
		if !s.passphraseEnrolled() {
			s.handleConfigPage(w, r, http.StatusForbidden,
				"Changing the listening address requires the shared passphrase. Set it first in Terminal outside nono with `gatehouse-passphrase set`.")
			return
		}
		if s.passphraseRateLimited(remoteIP(r)) {
			s.handleConfigPage(w, r, http.StatusTooManyRequests,
				"Too many passphrase attempts; wait five minutes and try again.")
			return
		}
		matches, err := passphrase.VerifyFile(s.store.Paths().Passphrase, secret)
		if err != nil {
			s.handleConfigPage(w, r, http.StatusForbidden,
				"No usable shared passphrase is enrolled; run `gatehouse-passphrase set` first.")
			return
		}
		if !matches {
			s.handleConfigPage(w, r, http.StatusUnauthorized,
				"Passphrase rejected. The address was not changed.")
			return
		}
	}

	var pending *pendingListeners
	if addrChanged {
		pending, err = prebindListeners(host, port)
		if err != nil {
			// A same-port host change overlaps the live listener, so it cannot
			// be pre-bound. start() binds it after the old generation closes
			// and falls back to the previous address if that bind fails.
			if port == curPort && errors.Is(err, syscall.EADDRINUSE) {
				log.Printf("gatehouse: config: cannot pre-bind %s (%v); will bind after restart", net.JoinHostPort(host, strconv.Itoa(port)), err)
				pending = nil
			} else {
				s.handleConfigPage(w, r, http.StatusConflict, fmt.Sprintf(
					"Cannot listen on %s: %v. Nothing was changed.",
					net.JoinHostPort(host, strconv.Itoa(port)), err))
				return
			}
		}
	}

	root := s.store.Paths().Root
	if err := config.Write(root, config.NewFile(host, port, profile)); err != nil {
		pending.close()
		log.Printf("gatehouse: config: save: %v", err)
		s.handleConfigPage(w, r, http.StatusInternalServerError,
			"Could not save the configuration. Nothing was changed.")
		return
	}

	if profileChanged {
		s.store.SetProfile(profile)
	}
	s.journalConfigChange(curHost, curPort, curProfile, host, port, profile)

	if !addrChanged {
		redirect(w, "/config", "default nono profile updated to "+profile)
		return
	}

	st := s.currentRun()
	if st == nil {
		// Saved but nothing is serving this generation; the next start reads
		// the file. The pre-bound listeners are not adopted by this process.
		pending.close()
		redirect(w, "/config", "saved; restart serve to apply the new listening address")
		return
	}

	s.setListenAddr(host, port)
	s.stashPending(pending)

	data := s.configPageData(r)
	data.ConfigApplied = true
	data.ConfigOldAddr = displayListenAddr(curHost, curPort)
	data.ConfigNewURL = "http://" + net.JoinHostPort(browsableHost(host), strconv.Itoa(port)) + "/config"
	s.render(w, http.StatusOK, "config.html", data)

	if !s.requestRestart(st) {
		log.Printf("gatehouse: config: restart was not scheduled; the next start will use the saved address")
	}
}

// configPageData builds the render context from the running values and the
// saved overlay.
func (s *Server) configPageData(r *http.Request) pageData {
	root := s.store.Paths().Root
	host, port := s.listenAddr()

	data := s.basePage(r, "Configuration", "config", cspHTML)
	data.ConfigPath = core.HomeShort(config.Path(root))
	data.ConfigHost = host
	data.ConfigPort = strconv.Itoa(port)
	data.ConfigProfile = s.store.Profile()
	data.ConfigProfiles = s.installedProfiles(data.ConfigProfile)
	data.ConfigBoundAddr = s.Addr()
	data.ConfigNonLoopback = !config.IsLoopback(host)
	data.ConfigDev = s.cfg.Dev
	data.ConfigPassphrase = s.passphraseEnrolled()

	s.listenMu.Lock()
	bindWarn := s.bindWarn
	s.listenMu.Unlock()
	if bindWarn != "" {
		data.ConfigError = bindWarn
	}

	resolved, saved, err := config.Resolve(root, config.EnvFromOS())
	if err != nil {
		if data.ConfigError != "" {
			data.ConfigError += " "
		}
		data.ConfigError += "The saved configuration could not be read: " + err.Error()
		return data
	}
	data.ConfigHostSource = sourceLabel(resolved.HostSource)
	data.ConfigPortSource = sourceLabel(resolved.PortSource)
	data.ConfigProfileSource = sourceLabel(resolved.ProfileSource)

	savedHost, savedPort := resolved.Host, resolved.Port
	if saved.Host != "" {
		savedHost = saved.Host
	}
	if saved.Port != nil {
		savedPort = *saved.Port
	}
	data.ConfigSavedHost = savedHost
	data.ConfigSavedPort = strconv.Itoa(savedPort)
	data.ConfigMismatch = savedHost != host || savedPort != port
	return data
}

// installedProfiles returns the strict dropdown choices: the profiles actually
// installed under the nono profile directory, plus the current value so a
// profile removed from disk stays visible.
func (s *Server) installedProfiles(current string) []string {
	out := config.Profiles(s.cfg.ProfileDir)
	found := false
	for _, p := range out {
		if p == current {
			found = true
			break
		}
	}
	if current != "" && !found {
		out = append(out, current)
	}
	sort.Strings(out)
	return out
}

func (s *Server) profileInstalled(name string) bool {
	for _, p := range s.installedProfiles(s.store.Profile()) {
		if p == name {
			return true
		}
	}
	return false
}

func (s *Server) journalConfigChange(oldHost string, oldPort int, oldProfile, host string, port int, profile string) {
	payload := make(map[string]any)
	if oldHost != host || oldPort != port {
		payload["listen"] = map[string]any{
			"from": net.JoinHostPort(oldHost, strconv.Itoa(oldPort)),
			"to":   net.JoinHostPort(host, strconv.Itoa(port)),
		}
	}
	if oldProfile != profile {
		payload["profile"] = map[string]any{"from": oldProfile, "to": profile}
	}
	if len(payload) == 0 {
		return
	}
	if _, err := s.store.Journal(core.JournalEntry{
		Type:    "config.change",
		Actor:   "human:" + s.cfg.User,
		Subject: "config",
		Payload: payload,
	}); err != nil {
		log.Printf("gatehouse: config: journal: %v", err)
	}
}

// prebindListeners proves the new address is bindable before the current
// generation is torn down. For a non-loopback host it also binds the loopback
// companion the running server would create.
func prebindListeners(host string, port int) (*pendingListeners, error) {
	primary, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	p := &pendingListeners{host: host, port: port, primary: primary}
	if hostNeedsLoopback(host) {
		_, actual, splitErr := net.SplitHostPort(primary.Addr().String())
		if splitErr == nil {
			loop, loopErr := net.Listen("tcp", net.JoinHostPort("127.0.0.1", actual))
			if loopErr != nil {
				log.Printf("gatehouse: config: loopback companion on 127.0.0.1:%s failed: %v", actual, loopErr)
			} else {
				p.loopback = loop
			}
		}
	}
	return p, nil
}

func sourceLabel(src config.Source) string {
	switch src {
	case config.SourceConfig:
		return "saved config"
	case config.SourceEnv:
		return "environment"
	default:
		return "default"
	}
}

// browsableHost turns a wildcard bind into an address a browser can open.
func browsableHost(host string) string {
	switch config.NormalizeHost(host) {
	case "", "0.0.0.0", "::", "localhost":
		return "localhost"
	}
	return config.NormalizeHost(host)
}

func displayListenAddr(host string, port int) string {
	switch config.NormalizeHost(host) {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
