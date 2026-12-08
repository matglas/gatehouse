package ui

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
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

	hostRaw := r.PostForm.Get("host")
	portRaw := strings.TrimSpace(r.PostForm.Get("port"))
	profile := strings.TrimSpace(r.PostForm.Get("profile"))
	secret := r.PostForm.Get("passphrase")
	notify := r.PostForm.Get("notify") != ""

	hosts, err := config.NormalizeHosts(hostRaw)
	if err != nil {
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
	if !s.profileAvailable(r.Context(), profile) {
		s.handleConfigPage(w, r, http.StatusBadRequest, fmt.Sprintf(
			"Profile %q is not available to nono. Pick a profile from `nono profile list` and reload this page.", profile))
		return
	}
	if s.cfg.Dev && !config.AllLoopback(hosts) {
		s.handleConfigPage(w, r, http.StatusBadRequest,
			"Dev mode refuses a non-loopback host; use 127.0.0.1, ::1, or localhost.")
		return
	}

	curHosts, curPort := s.listenHosts()
	curProfile := s.store.Profile()
	curNotify := s.cfg.Notifier != nil && s.cfg.Notifier.Enabled()
	addrChanged := !sameHosts(hosts, curHosts) || port != curPort
	profileChanged := profile != curProfile
	notifyChanged := notify != curNotify
	if !addrChanged && !profileChanged && !notifyChanged {
		redirect(w, "/config", "no changes")
		return
	}
	if notify {
		if s.cfg.Notifier == nil {
			s.handleConfigPage(w, r, http.StatusBadRequest,
				"The native notifier is not available in this build.")
			return
		}
		if !s.cfg.Notifier.Available() {
			s.handleConfigPage(w, r, http.StatusBadRequest, fmt.Sprintf(
				"The native notifier is not installed: %s. Build it with `make notify` or install `gatehouse-notify` next to `gatehouse`.",
				s.cfg.Notifier.Detail()))
			return
		}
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
		pending, err = prebindListeners(hosts, port)
		if err != nil {
			// A same-port host change overlaps the live listener, so it cannot
			// be pre-bound. start() binds it after the old generation closes
			// and falls back to the previous address set if that bind fails.
			if port == curPort && errors.Is(err, syscall.EADDRINUSE) {
				log.Printf("gatehouse: config: cannot pre-bind %s (%v); will bind after restart", hostListAddr(hosts, port), err)
				pending = nil
			} else {
				s.handleConfigPage(w, r, http.StatusConflict, fmt.Sprintf(
					"Cannot listen on %s: %v. Nothing was changed.",
					hostListAddr(hosts, port), err))
				return
			}
		}
	}

	root := s.store.Paths().Root
	if notifyChanged && s.cfg.Notifier != nil {
		if err := s.cfg.Notifier.SetEnabled(notify); err != nil {
			pending.close()
			log.Printf("gatehouse: config: notifier: %v", err)
			s.handleConfigPage(w, r, http.StatusInternalServerError,
				"The native notifier did not start; nothing was changed: "+err.Error())
			return
		}
	}
	rollbackNotify := func() {
		if notifyChanged && s.cfg.Notifier != nil {
			if err := s.cfg.Notifier.SetEnabled(curNotify); err != nil {
				log.Printf("gatehouse: config: restore notifier: %v", err)
			}
		}
	}
	saved, _, err := config.Read(root)
	if err != nil {
		pending.close()
		rollbackNotify()
		s.handleConfigPage(w, r, http.StatusInternalServerError,
			"Could not read the saved configuration. Nothing was changed.")
		return
	}
	saved.Host = strings.Join(hosts, ",")
	saved.Port = &port
	saved.Profile = profile
	saved.Notify = &notify
	if err := config.Write(root, saved); err != nil {
		pending.close()
		rollbackNotify()
		log.Printf("gatehouse: config: save: %v", err)
		s.handleConfigPage(w, r, http.StatusInternalServerError,
			"Could not save the configuration. Nothing was changed.")
		return
	}

	if profileChanged {
		s.store.SetProfile(profile)
	}
	s.journalConfigChange(curHosts, curPort, curProfile, curNotify, hosts, port, profile, notify)

	if !addrChanged {
		switch {
		case profileChanged && notifyChanged:
			redirect(w, "/config", fmt.Sprintf(
				"default nono profile updated to %s; native notifier %s", profile, onOff(notify)))
		case profileChanged:
			redirect(w, "/config", "default nono profile updated to "+profile)
		default:
			redirect(w, "/config", "native notifier "+onOff(notify))
		}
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

	s.setListenHosts(hosts, port)
	s.stashPending(pending)

	data := s.configPageData(r)
	data.ConfigApplied = true
	data.ConfigOldAddr = hostListAddr(curHosts, curPort)
	data.ConfigNewURL = "http://" + net.JoinHostPort(browsableHost(hosts[0]), strconv.Itoa(port)) + "/config"
	s.render(w, http.StatusOK, "config.html", data)

	if !s.requestRestart(st) {
		log.Printf("gatehouse: config: restart was not scheduled; the next start will use the saved address")
	}
}

// configPageData builds the render context from the running values and the
// saved overlay.
func (s *Server) configPageData(r *http.Request) pageData {
	root := s.store.Paths().Root
	hosts, port := s.listenHosts()

	data := s.basePage(r, "Configuration", "config", cspHTML)
	data.ConfigPath = core.HomeShort(config.Path(root))
	data.ConfigHost = strings.Join(hosts, ",")
	data.ConfigPort = strconv.Itoa(port)
	data.ConfigProfile = s.store.Profile()
	profiles, profileNote := s.profileChoices(r.Context(), data.ConfigProfile)
	data.ConfigProfiles = profiles
	data.ConfigProfileNote = profileNote
	data.ConfigBoundAddr = strings.Join(s.Addrs(), ", ")
	data.ConfigNonLoopback = !config.AllLoopback(hosts)
	data.ConfigDev = s.cfg.Dev
	data.ConfigPassphrase = s.passphraseEnrolled()

	if s.cfg.Notifier != nil {
		data.ConfigNotify = s.cfg.Notifier.Enabled()
		data.ConfigNotifyAvailable = s.cfg.Notifier.Available()
		data.ConfigNotifyRunning = s.cfg.Notifier.Running()
		data.ConfigNotifyDetail = s.cfg.Notifier.Detail()
	} else {
		data.ConfigNotifyDetail = "not available in this build"
	}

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

	savedHosts := resolved.Hosts
	savedPort := resolved.Port
	if saved.Port != nil {
		savedPort = *saved.Port
	}
	data.ConfigSavedHost = strings.Join(savedHosts, ",")
	data.ConfigSavedPort = strconv.Itoa(savedPort)
	data.ConfigMismatch = !sameHosts(savedHosts, hosts) || savedPort != port
	return data
}

// profileChoices returns the profile dropdown values and an optional note when
// discovery fell back to the profile directory. The current value is always
// included so a profile removed from disk stays visible and re-selectable.
func (s *Server) profileChoices(ctx context.Context, current string) ([]config.Profile, string) {
	var (
		profiles []config.Profile
		err      error
	)
	if s.cfg.ProfileLister != nil {
		profiles, err = s.cfg.ProfileLister(ctx)
	} else {
		profiles, err = config.AvailableProfiles(ctx, s.cfg.ProfileDir)
	}
	if err != nil && len(profiles) == 0 {
		profiles = config.FallbackProfiles(s.cfg.ProfileDir)
	}

	out := make([]config.Profile, 0, len(profiles)+1)
	seen := make(map[string]bool, len(profiles)+1)
	for _, p := range profiles {
		if !p.Usable() || seen[p.Name] {
			continue
		}
		seen[p.Name] = true
		out = append(out, p)
	}
	if current != "" && config.ValidateProfileName(current) == nil && !seen[current] {
		seen[current] = true
		out = append(out, config.Profile{Name: current})
	}

	note := ""
	if err != nil {
		note = "Could not list profiles with nono (" + err.Error() +
			"); showing the profile directory and the built-in default. Other built-in profiles may be missing."
	}
	return out, note
}

func (s *Server) profileAvailable(ctx context.Context, name string) bool {
	profiles, _ := s.profileChoices(ctx, s.store.Profile())
	for _, p := range profiles {
		if p.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) journalConfigChange(oldHosts []string, oldPort int, oldProfile string, oldNotify bool, hosts []string, port int, profile string, notify bool) {
	payload := make(map[string]any)
	if !sameHosts(oldHosts, hosts) || oldPort != port {
		payload["listen"] = map[string]any{
			"from": hostListAddr(oldHosts, oldPort),
			"to":   hostListAddr(hosts, port),
		}
	}
	if oldProfile != profile {
		payload["profile"] = map[string]any{"from": oldProfile, "to": profile}
	}
	if oldNotify != notify {
		payload["notify"] = map[string]any{"from": oldNotify, "to": notify}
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

func onOff(on bool) string {
	if on {
		return "enabled"
	}
	return "disabled"
}

// prebindListeners proves the new address set is bindable before the current
// generation is torn down. It includes the loopback companion the running
// server would create for a non-loopback-only set.
func prebindListeners(hosts []string, port int) (*pendingListeners, error) {
	listeners, err := bindAll(withLoopbackCompanion(hosts), port)
	if err != nil {
		return nil, err
	}
	return &pendingListeners{hosts: hosts, port: port, listeners: listeners}, nil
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

func hostListAddr(hosts []string, port int) string {
	if len(hosts) == 1 {
		host := hosts[0]
		switch host {
		case "", "0.0.0.0", "::":
			host = "127.0.0.1"
		}
		return net.JoinHostPort(host, strconv.Itoa(port))
	}
	return strings.Join(hosts, ",") + ":" + strconv.Itoa(port)
}
