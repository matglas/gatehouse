package ui

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/core"
	"github.com/matglas/gatehouse/internal/vault"
)

const (
	vaultSessionCookieName = "gatehouse_vault"
	vaultSessionTTL        = 30 * time.Minute
	vaultRateHits          = 5
	vaultRateWindow        = 5 * time.Minute
	vaultMaxBody           = 64 * 1024
)

type secretOption struct {
	ID       string
	Label    string
	Selected bool
}

type inputRow struct {
	Name           string
	Type           string
	Label          string
	Description    string
	Constraint     string
	Value          string
	HasValue       bool
	IsPassword     bool
	Options        []secretOption
	SelectedSecret string
	Missing        bool
}

type secretRow struct {
	ID          string
	Label       string
	Note        string
	Created     int64
	Expires     int64
	State       string
	ReservedFor string
	Inserted    string
	CanDelete   bool
}

/* ── vault sessions ────────────────────────────────────── */

func (s *Server) newVaultSession() string {
	id := randomToken(32)
	expires := time.Now().Add(vaultSessionTTL)
	s.vaultSessionMu.Lock()
	if s.vaultSessions == nil {
		s.vaultSessions = make(map[string]time.Time)
	}
	for k, exp := range s.vaultSessions {
		if time.Now().After(exp) {
			delete(s.vaultSessions, k)
		}
	}
	s.vaultSessions[id] = expires
	s.vaultSessionMu.Unlock()
	return id
}

func (s *Server) setVaultCookie(w http.ResponseWriter, r *http.Request, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     vaultSessionCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(vaultSessionTTL.Seconds()),
		Expires:  time.Now().Add(vaultSessionTTL),
	})
}

func (s *Server) clearVaultCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     vaultSessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(1, 0),
	})
}

func (s *Server) hasVaultSession(r *http.Request) bool {
	cookie, err := r.Cookie(vaultSessionCookieName)
	if err != nil || cookie.Value == "" {
		return false
	}
	if s.store.VaultLocked() {
		return false
	}
	now := time.Now()
	s.vaultSessionMu.Lock()
	defer s.vaultSessionMu.Unlock()
	exp, ok := s.vaultSessions[cookie.Value]
	if !ok || now.After(exp) {
		if ok {
			delete(s.vaultSessions, cookie.Value)
		}
		return false
	}
	return true
}

func (s *Server) clearVaultSession(r *http.Request) {
	cookie, err := r.Cookie(vaultSessionCookieName)
	if err != nil || cookie.Value == "" {
		return
	}
	s.vaultSessionMu.Lock()
	delete(s.vaultSessions, cookie.Value)
	s.vaultSessionMu.Unlock()
}

func (s *Server) dropVaultSessions() {
	s.vaultSessionMu.Lock()
	s.vaultSessions = nil
	s.vaultSessionMu.Unlock()
}

func (s *Server) vaultRateLimited(ip string) bool {
	if ip == "" {
		ip = "loopback"
	}
	now := time.Now()
	s.vaultRateMu.Lock()
	defer s.vaultRateMu.Unlock()
	if s.vaultRate == nil {
		s.vaultRate = make(map[string][]time.Time)
	}
	hits := s.vaultRate[ip]
	kept := make([]time.Time, 0, len(hits)+1)
	for _, at := range hits {
		if now.Sub(at) < vaultRateWindow {
			kept = append(kept, at)
		}
	}
	if len(kept) >= vaultRateHits {
		s.vaultRate[ip] = kept
		return true
	}
	kept = append(kept, now)
	s.vaultRate[ip] = kept
	return false
}

func (s *Server) requireVaultSession(w http.ResponseWriter, r *http.Request) bool {
	if s.hasVaultSession(r) {
		return true
	}
	redirect(w, "/vault", "unlock the vault first")
	return false
}

/* ── vault page ────────────────────────────────────────── */

func (s *Server) handleVault(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.renderVault(w, r, http.StatusOK, "")
	case http.MethodPost:
		// The vault setup/unlock forms post to dedicated paths; reject a bare
		// POST so no mutating work happens without an explicit action.
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleVaultSetup(w http.ResponseWriter, r *http.Request) {
	if !isLocalAddr(remoteIP(r)) {
		http.Error(w, "vault setup is loopback only", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, vaultMaxBody)
	if err := r.ParseForm(); err != nil {
		s.renderVault(w, r, http.StatusBadRequest, "the vault form could not be read; reload and try again")
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderVault(w, r, http.StatusForbidden, "your form expired; reload and try again")
		return
	}
	if s.store.VaultInitialized() {
		s.renderVault(w, r, http.StatusConflict, "the vault is already initialized; unlock it with its vault passphrase")
		return
	}
	if s.vaultRateLimited(remoteIP(r)) {
		s.renderVault(w, r, http.StatusTooManyRequests, "too many vault attempts; try again later")
		return
	}
	secret := r.PostForm.Get("passphrase")
	if secret != r.PostForm.Get("confirm") {
		s.renderVault(w, r, http.StatusBadRequest, "the vault passphrases do not match")
		return
	}
	if err := vault.UnlockSecretValid(secret); err != nil {
		s.renderVault(w, r, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.store.InitializeVault(secret, s.cfg.User); err != nil {
		log.Printf("gatehouse: initialize vault: %v", err)
		s.renderVault(w, r, http.StatusInternalServerError, "could not initialize the vault")
		return
	}
	s.setVaultCookie(w, r, s.newVaultSession())
	redirect(w, "/vault", "vault initialized and unlocked")
}

func (s *Server) handleVaultUnlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, vaultMaxBody)
	if err := r.ParseForm(); err != nil {
		s.renderVault(w, r, http.StatusBadRequest, "the vault form could not be read; reload and try again")
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderVault(w, r, http.StatusForbidden, "your form expired; reload and try again")
		return
	}
	if !s.store.VaultInitialized() {
		s.renderVault(w, r, http.StatusConflict, "the vault has not been initialized yet")
		return
	}
	if s.vaultRateLimited(remoteIP(r)) {
		s.renderVault(w, r, http.StatusTooManyRequests, "too many vault attempts; try again later")
		return
	}
	if err := s.store.UnlockVault(r.PostForm.Get("passphrase"), s.cfg.User); err != nil {
		msg := "could not unlock the vault"
		if errors.Is(err, vault.ErrWrongPassphrase) {
			msg = "vault unlock secret rejected"
		}
		s.renderVault(w, r, http.StatusForbidden, msg)
		return
	}
	s.setVaultCookie(w, r, s.newVaultSession())
	redirect(w, "/vault", "vault unlocked")
}

func (s *Server) handleVaultLock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, vaultMaxBody)
	if err := r.ParseForm(); err != nil {
		s.renderVault(w, r, http.StatusBadRequest, "the vault form could not be read; reload and try again")
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderVault(w, r, http.StatusForbidden, "your form expired; reload and try again")
		return
	}
	if !s.hasVaultSession(r) {
		redirect(w, "/vault", "unlock the vault first")
		return
	}
	s.store.LockVault(s.cfg.User)
	s.dropVaultSessions()
	s.clearVaultCookie(w, r)
	redirect(w, "/vault", "vault locked")
}

func (s *Server) renderVault(w http.ResponseWriter, r *http.Request, status int, message string) {
	data := s.basePage(r, "Vault", "vault", cspHTML)
	data.Flash = message
	data.VaultInitialized = s.store.VaultInitialized()
	data.VaultUnlocked = s.store.VaultUnlocked() && s.hasVaultSession(r)
	data.VaultMinLength = vault.MinPassphraseLength
	data.VaultLocal = isLocalAddr(remoteIP(r))
	s.render(w, status, "vault.html", data)
}

/* ── secrets page ──────────────────────────────────────── */

func (s *Server) handleSecrets(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if !s.requireVaultSession(w, r) {
			return
		}
		s.renderSecrets(w, r, http.StatusOK, "")
	case http.MethodPost:
		if !s.requireVaultSession(w, r) {
			return
		}
		s.handleSecretCreate(w, r)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleSecretCreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, vaultMaxBody)
	if err := r.ParseForm(); err != nil {
		s.renderSecrets(w, r, http.StatusBadRequest, "the secret form could not be read; reload and try again")
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderSecrets(w, r, http.StatusForbidden, "your form expired; reload and try again")
		return
	}
	expiresIn := strings.TrimSpace(r.PostForm.Get("expires_in"))
	if expiresIn == "" {
		s.renderSecrets(w, r, http.StatusBadRequest, "an expiry is required (for example 15m, 1h, or 300s)")
		return
	}
	seconds, err := core.ParseSeconds(expiresIn, 0)
	if err != nil || seconds <= 0 {
		s.renderSecrets(w, r, http.StatusBadRequest, "expiry must be a positive duration such as 15m, 1h, or 300s")
		return
	}
	if seconds > 365*24*3600 {
		s.renderSecrets(w, r, http.StatusBadRequest, "expiry is too far in the future")
		return
	}
	value := []byte(r.PostForm.Get("value"))
	defer vault.SecureZero(value)
	if len(value) == 0 {
		s.renderSecrets(w, r, http.StatusBadRequest, "a value is required")
		return
	}
	expiresAt := time.Now().UnixMilli() + int64(seconds)*1000
	meta, err := s.store.CreateSecret(r.PostForm.Get("label"), r.PostForm.Get("note"), value, expiresAt, s.cfg.User)
	if err != nil {
		if errors.Is(err, vault.ErrLocked) {
			s.dropVaultSessions()
			s.clearVaultCookie(w, r)
			redirect(w, "/vault", "vault locked")
			return
		}
		s.renderSecrets(w, r, http.StatusBadRequest, "could not create the secret: "+err.Error())
		return
	}
	redirect(w, "/secrets", "secret created · "+meta.Label+" · value is not shown again")
}

func (s *Server) handleSecretDelete(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.requireVaultSession(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		s.renderRefused(w, r)
		return
	}
	if !s.csrfValid(r.PostForm.Get("csrf")) {
		s.renderRefused(w, r)
		return
	}
	ok, err := s.store.DeleteSecret(id, s.cfg.User)
	if err != nil {
		if errors.Is(err, vault.ErrNotPending) {
			redirect(w, "/secrets", "refused: a reserved secret cannot be deleted")
			return
		}
		if errors.Is(err, vault.ErrInvalidID) {
			redirect(w, "/secrets", "refused: bad secret id")
			return
		}
		redirect(w, "/secrets", "refused: could not delete the secret: "+err.Error())
		return
	}
	if !ok {
		redirect(w, "/secrets", "that pending secret is already gone")
		return
	}
	redirect(w, "/secrets", "pending secret destroyed")
}

func (s *Server) renderSecrets(w http.ResponseWriter, r *http.Request, status int, message string) {
	list, err := s.store.ListSecrets()
	if err != nil {
		log.Printf("gatehouse: list secrets: %v", err)
		if message != "" {
			message += " · "
		}
		message += "could not list or clean up secrets: " + err.Error()
		list = nil
	}
	now := time.Now().UnixMilli()
	rows := make([]secretRow, 0, len(list))
	for _, m := range list {
		rows = append(rows, secretRow{
			ID:          m.ID,
			Label:       m.Label,
			Note:        m.Note,
			Created:     m.CreatedAt,
			Expires:     m.ExpiresAt,
			State:       string(m.State),
			ReservedFor: m.ReservedFor,
			Inserted:    core.Stamp(m.CreatedAt),
			CanDelete:   m.State == vault.StatePending && m.ExpiresAt > now,
		})
	}
	data := s.basePage(r, "Secrets", "secrets", cspHTML)
	data.Flash = message
	data.SecretRows = rows
	data.SecretsEmpty = len(rows) == 0
	s.render(w, status, "secrets.html", data)
}

/* ── approval input form rows ──────────────────────────── */

func (s *Server) buildInputRows(view core.Request, r *http.Request) []inputRow {
	if len(view.Inputs) == 0 {
		return nil
	}
	canSelect := s.hasVaultSession(r) && !s.store.VaultLocked()
	list, err := s.store.ListSecrets()
	if err != nil {
		log.Printf("gatehouse: list secrets for inputs: %v", err)
		list = nil
	}
	now := time.Now().UnixMilli()
	byID := make(map[string]vault.Meta, len(list))
	for _, m := range list {
		byID[m.ID] = m
	}
	rows := make([]inputRow, 0, len(view.Inputs))
	for _, spec := range view.Inputs {
		row := inputRow{
			Name:        spec.Name,
			Type:        string(spec.Type),
			Label:       spec.Label,
			Description: spec.Description,
			Constraint:  core.DescribeInputConstraint(spec),
			IsPassword:  spec.Type == core.InputPassword,
		}
		if spec.Type == core.InputPassword {
			selected := view.SecretBindings[spec.Name]
			row.SelectedSecret = selected
			if selected != "" {
				if meta, ok := byID[selected]; ok {
					row.HasValue = true
					row.Value = meta.Label
				}
				if meta, ok := byID[selected]; ok && meta.State == vault.StateReserved && meta.ReservedFor == view.ID && meta.ExpiresAt > 0 {
					row.Options = append(row.Options, secretOption{ID: selected, Label: meta.Label + " · reserved to this request", Selected: true})
				}
			}
			if canSelect {
				for _, m := range list {
					if m.State != vault.StatePending || m.ExpiresAt <= now {
						continue
					}
					row.Options = append(row.Options, secretOption{ID: m.ID, Label: m.Label, Selected: m.ID == selected})
				}
			}
			if len(row.Options) == 0 {
				row.Missing = true
			}
		} else {
			if v, ok := view.InputValues[spec.Name]; ok {
				row.HasValue = true
				row.Value = v
			} else {
				row.Missing = true
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// confirmInputs holds typed input values and secret selections parsed from an
// execution approval form without mutating the request.
type confirmInputs struct {
	Values    map[string]string
	Bindings  map[string]string
	HasFields bool
}

func parseConfirmInputs(r *http.Request, record *core.RequestRecord) confirmInputs {
	hasInputFields := false
	values := map[string]string{}
	hasValues := false
	bindings := map[string]string{}
	hasBindings := false
	for _, spec := range record.Inputs {
		if spec.Type == core.InputPassword {
			key := "secret_" + spec.Name
			if _, exists := r.PostForm[key]; exists {
				hasInputFields = true
				hasBindings = true
				if v := strings.TrimSpace(r.PostForm.Get(key)); v != "" {
					bindings[spec.Name] = v
				}
			}
			continue
		}
		key := "input_" + spec.Name
		if _, exists := r.PostForm[key]; exists {
			hasInputFields = true
			hasValues = true
			values[spec.Name] = r.PostForm.Get(key)
		}
	}
	out := confirmInputs{HasFields: hasInputFields}
	if !hasInputFields {
		return out
	}
	if hasValues {
		out.Values = values
	}
	if hasBindings {
		if bindings == nil {
			bindings = map[string]string{}
		}
		out.Bindings = bindings
	}
	return out
}

func nonEmptyBindings(bindings map[string]string) map[string]string {
	out := make(map[string]string, len(bindings))
	for name, id := range bindings {
		if id != "" {
			out[name] = id
		}
	}
	return out
}

func secretBindingsEqual(a, b map[string]string) bool {
	aa := nonEmptyBindings(a)
	bb := nonEmptyBindings(b)
	if len(aa) != len(bb) {
		return false
	}
	for k, v := range aa {
		if bv, ok := bb[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// confirmPlan is a validated prospective input revision and the invocation
// hash a proof ceremony must cover. Nothing is mutated until the proof and
// authorization checks complete.
type confirmPlan struct {
	Inputs        core.InputDraft
	InvocationSha string
}

// previewConfirmInputs validates submitted typed inputs and secret selections
// without mutating anything, returning the prospective revision and proof
// binding hash. A secret selection change requires a human vault session.
func (s *Server) previewConfirmInputs(w http.ResponseWriter, r *http.Request, req core.Request, verb string) (confirmPlan, bool) {
	record := s.store.Request(req.ID)
	if record == nil {
		s.renderNotFound(w, r)
		return confirmPlan{}, false
	}
	inputs := parseConfirmInputs(r, record)
	fromStep, ok := s.confirmFromStep(req, verb)
	if !ok {
		redirect(w, "/r/"+req.ID, "refused: nothing to resume")
		return confirmPlan{}, false
	}
	narrowed := verb != "full"
	draft, invocation, err := s.store.PreviewApprovalInputs(req.ID, inputs.Values, inputs.Bindings, fromStep, narrowed)
	if err != nil {
		redirect(w, "/r/"+req.ID, "refused: "+err.Error())
		return confirmPlan{}, false
	}
	if !secretBindingsEqual(record.SecretBindings, draft.SecretBindings) && !s.hasVaultSession(r) {
		s.requireVaultSession(w, r)
		return confirmPlan{}, false
	}
	return confirmPlan{Inputs: draft, InvocationSha: invocation}, true
}
