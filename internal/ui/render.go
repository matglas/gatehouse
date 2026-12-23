package ui

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"log"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/matglas/gatehouse/internal/config"
	"github.com/matglas/gatehouse/internal/core"
)

//go:embed assets/styles.css
var stylesCSS []byte

//go:embed assets/mobile.css
var mobileCSS []byte

//go:embed assets/favicon.svg
var faviconSVG []byte

//go:embed assets/confirm.js
var confirmJS []byte

//go:embed assets/touch.js
var touchJS []byte

//go:embed assets/setup.js
var setupJS []byte

//go:embed assets/watch.js
var watchJS []byte

//go:embed assets/detail.js
var detailJS []byte

//go:embed assets/inbox.js
var inboxJS []byte

//go:embed assets/countdown.js
var countdownJS []byte

//go:embed templates/*.html
var templateFiles embed.FS

func cspStyleHash(css []byte) string {
	sum := sha256.Sum256(css)
	return base64.StdEncoding.EncodeToString(sum[:])
}

var (
	stylesHash = cspStyleHash(stylesCSS)
	mobileHash = cspStyleHash(mobileCSS)

	cspHTML   = "default-src 'none'; style-src 'self' 'sha256-" + stylesHash + "'; img-src 'self' data:; form-action 'self'; frame-src 'self'; base-uri 'none'"
	cspMobile = "default-src 'none'; style-src 'self' 'sha256-" + mobileHash + "'; img-src 'self' data:; form-action 'self'; base-uri 'none'"
	// Only the passkey setup, dangerous-confirm and local proof pages opt into
	// JavaScript. Everything else stays server-rendered with no script at all.
	// The proof page only uses it for copy buttons and a no-reload status poll;
	// it works without JavaScript.
	cspJS = "default-src 'none'; script-src 'self'; style-src 'self' 'sha256-" + stylesHash + "'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	// cspInbox is cspJS without frame-ancestors: the inbox is read-only (rows
	// are links, never forms) and stays frameable, as it was before it polled.
	// The decision, proof and config pages keep frame-ancestors 'none'.
	cspInbox = "default-src 'none'; script-src 'self'; style-src 'self' 'sha256-" + stylesHash + "'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'"
)

var templates = template.Must(template.New("gatehouse").Funcs(templateFuncs()).ParseFS(templateFiles, "templates/*.html"))

// inboxRefreshSeconds is the desktop inbox's scriptless fallback: a browser
// without JavaScript still reloads the page this often. inbox.js polls at the
// same cadence and reloads only when the inbox version actually changes, so a
// quiet inbox never navigates (and never flickers its tab).
const inboxRefreshSeconds = 5

// mobileInboxRefreshSeconds slows the mobile inbox's meta refresh. The mobile
// pages stay server-rendered without JavaScript; 15s is a compromise between
// picking up new work and not resetting the list under a thumb.
const mobileInboxRefreshSeconds = 15

type filterView struct {
	ID    string
	Label string
	Count int
	On    bool
}

// pageData is the single render context shared by desktop and mobile views.
type pageData struct {
	Title   string
	Active  string
	Flash   string
	CSRF    string
	CSP     string
	Style   template.CSS
	Profile string

	Counts  core.Counts
	Total   int
	Waiting int
	Running bool
	// AnyRunning is true only for an actually running request (the mobile
	// pages refresh on that, while the desktop counts approved as running).
	AnyRunning bool
	Oldest     int64

	Filter   string
	Filters  []filterView
	Requests []core.Request
	Request  core.Request
	Audit    []core.JournalEntry
	// AuditHealth is the shallow journal verification shown on /audit.
	AuditHealth core.VerifyReport
	// Temper is the live hash-chain summary shown in the desktop top bar.
	Temper temperStatus
	Framed bool
	Empty  bool

	// Dev and passkey state drive the visible approval affordances.
	Dev               bool
	PasskeyRegistered bool
	LocalhostURL      string
	// Retrieval countdown: OutputWaitActive is set while an agent is waiting
	// for this request's step output to be approved. ExtraStyle is the
	// per-request animation rule, hashed into the CSP.
	OutputWaitActive bool
	ExtraStyle       template.CSS
	// Remote session state. LoggedIn is true only for an authenticated
	// non-loopback request; loopback never needs or shows a login.
	LoggedIn bool
	Remote   bool
	// Tools is the castle switcher: static links, never a proxy.
	Tools []toolLink

	// nono host approvals. These are not runbook requests: they never enter the
	// inbox, the store, or the executor.
	NonoWaiting   int
	NonoApprovals []nonoApprovalView
	NonoSocket    string

	// Login page fields.
	LoginDisabled bool
	LoginError    string
	LoginCSRF     string
	Next          string

	// Remote execution proof page fields.
	RemoteProof bool
	BackURL     string

	// Dangerous-confirm page fields.
	Ceremony      string
	Verb          string
	Note          string
	RunbookSha    string
	InvocationSha string
	FromStep      int
	BeginURL      string
	FinishURL     string

	// Local proof ceremony fields. Touch ID and passphrase share one token.
	TouchToken        string
	TouchCommand      string
	PassphraseCommand string
	HasTouch          bool
	HasPassphrase     bool
	// CanLaunchTouch offers the click-to-prompt button: macOS, an installed
	// gatehouse-touch, and an enrolled touch.pub.
	CanLaunchTouch bool
	Refresh        int
	// ProofExpiresAt is the single-use proof deadline in Unix milliseconds,
	// rendered as a live countdown on the confirmation pages.
	ProofExpiresAt int64
	// ProofTotalMs is the full proof window, so a reloaded page still shows
	// the correct fraction of the ring rather than restarting it full.
	ProofTotalMs int64
	// RefreshNoJS is a meta refresh rendered inside <noscript> for pages that
	// use JavaScript polling when scripting is available.
	RefreshNoJS int

	// Live detail page. While a request is approved or running, detail.js
	// polls a small endpoint and patches the rolling terminal tail in place.
	Live    bool
	LiveURL string
	// Focus is the element id to bring into view after load: the active step,
	// the finished step with output, or the end-state card.
	Focus string

	// Result-page inbox watcher. A terminal detail page polls a cheap version
	// endpoint and returns to the inbox after a short countdown when a new
	// request appears.
	Watch        bool
	WatchURL     string
	WatchNewest  string
	WatchTotal   int
	WatchSeconds int

	// Inbox watcher. The inbox polls the same cheap version endpoint and
	// reloads only when the version changes, so a quiet inbox never
	// navigates. InboxUpdated is the page's baseline; InboxNow is the server
	// clock at render time, used to keep relative ages honest without a
	// reload. The baseline deliberately carries no request ids: a filtered
	// view must not disclose the ids it hides.
	InboxWatch   bool
	InboxUpdated int64
	InboxNow     int64

	// Local enrollment commands, resolved from the running helper directory.
	TouchEnrollCommand   string
	PassphraseSetCommand string

	// Setup / localhost-required messages.
	Message        string
	SetupDisabled  bool
	SetupCodePath  string
	TouchKeyPath   string
	PassphrasePath string
	Link           string

	// Loopback shared-passphrase setup page.
	PassphraseConfigured    bool
	PassphraseSetupError    string
	PassphraseSetupCodePath string
	PassphraseMinLength     int

	// Vault / one-use secret pages and approval input rows.
	VaultInitialized bool
	VaultUnlocked    bool
	VaultMinLength   int
	VaultLocal       bool
	SecretRows       []secretRow
	SecretsEmpty     bool
	InputRows        []inputRow

	// Loopback-only configuration page.
	ConfigPath            string
	ConfigHost            string
	ConfigPort            string
	ConfigProfile         string
	ConfigProfiles        []config.Profile
	ConfigProfileNote     string
	ConfigHostSource      string
	ConfigPortSource      string
	ConfigProfileSource   string
	ConfigBoundAddr       string
	ConfigSavedHost       string
	ConfigSavedPort       string
	ConfigMismatch        bool
	ConfigNotice          string
	ConfigError           string
	ConfigDev             bool
	ConfigNonLoopback     bool
	ConfigPassphrase      bool
	ConfigNotify          bool
	ConfigNotifyAvailable bool
	ConfigNotifyRunning   bool
	ConfigNotifyDetail    string
	ConfigApplied         bool
	ConfigOldAddr         string
	ConfigNewURL          string
}

func templateFuncs() template.FuncMap {
	return template.FuncMap{
		"ago":                 core.Ago,
		"stamp":               core.Stamp,
		"stateLabel":          stateLabel,
		"mobileLabel":         mobileLabel,
		"stepLabel":           stepLabel,
		"mobileStepLabel":     mobileStepLabel,
		"stepNum":             stepNum,
		"openState":           openState,
		"isDanger":            isDanger,
		"primaryVerb":         primaryVerb,
		"desktopPrimaryLabel": desktopPrimaryLabel,
		"mobilePrimaryLabel":  mobilePrimaryLabel,
		"progressVisible":     progressVisible,
		"progressStep":        progressStep,
		"mobileProgressStep":  mobileProgressStep,
		"headText":            headText,
		"dirtyText":           dirtyText,
		"dirtyBool":           dirtyBool,
		"lastTwo":             lastTwo,
		"auditMode":           auditMode,
		"auditNono":           auditNono,
		"clockOfTs":           clockOfTs,
		"hasPrefix":           strings.HasPrefix,
		"join":                strings.Join,
	}
}

func stateLabel(s core.State) string {
	switch s {
	case core.StateNeedsYou:
		return "needs you"
	case core.StateNeedsInfo:
		return "needs info"
	case core.StateApproved:
		return "approved · queued"
	case core.StateRunning:
		return "running"
	case core.StatePaused:
		return "paused after checkpoint"
	case core.StateDrifted:
		return "drifted"
	case core.StateSucceeded:
		return "succeeded"
	case core.StateFailed:
		return "failed"
	case core.StateIndeterminate:
		return "indeterminate"
	case core.StateDenied:
		return "denied"
	case core.StateExpired:
		return "expired"
	case core.StateCancelled:
		return "cancelled"
	case core.StateSuperseded:
		return "superseded"
	}
	return string(s)
}

func mobileLabel(s core.State) string {
	switch s {
	case core.StateApproved:
		return "queued"
	case core.StatePaused:
		return "paused"
	case core.StateNeedsYou:
		return "needs you"
	case core.StateNeedsInfo:
		return "needs info"
	case core.StateDrifted:
		return "drifted"
	case core.StateRunning:
		return "running"
	case core.StateSucceeded:
		return "succeeded"
	case core.StateFailed:
		return "failed"
	case core.StateIndeterminate:
		return "indeterminate"
	case core.StateDenied:
		return "denied"
	case core.StateExpired:
		return "expired"
	case core.StateCancelled:
		return "cancelled"
	case core.StateSuperseded:
		return "superseded"
	}
	return string(s)
}

func stepLabel(s core.StepView) string {
	switch s.State {
	case core.StepOK:
		if s.Result != nil {
			return fmt.Sprintf("ok · %dms", s.Result.Ms)
		}
		return "ok"
	case core.StepRunning:
		return "running"
	case core.StepFailed:
		return "failed"
	case core.StepSkipped:
		return "not run"
	default:
		return "queued"
	}
}

func mobileStepLabel(s core.StepView) string {
	switch s.State {
	case core.StepOK:
		return "ok"
	case core.StepRunning:
		return "running"
	case core.StepFailed:
		return "failed"
	case core.StepSkipped:
		return "skipped"
	default:
		return "queued"
	}
}

func stepNum(i int) string { return fmt.Sprintf("%02d", i+1) }

func openState(s core.State) bool {
	switch s {
	case core.StateNeedsYou, core.StateNeedsInfo, core.StatePaused, core.StateDrifted:
		return true
	}
	return false
}

func isDanger(r core.Request) bool {
	return r.Mode == core.ModeHost || r.Risk.Creds || r.Risk.Shell || r.Risk.WriteOutside
}

func primaryVerb(r core.Request) string {
	if r.State == core.StatePaused {
		return "resume"
	}
	return "approve-scoped"
}

func desktopPrimaryLabel(r core.Request) string {
	switch {
	case r.State == core.StatePaused:
		return "Run · remaining steps"
	case r.Mode == core.ModeHost:
		return "Run · host"
	default:
		return "Run · profile + step grants"
	}
}

func mobilePrimaryLabel(r core.Request) string {
	switch {
	case r.State == core.StatePaused:
		return "Run · remaining"
	case r.Mode == core.ModeHost:
		return "Run · host"
	default:
		return "Run · profile + grants"
	}
}

// progressVisible reports whether the segmented runbook bar belongs on this
// page. Before a decision the numbered runbook already carries the steps; once
// a decision exists the bar is the persistent summary, including terminal runs.
func progressVisible(r core.Request) bool {
	if len(r.Steps) == 0 {
		return false
	}
	switch r.State {
	case core.StateNeedsYou, core.StateNeedsInfo:
		return false
	}
	return true
}

// progressStep names the step the human should look at: the running step, the
// failed step, the next pending step, or the last step of a finished run. It is
// 1-based for display; 0 means no step ran.
func progressStep(r core.Request) int {
	if len(r.Steps) == 0 {
		return 0
	}
	for i, s := range r.Steps {
		if s.State == core.StepRunning {
			return i + 1
		}
	}
	switch r.State {
	case core.StateSucceeded:
		return len(r.Steps)
	case core.StateFailed:
		for i, s := range r.Steps {
			if s.State == core.StepFailed {
				return i + 1
			}
		}
		return len(r.Steps)
	case core.StateDenied, core.StateExpired, core.StateCancelled:
		return 0
	}
	for i, s := range r.Steps {
		if s.State == core.StepPending {
			return i + 1
		}
	}
	return len(r.Steps)
}

func mobileProgressStep(r core.Request) int { return progressStep(r) }

func headText(p *string) string {
	if p == nil || *p == "" {
		return "—"
	}
	return *p
}

func dirtyText(p *bool) string {
	if p == nil {
		return "—"
	}
	if *p {
		return "dirty"
	}
	return "clean"
}

func dirtyBool(p *bool) bool { return p != nil && *p }

func lastTwo(p string) string {
	parts := strings.Split(p, "/")
	if len(parts) > 2 {
		parts = parts[len(parts)-2:]
	}
	return strings.Join(parts, "/")
}

func auditMode(e core.JournalEntry) string {
	if e.Mode == "" {
		return "—"
	}
	return string(e.Mode)
}

func auditNono(e core.JournalEntry) string {
	if e.NonoSession != "" {
		return e.NonoSession
	}
	if e.Payload != nil {
		if v, ok := e.Payload["nonce"]; ok {
			s := fmt.Sprint(v)
			if s != "" {
				if len(s) > 12 {
					s = s[:12]
				}
				return s
			}
		}
	}
	return "—"
}

func clockOfTs(ts string) string {
	if len(ts) >= 16 {
		return ts[11:16]
	}
	return ts
}

func (s *Server) basePage(r *http.Request, title, active, csp string) pageData {
	start := time.Now()
	views := s.store.Views()
	defer core.TraceDuration("ui.basePage "+title, start)
	c := core.CountsOf(views)
	var oldest int64
	anyRunning := false
	if len(views) > 0 {
		oldest = views[0].Created
		for _, r := range views[1:] {
			if r.Created < oldest {
				oldest = r.Created
			}
		}
		for _, r := range views {
			if r.State == core.StateRunning {
				anyRunning = true
				break
			}
		}
	}
	style := template.CSS(string(stylesCSS))
	if csp == cspMobile {
		style = template.CSS(string(mobileCSS))
	}
	_, registered := s.loadPasskey()
	remote := r != nil && !isLocalAddr(remoteIP(r))
	return pageData{
		Title:             title,
		Active:            active,
		CSRF:              s.csrf,
		CSP:               csp,
		Style:             style,
		Profile:           s.store.Profile(),
		Counts:            c,
		Total:             len(views),
		Waiting:           c.NeedsYou + c.NeedsInfo + c.Drifted,
		Running:           c.Running > 0,
		AnyRunning:        anyRunning,
		Oldest:            oldest,
		Dev:               s.cfg.Dev,
		PasskeyRegistered: registered,
		LocalhostURL:      s.localhostOrigin(),
		LoggedIn:          s.hasRemoteSession(r),
		Remote:            remote,
		Tools:             loadTools(remote),
		NonoWaiting:       s.approvals.Count(),
		NonoSocket:        s.approvalSocket,
		SetupCodePath:     core.HomeShort(s.store.Paths().SetupCode),
		TouchKeyPath:      core.HomeShort(s.store.Paths().TouchKey),
		PassphrasePath:    core.HomeShort(s.store.Paths().Passphrase),
		Temper:            s.temperStatus(),

		TouchEnrollCommand:   s.helperCommand("gatehouse-touch", "enroll"),
		PassphraseSetCommand: s.helperCommand("gatehouse-passphrase", "set"),
	}
}

func sortViews(views []core.Request) {
	sort.SliceStable(views, func(i, j int) bool {
		ni := views[i].State == core.StateNeedsYou
		nj := views[j].State == core.StateNeedsYou
		if ni != nj {
			return ni
		}
		return views[i].Updated > views[j].Updated
	})
}

func matchesFilter(r core.Request, f string) bool {
	switch f {
	case "all":
		return true
	case "done":
		switch r.State {
		case core.StateSucceeded, core.StateFailed, core.StateDenied,
			core.StateExpired, core.StateIndeterminate, core.StateCancelled:
			return true
		}
		return false
	case "running":
		switch r.State {
		case core.StateRunning, core.StateApproved, core.StatePaused:
			return true
		}
		return false
	default:
		return string(r.State) == f
	}
}

func filterViews(c core.Counts, total int, current string, mobile bool) []filterView {
	labels := []struct{ id, label string }{
		{"all", "All"},
		{"needs_you", "Needs you"},
		{"needs_info", "Needs info"},
		{"running", "Running"},
		{"drifted", "Drifted"},
		{"done", "Done"},
	}
	if mobile {
		labels[2].label = "Info"
	}
	counts := map[string]int{
		"all":        total,
		"needs_you":  c.NeedsYou,
		"needs_info": c.NeedsInfo,
		"running":    c.Running,
		"drifted":    c.Drifted,
		"done":       c.Done,
	}
	out := make([]filterView, 0, len(labels))
	for _, l := range labels {
		out = append(out, filterView{ID: l.id, Label: l.label, Count: counts[l.id], On: current == l.id})
	}
	return out
}

func findView(views []core.Request, id string) (core.Request, bool) {
	for _, r := range views {
		if r.ID == id {
			return r, true
		}
	}
	return core.Request{}, false
}

func (s *Server) render(w http.ResponseWriter, status int, name string, data pageData) {
	start := time.Now()
	defer core.TraceDuration("ui.render "+name, start)
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("gatehouse ui: render %s: %v", name, err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	writeHTML(w, status, data.CSP, buf.Bytes())
}

func writeHTML(w http.ResponseWriter, status int, csp string, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) renderInbox(w http.ResponseWriter, r *http.Request, filter, flash string) {
	if filter == "" {
		filter = "needs_you"
	}
	views := s.store.Views()
	// Baseline the watcher computes before sorting: /inbox/version reads store
	// order too, so the page and the poll always agree.
	version := inboxVersionOf(views)
	sortViews(views)
	data := s.basePage(r, "Inbox", "inbox", cspInbox)
	data.Flash = flash
	data.Filter = filter
	// The inbox must pick up requests filed after the page loaded, but a full
	// reload every few seconds is noisy: inbox.js polls the cheap version and
	// reloads only on a real change. Without JavaScript the <noscript> meta
	// refresh keeps the old behaviour.
	data.InboxWatch = true
	data.InboxUpdated = version.Updated
	data.InboxNow = time.Now().UnixMilli()
	data.RefreshNoJS = inboxRefreshSeconds
	data.Filters = filterViews(data.Counts, data.Total, filter, false)
	for _, r := range views {
		if matchesFilter(r, filter) {
			data.Requests = append(data.Requests, r)
		}
	}
	data.Empty = len(data.Requests) == 0
	s.render(w, http.StatusOK, "inbox.html", data)
}

// decorateScripts attaches presentation-only highlighting and formatting to
// shell steps. It runs at render time against the frozen argv, and never
// changes the request, the decision binding, or what the executor runs.
func decorateScripts(view core.Request) core.Request {
	steps := make([]core.StepView, len(view.Steps))
	copy(steps, view.Steps)
	for i := range steps {
		steps[i].ArgvSegments = argvSegments(steps[i].Argv)
		if steps[i].Shell || isShellBodyArgv(steps[i].Argv) {
			steps[i].Script = buildScriptView(steps[i].Argv)
		}
	}
	view.Steps = steps
	return view
}

// redactSecretOutput is the single render-path gate for secret-bearing step
// output. Without a live vault session it strips memory-only live tails and
// any retained result tail from secret-bearing steps. Desktop detail, mobile
// detail/reply, and the live JSON endpoint all call this helper so no route
// can render a password-derived tail by accident.
func (s *Server) redactSecretOutput(r *http.Request, view core.Request) core.Request {
	if s.hasVaultSession(r) {
		return view
	}
	steps := append([]core.StepView(nil), view.Steps...)
	for i := range steps {
		if !steps[i].SecretBearing {
			continue
		}
		steps[i].Live = ""
		if steps[i].Result != nil {
			res := *steps[i].Result
			res.Tail = ""
			steps[i].Result = &res
		}
	}
	view.Steps = steps
	return view
}

func (s *Server) renderDetail(w http.ResponseWriter, req *http.Request, view core.Request, flash string) {
	view = s.redactSecretOutput(req, decorateScripts(view))
	watch := terminalState(view.State)
	live := view.State == core.StateRunning || view.State == core.StateApproved
	focus := focusTarget(view)
	csp := cspHTML
	if watch || live || focus != "" {
		csp = cspJS
	}
	data := s.basePage(req, view.ID, "inbox", csp)
	data.Flash = flash
	data.Request = view
	data.InputRows = s.buildInputRows(view, req)
	if live {
		data.Live = true
		data.LiveURL = "/r/" + view.ID + "/live"
		data.Focus = focus
		// A queued approval moves to running quickly; a running step gets a
		// slower no-JS fallback because detail.js is doing the live updates.
		data.RefreshNoJS = 2
		if view.State == core.StateRunning {
			data.RefreshNoJS = 4
		}
	}
	if focus != "" {
		data.Focus = focus
	}
	if watch {
		// The result is final. Watch the inbox so new work pulls the human
		// back instead of leaving them on a page that can no longer change.
		views := s.store.Views()
		data.Watch = true
		data.WatchURL = "/inbox/version"
		data.WatchTotal = len(views)
		data.WatchSeconds = resultWatchSeconds
		if len(views) > 0 {
			data.WatchNewest = views[0].ID
		}
	}
	s.decorateOutputWait(&data, view)
	s.render(w, http.StatusOK, "detail.html", data)
}

// decorateOutputWait adds the retrieval-approval countdown while an agent's
// `wait --output` window is live. The animation is a per-request CSS rule, so
// its hash joins the page's style-src; loading the page mid-window resumes the
// bar at the right position via a negative animation delay.
func (s *Server) decorateOutputWait(data *pageData, view core.Request) {
	eligible := false
	for _, st := range view.Steps {
		if st.RetrieveEligible {
			eligible = true
			break
		}
	}
	if !eligible {
		return
	}
	until, live := s.outputWaits.window(view.ID)
	if !live {
		return
	}
	remaining := time.Until(time.UnixMilli(until))
	if remaining <= 0 {
		return
	}
	total := int(outputWaitWindow.Seconds())
	secs := int(math.Ceil(remaining.Seconds()))
	if secs > total {
		secs = total
	}
	elapsed := total - secs
	css := fmt.Sprintf(".gh-countdown .gh-countdown-fill{animation:gh-countdown %ds linear forwards;animation-delay:-%ds}", total, elapsed)
	data.ExtraStyle = template.CSS(css)
	data.CSP = withStyleHash(data.CSP, css)
	data.OutputWaitActive = true
	// One reload when the window closes clears the countdown and the waiting
	// text; the bar itself is the countdown, so nothing polls per second. An
	// existing refresh (an approval queued for the executor) stays faster.
	if data.Refresh == 0 {
		data.Refresh = secs
	}
}

// withStyleHash appends an inline style block's hash to a CSP's style-src so
// the page can carry one dynamic rule without unsafe-inline.
func withStyleHash(csp, css string) string {
	return strings.Replace(csp, "style-src", "style-src 'sha256-"+cspStyleHash([]byte(css))+"'", 1)
}

func (s *Server) renderAudit(w http.ResponseWriter, r *http.Request, flash string) {
	entries := s.store.JournalEntries()
	reversed := make([]core.JournalEntry, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		reversed = append(reversed, entries[i])
	}
	data := s.basePage(r, "Audit", "audit", cspHTML)
	data.Flash = flash
	data.Audit = reversed
	data.AuditHealth = s.journalReport()
	s.render(w, http.StatusOK, "audit.html", data)
}

func (s *Server) renderMobileInbox(w http.ResponseWriter, r *http.Request, filter string, framed bool, flash string) {
	s.renderMobileInboxStatus(w, r, filter, framed, flash, http.StatusOK)
}

func (s *Server) renderMobileInboxStatus(w http.ResponseWriter, r *http.Request, filter string, framed bool, flash string, status int) {
	if filter == "" {
		filter = "needs_you"
	}
	views := s.store.Views()
	sortViews(views)
	data := s.basePage(r, "Inbox", "mobile", cspMobile)
	data.Flash = flash
	data.Framed = framed
	data.Filter = filter
	data.Refresh = mobileInboxRefreshSeconds
	data.Filters = filterViews(data.Counts, data.Total, filter, true)
	for _, r := range views {
		if matchesFilter(r, filter) {
			data.Requests = append(data.Requests, r)
		}
	}
	data.Empty = len(data.Requests) == 0
	s.render(w, status, "mobile_inbox.html", data)
}

func (s *Server) renderMobileDetail(w http.ResponseWriter, r *http.Request, view core.Request, framed bool, flash string) {
	view = s.redactSecretOutput(r, decorateScripts(view))
	data := s.basePage(r, view.ID, "mobile", cspMobile)
	data.Flash = flash
	data.Framed = framed
	data.Request = view
	if view.State == core.StateApproved {
		data.Refresh = 2
	}
	s.decorateOutputWait(&data, view)
	s.render(w, http.StatusOK, "mobile_detail.html", data)
}

func (s *Server) renderMobileReply(w http.ResponseWriter, r *http.Request, view core.Request, framed bool, flash string) {
	view = s.redactSecretOutput(r, view)
	data := s.basePage(r, "Needs info", "mobile", cspMobile)
	data.Flash = flash
	data.Framed = framed
	data.Request = view
	s.render(w, http.StatusOK, "mobile_reply.html", data)
}

func (s *Server) renderMobileAudit(w http.ResponseWriter, r *http.Request, framed bool, flash string) {
	entries := s.store.JournalEntries()
	reversed := make([]core.JournalEntry, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		reversed = append(reversed, entries[i])
	}
	data := s.basePage(r, "Audit", "mobile", cspMobile)
	data.Flash = flash
	data.Framed = framed
	data.Audit = reversed
	data.AuditHealth = s.journalReport()
	s.render(w, http.StatusOK, "mobile_audit.html", data)
}

func (s *Server) renderMobileTools(w http.ResponseWriter, r *http.Request, framed bool, flash string) {
	data := s.basePage(r, "Castle", "mobile", cspMobile)
	data.Flash = flash
	data.Framed = framed
	s.render(w, http.StatusOK, "mobile_tools.html", data)
}

func (s *Server) renderRefused(w http.ResponseWriter, r *http.Request) {
	data := s.basePage(r, "Refused", "inbox", cspHTML)
	s.render(w, http.StatusForbidden, "refused.html", data)
}

func (s *Server) renderNotFound(w http.ResponseWriter, r *http.Request) {
	data := s.basePage(r, "Not found", "inbox", cspHTML)
	s.render(w, http.StatusNotFound, "not_found.html", data)
}

func (s *Server) renderSetup(w http.ResponseWriter, r *http.Request) {
	data := s.basePage(r, "Passkey", "inbox", cspJS)
	s.render(w, http.StatusOK, "setup.html", data)
}

func (s *Server) renderSetupStatus(w http.ResponseWriter, r *http.Request, message string, disabled bool) {
	data := s.basePage(r, "Passkey", "inbox", cspHTML)
	data.Message = message
	data.SetupDisabled = disabled
	s.render(w, http.StatusOK, "setup.html", data)
}

func (s *Server) renderLocalhostRequired(w http.ResponseWriter, r *http.Request, link string) {
	data := s.basePage(r, "Open on localhost", "inbox", cspHTML)
	data.Link = link
	s.render(w, http.StatusOK, "localhost_required.html", data)
}

func (s *Server) renderSetupRequired(w http.ResponseWriter, r *http.Request, req core.Request, link string) {
	data := s.basePage(r, "Passkey required", "inbox", cspHTML)
	data.Request = req
	data.Link = link
	s.render(w, http.StatusOK, "setup_required.html", data)
}
