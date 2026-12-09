package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	mcpserver "github.com/daniloflorenzano/carcara/internal/mcp"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/proxy"
	"github.com/daniloflorenzano/carcara/internal/report"
	"github.com/daniloflorenzano/carcara/internal/storage"
	"github.com/daniloflorenzano/carcara/internal/theme"
	"github.com/daniloflorenzano/carcara/internal/version"
)

// DocsURL is the default GitHub README URL opened by Help -> Documentation.
// Override at build time with -ldflags "-X main.DocsURL=..." or at runtime via CARCARA_DOCS_URL.
var DocsURL = "https://github.com/daniloflorenzano/carcara#readme"

func resolvedDocsURL() string {
	if raw := strings.TrimSpace(os.Getenv("CARCARA_DOCS_URL")); raw != "" {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return u.String()
		}
	}
	return DocsURL
}

// AppStatus describes the live runtime state of the proxy, CA, baseline, and embedded MCP server.
type AppStatus struct {
	Version         string `json:"version"`
	ProxyRunning    bool   `json:"proxy_running"`
	ListenAddr      string `json:"listen_addr"`
	UpstreamMode    string `json:"upstream_mode"`
	UpstreamProxy   string `json:"upstream_proxy"`
	CADir           string `json:"ca_dir"`
	CACertPath      string `json:"ca_cert_path"`
	CASPKIHash      string `json:"ca_spki_hash"`
	MCPHTTPAddr     string `json:"mcp_http_addr"`
	MCPHTTPRunning  bool   `json:"mcp_http_running"`
	ActiveBaseline  string `json:"active_baseline"`
	TotalSessions   int    `json:"total_sessions"`
	ChromeLaunchCmd string `json:"chrome_launch_cmd"`
	DocsURL         string `json:"docs_url"`
}

// FilterValidation reports Wireshark display filter syntax validity.
type FilterValidation struct {
	Valid bool   `json:"valid"`
	Error string `json:"error,omitempty"`
}

// SessionDetail holds full dissected TLS, HTTP/2, parity, and raw wire hex data for a single session.
type SessionDetail struct {
	Session           *storage.StoredSession `json:"session"`
	Parity            parity.ParityResult    `json:"parity"`
	RawClientHelloHex string                 `json:"raw_client_hello_hex"`
	RawLength         int                    `json:"raw_length"`
}

// ExportResult returns rendered report contents and its saved path on disk.
type ExportResult struct {
	Filename  string `json:"filename"`
	Format    string `json:"format"`
	Content   string `json:"content"`
	SavedPath string `json:"saved_path"`
}

// App is the Wails v3 service exposing Carcara's backend operations to the frontend UI.
type App struct {
	mu           sync.Mutex
	wailsApp     *application.App
	store        *storage.Store
	ca           *proxy.CAManager
	tracker      *inspector.RTTTracker
	proxySrv     *proxy.Server
	mcpSrv       *mcpserver.Server
	baselinesDir string
	caDir        string
	listenAddr    string
	upstreamMode  proxy.UpstreamMode
	upstreamProxy string
	mcpHTTPAddr   string

	emitPending atomic.Bool
}

// NewApp initializes the Wails service coordinator.
func NewApp(
	store *storage.Store,
	ca *proxy.CAManager,
	tracker *inspector.RTTTracker,
	proxySrv *proxy.Server,
	mcpSrv *mcpserver.Server,
	baselinesDir, caDir, listenAddr string,
	mode proxy.UpstreamMode,
	upstreamProxy string,
	mcpHTTPAddr string,
) *App {
	return &App{
		store:         store,
		ca:            ca,
		tracker:       tracker,
		proxySrv:      proxySrv,
		mcpSrv:        mcpSrv,
		baselinesDir:  baselinesDir,
		caDir:         caDir,
		listenAddr:    listenAddr,
		upstreamMode:  mode,
		upstreamProxy: upstreamProxy,
		mcpHTTPAddr:   mcpHTTPAddr,
	}
}

// BindWailsApp attaches the Wails v3 Application pointer for event emission.
func (a *App) BindWailsApp(app *application.App) {
	a.mu.Lock()
	a.wailsApp = app
	a.mu.Unlock()
}

// NotifySessionUpdated throttles UI event emission so connection bursts don't saturate IPC.
func (a *App) NotifySessionUpdated() {
	if !a.emitPending.CompareAndSwap(false, true) {
		return
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		a.emitPending.Store(false)
		a.mu.Lock()
		wApp := a.wailsApp
		a.mu.Unlock()
		if wApp != nil && wApp.Event != nil {
			wApp.Event.Emit("session:captured", time.Now().UTC().UnixMilli())
		}
	}()
}

// GetStatus returns current proxy, CA, MCP, and baseline state.
func (a *App) GetStatus() AppStatus {
	a.mu.Lock()
	srv := a.proxySrv
	listenAddr := a.listenAddr
	mode := a.upstreamMode
	upProxy := a.upstreamProxy
	mcpAddr := a.mcpHTTPAddr
	a.mu.Unlock()

	running := false
	boundAddr := listenAddr
	if srv != nil {
		running = srv.IsRunning()
		boundAddr = srv.Addr()
		mode = srv.UpstreamMode()
		upProxy = srv.UpstreamProxy()
	}

	mcpRunning := false
	if a.mcpSrv != nil {
		active, addr := a.mcpSrv.IsHTTPActive()
		mcpRunning = active
		if addr != "" {
			mcpAddr = addr
		}
	}

	activeBaseline := ""
	if b := a.store.ActiveBaseline(); b != nil {
		activeBaseline = b.Name
	}

	total := 0
	if page, err := a.store.ListSessions(0, 1, ""); err == nil {
		total = page.TotalCount
	}

	spki := a.ca.SPKIHash()
	var cmd string
	switch runtime.GOOS {
	case "darwin":
		cmd = fmt.Sprintf(
			`"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" --proxy-server=http://%s --ignore-certificate-errors-spki-list=%s --user-data-dir=/tmp/chrome-parity-test`,
			boundAddr, spki,
		)
	case "windows":
		cmd = fmt.Sprintf(
			`chrome.exe --proxy-server=http://%s --ignore-certificate-errors-spki-list=%s --user-data-dir=%%TEMP%%\chrome-parity-test`,
			boundAddr, spki,
		)
	default:
		cmd = fmt.Sprintf(
			"google-chrome-stable --proxy-server=http://%s --ignore-certificate-errors-spki-list=%s --user-data-dir=/tmp/chrome-parity-test",
			boundAddr, spki,
		)
	}

	return AppStatus{
		Version:         version.Version,
		ProxyRunning:    running,
		ListenAddr:      boundAddr,
		UpstreamMode:    string(mode),
		UpstreamProxy:   upProxy,
		CADir:           a.caDir,
		CACertPath:      a.ca.CertPath(),
		CASPKIHash:      spki,
		MCPHTTPAddr:     mcpAddr,
		MCPHTTPRunning:  mcpRunning,
		ActiveBaseline:  activeBaseline,
		TotalSessions:   total,
		ChromeLaunchCmd: cmd,
		DocsURL:         resolvedDocsURL(),
	}
}

// StartCapture starts (or restarts with new listenAddr/mode) the MITM observer proxy.
func (a *App) StartCapture(listenAddr, upstreamMode string) (AppStatus, error) {
	a.mu.Lock()
	if listenAddr != "" {
		a.listenAddr = listenAddr
	}
	if upstreamMode != "" {
		m, err := proxy.ParseUpstreamMode(upstreamMode)
		if err != nil {
			a.mu.Unlock()
			return a.GetStatus(), err
		}
		a.upstreamMode = m
	}

	if a.proxySrv != nil && a.proxySrv.IsRunning() {
		if a.proxySrv.Addr() == a.listenAddr {
			a.proxySrv.SetUpstreamMode(a.upstreamMode)
			a.mu.Unlock()
			return a.GetStatus(), nil
		}
		_ = a.proxySrv.Stop()
	}

	maxSeq, _ := a.store.MaxSessionNumber()
	srv, err := proxy.NewServer(proxy.ServerOptions{
		ListenAddr:    a.listenAddr,
		UpstreamMode:  a.upstreamMode,
		UpstreamProxy: a.upstreamProxy,
		CA:            a.ca,
		Tracker:       a.tracker,
		OnSession: func(sess proxy.CapturedSession) {
			a.store.EnqueueSession(sess)
			a.NotifySessionUpdated()
		},
		OnH2Update: func(u proxy.H2Update) {
			a.store.EnqueueH2Update(u)
			a.NotifySessionUpdated()
		},
	})
	if err != nil {
		a.mu.Unlock()
		return a.GetStatus(), err
	}
	srv.SetSessionSeq(maxSeq)
	if err := srv.Start(); err != nil {
		a.mu.Unlock()
		return a.GetStatus(), err
	}
	a.proxySrv = srv
	a.mu.Unlock()
	return a.GetStatus(), nil
}

// StopCapture stops the active MITM proxy listener.
func (a *App) StopCapture() (AppStatus, error) {
	a.mu.Lock()
	srv := a.proxySrv
	a.mu.Unlock()
	if srv != nil && srv.IsRunning() {
		if err := srv.Stop(); err != nil {
			return a.GetStatus(), err
		}
	}
	_ = a.store.Flush(context.Background())
	return a.GetStatus(), nil
}

// SetUpstreamMode changes the proxy upstream forwarding mode live.
func (a *App) SetUpstreamMode(mode string) (AppStatus, error) {
	m, err := proxy.ParseUpstreamMode(mode)
	if err != nil {
		return a.GetStatus(), err
	}
	a.mu.Lock()
	a.upstreamMode = m
	srv := a.proxySrv
	a.mu.Unlock()
	if srv != nil {
		srv.SetUpstreamMode(m)
	}
	return a.GetStatus(), nil
}

// SetUpstreamProxy configures or clears the optional upstream proxy URL live.
func (a *App) SetUpstreamProxy(raw string) (AppStatus, error) {
	parsed, err := proxy.ParseUpstreamProxy(raw)
	if err != nil {
		return a.GetStatus(), err
	}
	normalized := ""
	if parsed != nil {
		normalized = parsed.String()
	}

	a.mu.Lock()
	a.upstreamProxy = normalized
	srv := a.proxySrv
	a.mu.Unlock()
	if srv != nil {
		if err := srv.SetUpstreamProxy(normalized); err != nil {
			return a.GetStatus(), err
		}
	}
	return a.GetStatus(), nil
}

// ClearSessions empties all captured sessions and resets in-memory RTT tracking.
func (a *App) ClearSessions() error {
	a.tracker.Reset()
	err := a.store.ClearSessions()
	a.NotifySessionUpdated()
	return err
}

// ListBaselines lists all baseline profiles currently available in baselinesDir.
func (a *App) ListBaselines() ([]parity.BaselineSummary, error) {
	list, err := parity.LoadBaselines(a.baselinesDir)
	if err != nil {
		return nil, err
	}
	out := make([]parity.BaselineSummary, 0, len(list))
	for _, b := range list {
		out = append(out, b.Summary())
	}
	return out, nil
}

// SetActiveBaseline sets the active baseline and re-scores stored SQLite sessions.
func (a *App) SetActiveBaseline(name string) (*parity.BaselineSummary, error) {
	b, err := parity.LoadBaselineByName(a.baselinesDir, name)
	if err != nil {
		return nil, err
	}
	if err := a.store.SetActiveBaseline(b); err != nil {
		return nil, err
	}
	sum := b.Summary()
	return &sum, nil
}

// ValidateFilter validates a Wireshark-style display filter expression.
func (a *App) ValidateFilter(expr string) FilterValidation {
	if err := storage.ValidateFilter(expr); err != nil {
		return FilterValidation{Valid: false, Error: err.Error()}
	}
	return FilterValidation{Valid: true}
}

// GetSessions queries SQLite for only the requested viewport slice (RNF02).
func (a *App) GetSessions(offset, limit int, filterExpr, baselineName string) (*storage.SessionPage, error) {
	_ = a.store.Flush(context.Background())
	page, err := a.store.ListSessions(offset, limit, filterExpr)
	if err != nil {
		return nil, err
	}

	// If caller passed a baseline different from stored ParityBaseline, evaluate viewport items live.
	if baselineName != "" {
		active := a.store.ActiveBaseline()
		if active == nil || active.Name != baselineName {
			if targetB, bErr := parity.LoadBaselineByName(a.baselinesDir, baselineName); bErr == nil {
				for i := range page.Items {
					if full, gErr := a.store.GetSessionByID(page.Items[i].ID); gErr == nil {
						res := parity.Evaluate(full.ToCapturedSession(), targetB)
						page.Items[i].ParityScore = res.Score
						page.Items[i].ParityBaseline = targetB.Name
					}
				}
			}
		}
	}
	return page, nil
}

// GetSessionDetail returns complete TLS, H2, parity diff, and raw hex data for a session.
func (a *App) GetSessionDetail(id int64, baselineName string) (*SessionDetail, error) {
	_ = a.store.Flush(context.Background())
	sess, err := a.store.GetSessionByID(id)
	if err != nil {
		return nil, err
	}

	b := a.store.ActiveBaseline()
	if baselineName != "" && (b == nil || b.Name != baselineName) {
		if loaded, lErr := parity.LoadBaselineByName(a.baselinesDir, baselineName); lErr == nil {
			b = loaded
		}
	}
	pRes := parity.Evaluate(sess.ToCapturedSession(), b)

	return &SessionDetail{
		Session:           sess,
		Parity:            pRes,
		RawClientHelloHex: hex.EncodeToString(sess.RawClientHello),
		RawLength:         len(sess.RawClientHello),
	}, nil
}

// AnalyzeHostResumption inspects 1-RTT PSK and RTT history for a specific SNI host.
func (a *App) AnalyzeHostResumption(sni string) (*mcpserver.ResumptionAnalysis, error) {
	_ = a.store.Flush(context.Background())
	return mcpserver.AnalyzeHostResumption(a.store, sni)
}

// ExportReport exports either a single session (if sessionID > 0) or filtered sessions to md, json, or html.
func (a *App) ExportReport(sessionID int64, filterExpr, baselineName, format string) (*ExportResult, error) {
	_ = a.store.Flush(context.Background())

	b := a.store.ActiveBaseline()
	if baselineName != "" && (b == nil || b.Name != baselineName) {
		if loaded, lErr := parity.LoadBaselineByName(a.baselinesDir, baselineName); lErr == nil {
			b = loaded
		}
	}

	var sessions []*storage.StoredSession
	if sessionID > 0 {
		s, err := a.store.GetSessionByID(sessionID)
		if err != nil {
			return nil, err
		}
		sessions = []*storage.StoredSession{s}
	} else {
		page, err := a.store.ListSessions(0, 500, filterExpr)
		if err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			if full, err := a.store.GetSessionByID(item.ID); err == nil {
				sessions = append(sessions, full)
			}
		}
	}

	bundle := report.BuildReportBundle(sessions, b, filterExpr)
	fmtKind := report.Format(strings.ToLower(strings.TrimSpace(format)))
	content, err := report.Export(bundle, fmtKind)
	if err != nil {
		return nil, err
	}

	ext := string(fmtKind)
	if ext == "markdown" {
		ext = "md"
	}
	filename := fmt.Sprintf("carcara-parity-report-%s.%s", time.Now().Format("20060102-150405"), ext)
	reportsDir := filepath.Join(a.caDir, "..", "reports")
	_ = os.MkdirAll(reportsDir, 0o755)
	savedPath := filepath.Join(reportsDir, filename)
	_ = os.WriteFile(savedPath, []byte(content), 0o644)

	return &ExportResult{
		Filename:  filename,
		Format:    ext,
		Content:   content,
		SavedPath: savedPath,
	}, nil
}

// ExportSessionAsBaseline saves a captured session as a reusable normalized baseline JSON.
func (a *App) ExportSessionAsBaseline(sessionID int64, name, displayName string) (*parity.Baseline, error) {
	_ = a.store.Flush(context.Background())
	b, _, err := mcpserver.ExportSessionAsBaseline(a.store, a.baselinesDir, sessionID, name, displayName)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// GetTheme returns the active Omarchy theme palette or a system fallback indicator.
func (a *App) GetTheme() theme.Palette {
	return theme.LoadOmarchyTheme()
}

// OpenExternalURL validates an http/https URL and opens it in the user's default browser.
func (a *App) OpenExternalURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid external URL: only http and https URLs are permitted")
	}
	a.mu.Lock()
	wApp := a.wailsApp
	a.mu.Unlock()
	if wApp != nil && wApp.Browser != nil {
		return wApp.Browser.OpenURL(u.String())
	}
	return fmt.Errorf("external browser launcher unavailable in headless mode")
}

// EmitThemeChanged pushes an updated Omarchy palette to the frontend via Wails events.
func (a *App) EmitThemeChanged(p theme.Palette) {
	a.mu.Lock()
	wApp := a.wailsApp
	a.mu.Unlock()
	if wApp != nil && wApp.Event != nil {
		wApp.Event.Emit("theme:changed", p)
	}
}

// APIMiddleware provides an HTTP JSON RPC bridge (/api/<Method>) for browser preview / fallback testing.
func (a *App) APIMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		method := strings.TrimPrefix(r.URL.Path, "/api/")
		w.Header().Set("Content-Type", "application/json")

		var args []json.RawMessage
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&args)
		}

		res, err := a.dispatchAPI(method, args)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	})
}

func (a *App) dispatchAPI(method string, args []json.RawMessage) (any, error) {
	decodeArg := func(idx int, dst any) error {
		if idx >= len(args) {
			return nil
		}
		return json.Unmarshal(args[idx], dst)
	}

	switch method {
	case "GetStatus":
		return a.GetStatus(), nil
	case "StartCapture":
		var addr, mode string
		_ = decodeArg(0, &addr)
		_ = decodeArg(1, &mode)
		return a.StartCapture(addr, mode)
	case "StopCapture":
		return a.StopCapture()
	case "SetUpstreamMode":
		var mode string
		_ = decodeArg(0, &mode)
		return a.SetUpstreamMode(mode)
	case "SetUpstreamProxy":
		var proxyURL string
		_ = decodeArg(0, &proxyURL)
		return a.SetUpstreamProxy(proxyURL)
	case "ClearSessions":
		return map[string]bool{"ok": true}, a.ClearSessions()
	case "ListBaselines":
		return a.ListBaselines()
	case "SetActiveBaseline":
		var name string
		_ = decodeArg(0, &name)
		return a.SetActiveBaseline(name)
	case "ValidateFilter":
		var expr string
		_ = decodeArg(0, &expr)
		return a.ValidateFilter(expr), nil
	case "GetSessions":
		var offset, limit int
		var filterExpr, baselineName string
		_ = decodeArg(0, &offset)
		_ = decodeArg(1, &limit)
		_ = decodeArg(2, &filterExpr)
		_ = decodeArg(3, &baselineName)
		return a.GetSessions(offset, limit, filterExpr, baselineName)
	case "GetSessionDetail":
		var id int64
		var baselineName string
		_ = decodeArg(0, &id)
		_ = decodeArg(1, &baselineName)
		return a.GetSessionDetail(id, baselineName)
	case "AnalyzeHostResumption":
		var sni string
		_ = decodeArg(0, &sni)
		return a.AnalyzeHostResumption(sni)
	case "ExportReport":
		var sid int64
		var filterExpr, baselineName, format string
		_ = decodeArg(0, &sid)
		_ = decodeArg(1, &filterExpr)
		_ = decodeArg(2, &baselineName)
		_ = decodeArg(3, &format)
		return a.ExportReport(sid, filterExpr, baselineName, format)
	case "ExportSessionAsBaseline":
		var sid int64
		var name, displayName string
		_ = decodeArg(0, &sid)
		_ = decodeArg(1, &name)
		_ = decodeArg(2, &displayName)
		return a.ExportSessionAsBaseline(sid, name, displayName)
	case "GetTheme":
		return a.GetTheme(), nil
	case "OpenExternalURL":
		var rawURL string
		_ = decodeArg(0, &rawURL)
		return map[string]bool{"ok": true}, a.OpenExternalURL(rawURL)
	default:
		return nil, fmt.Errorf("unknown API method %q", method)
	}
}
