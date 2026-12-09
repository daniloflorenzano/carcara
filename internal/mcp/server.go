package mcpserver

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/report"
	"github.com/daniloflorenzano/carcara/internal/storage"
	"github.com/daniloflorenzano/carcara/internal/version"
)

// Options configures the embedded Carcara MCP server.
type Options struct {
	Store           *storage.Store
	BaselinesDir    string
	OnBaselineSaved func(*parity.Baseline)
}

// ResumptionAnalysis summarizes historical TLS resumption observations for a single SNI.
type ResumptionAnalysis struct {
	SNI                string                    `json:"sni"`
	TotalConnections   int                       `json:"total_connections"`
	FullHandshakes     int                       `json:"full_handshakes"`
	ResumedPSKCount    int                       `json:"resumed_psk_count"`
	ZeroRTTCount       int                       `json:"zero_rtt_count"`
	Supports1RTTPSK    bool                      `json:"supports_1rtt_psk"`
	Supports0RTT       bool                      `json:"supports_0rtt"`
	AvgFullHandshakeMs float64                   `json:"avg_full_handshake_ms"`
	AvgResumedMs       float64                   `json:"avg_resumed_ms"`
	Timeline           []ResumptionTimelineEntry `json:"timeline"`
}

// ResumptionTimelineEntry represents one chronological connection in AnalyzeHostResumption.
type ResumptionTimelineEntry struct {
	ID            int64   `json:"id"`
	SessionNumber int64   `json:"session_number"`
	CapturedAt    string  `json:"captured_at"`
	HandshakeMs   float64 `json:"handshake_ms"`
	PSKResumed    bool    `json:"psk_resumed"`
	EarlyData     bool    `json:"early_data"`
	JA4           string  `json:"ja4"`
	Protocol      string  `json:"protocol"`
}

// Server wraps an MCPServer exposing Carcara inspection tools and resources over stdio or HTTP/SSE.
type Server struct {
	opts       Options
	mcpSrv     *server.MCPServer
	httpMu     sync.Mutex
	httpSrv    *server.StreamableHTTPServer
	httpAddr   string
	httpActive bool
}

// New creates an embedded MCP server configured with all required parity tools and resources.
func New(opts Options) *Server {
	if opts.BaselinesDir == "" {
		opts.BaselinesDir = "baselines"
	}

	s := &Server{
		opts: opts,
		mcpSrv: server.NewMCPServer(
			"carcara-parity-analyzer",
			version.Version,
			server.WithToolCapabilities(false),
			server.WithResourceCapabilities(false, false),
			server.WithRecovery(),
		),
	}
	s.registerTools()
	s.registerResources()
	return s
}

// MCPServer returns the underlying mark3labs MCPServer instance.
func (s *Server) MCPServer() *server.MCPServer {
	return s.mcpSrv
}

// ServeStdio runs the MCP server on stdin/stdout until EOF or signal.
func (s *Server) ServeStdio() error {
	return server.ServeStdio(s.mcpSrv)
}

// StreamableHandler returns an http.Handler implementing MCP Streamable HTTP & SSE.
func (s *Server) StreamableHandler() *server.StreamableHTTPServer {
	return server.NewStreamableHTTPServer(
		s.mcpSrv,
		server.WithEndpointPath("/mcp"),
	)
}

// StartHTTP starts the embedded StreamableHTTP MCP server on addr (e.g. "127.0.0.1:8081") asynchronously.
func (s *Server) StartHTTP(addr string) error {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	if s.httpActive {
		return nil
	}
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	srv := server.NewStreamableHTTPServer(
		s.mcpSrv,
		server.WithEndpointPath("/mcp"),
	)
	s.httpSrv = srv
	s.httpAddr = addr
	s.httpActive = true

	errCh := make(chan error, 1)
	go func() {
		err := srv.Start(addr)
		if err != nil && err != http.ErrServerClosed {
			select {
			case errCh <- err:
			default:
			}
		}
		s.httpMu.Lock()
		s.httpActive = false
		s.httpMu.Unlock()
	}()
	return nil
}

// ShutdownHTTP stops the HTTP MCP listener gracefully.
func (s *Server) ShutdownHTTP(ctx context.Context) error {
	s.httpMu.Lock()
	srv := s.httpSrv
	s.httpActive = false
	s.httpMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// IsHTTPActive reports whether the HTTP MCP listener is active.
func (s *Server) IsHTTPActive() (bool, string) {
	s.httpMu.Lock()
	defer s.httpMu.Unlock()
	return s.httpActive, s.httpAddr
}

func (s *Server) registerTools() {
	// 1. list_sessions
	s.mcpSrv.AddTool(
		mcp.NewTool("list_sessions",
			mcp.WithDescription("List captured TLS/HTTP2 sessions with parity score summary"),
			mcp.WithNumber("limit", mcp.Description("Maximum number of sessions to return (default 50, max 500)")),
			mcp.WithString("host_filter", mcp.Description("Optional substring or SNI filter")),
			mcp.WithNumber("max_parity_score", mcp.Description("Optional upper bound for parity score (0-100)")),
		),
		s.handleListSessions,
	)

	// 2. get_session_parity_diff
	s.mcpSrv.AddTool(
		mcp.NewTool("get_session_parity_diff",
			mcp.WithDescription("Compare a captured session field-by-field against a target browser baseline"),
			mcp.WithNumber("session_id", mcp.Required(), mcp.Description("Session ID or sequence number")),
			mcp.WithString("baseline_name", mcp.Description("Target baseline name (defaults to active baseline)")),
		),
		s.handleGetSessionParityDiff,
	)

	// 3. inspect_raw_handshake
	s.mcpSrv.AddTool(
		mcp.NewTool("inspect_raw_handshake",
			mcp.WithDescription("Inspect decoded ClientHello (extensions, GREASE, PQC, key shares, H2 frames) and raw hex bytes"),
			mcp.WithNumber("session_id", mcp.Required(), mcp.Description("Session ID or sequence number")),
		),
		s.handleInspectRawHandshake,
	)

	// 4. analyze_host_resumption
	s.mcpSrv.AddTool(
		mcp.NewTool("analyze_host_resumption",
			mcp.WithDescription("Analyze historical connections to a host SNI to verify 1-RTT PSK ticket reuse and RTT delta"),
			mcp.WithString("sni", mcp.Required(), mcp.Description("Target SNI hostname")),
		),
		s.handleAnalyzeHostResumption,
	)

	// 5. list_baselines
	s.mcpSrv.AddTool(
		mcp.NewTool("list_baselines",
			mcp.WithDescription("List available browser baseline profiles loaded from baselines/*.json"),
		),
		s.handleListBaselines,
	)

	// 6. export_session_as_baseline
	s.mcpSrv.AddTool(
		mcp.NewTool("export_session_as_baseline",
			mcp.WithDescription("Convert a captured clean browser session into a normalized baseline JSON file in baselines/"),
			mcp.WithNumber("session_id", mcp.Required(), mcp.Description("Session ID or sequence number")),
			mcp.WithString("baseline_name", mcp.Required(), mcp.Description("Filename stem (e.g., chrome_158_linux)")),
			mcp.WithString("display_name", mcp.Required(), mcp.Description("Human-readable baseline label")),
		),
		s.handleExportSessionAsBaseline,
	)
}

func (s *Server) registerResources() {
	// parity://sessions/latest/report
	s.mcpSrv.AddResource(
		mcp.NewResource(
			"parity://sessions/latest/report",
			"Latest Session Parity Report",
			mcp.WithResourceDescription("Markdown parity report for the latest captured session"),
			mcp.WithMIMEType("text/markdown"),
		),
		func(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
			sess, err := s.opts.Store.GetLatestSession()
			if err != nil {
				return nil, fmt.Errorf("no captured sessions yet: %w", err)
			}
			b := s.resolveBaseline("")
			bundle := report.BuildReportBundle([]*storage.StoredSession{sess}, b, "")
			md, err := report.Export(bundle, report.FormatMarkdown)
			if err != nil {
				return nil, err
			}
			return []mcp.ResourceContents{
				mcp.TextResourceContents{
					URI:      req.Params.URI,
					MIMEType: "text/markdown",
					Text:     md,
				},
			}, nil
		},
	)

	// parity://baselines/{name}
	s.mcpSrv.AddResourceTemplate(
		mcp.NewResourceTemplate(
			"parity://baselines/{name}",
			"Browser Baseline Schema",
			mcp.WithTemplateDescription("Full JSON profile for a browser baseline"),
			mcp.WithTemplateMIMEType("application/json"),
		),
		func(ctx context.Context, req mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
			const prefix = "parity://baselines/"
			name := strings.TrimPrefix(req.Params.URI, prefix)
			name = strings.TrimSuffix(name, ".json")
			b, err := parity.LoadBaselineByName(s.opts.BaselinesDir, name)
			if err != nil {
				return nil, err
			}
			raw, err := json.MarshalIndent(b, "", "  ")
			if err != nil {
				return nil, err
			}
			return []mcp.ResourceContents{
				mcp.TextResourceContents{
					URI:      req.Params.URI,
					MIMEType: "application/json",
					Text:     string(raw),
				},
			}, nil
		},
	)
}

func (s *Server) handleListSessions(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	limit := req.GetInt("limit", 50)
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	hostFilter := strings.TrimSpace(req.GetString("host_filter", ""))
	maxScore := req.GetInt("max_parity_score", -1)

	var parts []string
	if hostFilter != "" {
		safe := strings.ReplaceAll(hostFilter, `"`, `\"`)
		parts = append(parts, fmt.Sprintf(`sni contains "%s"`, safe))
	}
	if maxScore >= 0 && maxScore <= 100 {
		parts = append(parts, fmt.Sprintf(`parity.score <= %d`, maxScore))
	}
	filterExpr := strings.Join(parts, " && ")

	page, err := s.opts.Store.ListSessions(0, limit, filterExpr)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("list_sessions failed", err), nil
	}
	res, err := mcp.NewToolResultJSON(page)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("marshal sessions", err), nil
	}
	return res, nil
}

func (s *Server) handleGetSessionParityDiff(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	sid, err := req.RequireInt("session_id")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	sess, err := s.opts.Store.GetSessionByID(int64(sid))
	if err != nil {
		return mcp.NewToolResultErrorFromErr("session not found", err), nil
	}
	bName := req.GetString("baseline_name", "")
	b := s.resolveBaseline(bName)
	if bName != "" && (b == nil || b.Name != bName) {
		return mcp.NewToolResultErrorf("baseline %q not found", bName), nil
	}
	diff := parity.Evaluate(sess.ToCapturedSession(), b)
	res, err := mcp.NewToolResultJSON(diff)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("marshal parity diff", err), nil
	}
	return res, nil
}

func (s *Server) handleInspectRawHandshake(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	sid, err := req.RequireInt("session_id")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	sess, err := s.opts.Store.GetSessionByID(int64(sid))
	if err != nil {
		return mcp.NewToolResultErrorFromErr("session not found", err), nil
	}
	payload := map[string]any{
		"id":                 sess.ID,
		"session_number":     sess.SessionNumber,
		"sni":                sess.SNI,
		"destination":        sess.Destination,
		"protocol":           sess.Protocol,
		"handshake_ms":       sess.HandshakeMs,
		"inspect_overhead_us": sess.InspectOverheadUs,
		"ja4":                sess.JA4,
		"ja4_r":              sess.JA4r,
		"akamai_h2":          sess.AkamaiH2,
		"tls_info":           sess.TLSInfo,
		"h2_info":            sess.H2Info,
		"raw_client_hello_hex": hex.EncodeToString(sess.RawClientHello),
		"raw_length":         len(sess.RawClientHello),
	}
	res, err := mcp.NewToolResultJSON(payload)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("marshal handshake", err), nil
	}
	return res, nil
}

func (s *Server) handleAnalyzeHostResumption(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	sni, err := req.RequireString("sni")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	analysis, err := AnalyzeHostResumption(s.opts.Store, sni)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("analyze_host_resumption failed", err), nil
	}
	res, err := mcp.NewToolResultJSON(analysis)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("marshal analysis", err), nil
	}
	return res, nil
}

// AnalyzeHostResumption inspects all historical captures for an SNI host in SQLite.
func AnalyzeHostResumption(store *storage.Store, sni string) (*ResumptionAnalysis, error) {
	sessions, err := store.GetSessionsBySNI(sni)
	if err != nil {
		return nil, err
	}
	out := &ResumptionAnalysis{
		SNI:      sni,
		Timeline: make([]ResumptionTimelineEntry, 0, len(sessions)),
	}
	var fullSum, resumedSum float64
	for _, st := range sessions {
		out.TotalConnections++
		if st.PSKResumed {
			out.ResumedPSKCount++
			resumedSum += st.HandshakeMs
		} else {
			out.FullHandshakes++
			fullSum += st.HandshakeMs
		}
		if st.EarlyData {
			out.ZeroRTTCount++
		}
		out.Timeline = append(out.Timeline, ResumptionTimelineEntry{
			ID:            st.ID,
			SessionNumber: st.SessionNumber,
			CapturedAt:    st.CapturedAt,
			HandshakeMs:   st.HandshakeMs,
			PSKResumed:    st.PSKResumed,
			EarlyData:     st.EarlyData,
			JA4:           st.JA4,
			Protocol:      st.Protocol,
		})
	}
	out.Supports1RTTPSK = out.ResumedPSKCount > 0
	out.Supports0RTT = out.ZeroRTTCount > 0
	if out.FullHandshakes > 0 {
		out.AvgFullHandshakeMs = fullSum / float64(out.FullHandshakes)
	}
	if out.ResumedPSKCount > 0 {
		out.AvgResumedMs = resumedSum / float64(out.ResumedPSKCount)
	}
	return out, nil
}

func (s *Server) handleListBaselines(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	list, err := parity.LoadBaselines(s.opts.BaselinesDir)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("load baselines", err), nil
	}
	summaries := make([]parity.BaselineSummary, 0, len(list))
	for _, b := range list {
		summaries = append(summaries, b.Summary())
	}
	res, err := mcp.NewToolResultJSON(summaries)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("marshal baselines", err), nil
	}
	return res, nil
}

func (s *Server) handleExportSessionAsBaseline(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	sid, err := req.RequireInt("session_id")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	bName, err := req.RequireString("baseline_name")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	displayName, err := req.RequireString("display_name")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}

	b, savedPath, err := ExportSessionAsBaseline(s.opts.Store, s.opts.BaselinesDir, int64(sid), bName, displayName)
	if err != nil {
		return mcp.NewToolResultErrorFromErr("export_session_as_baseline failed", err), nil
	}
	if s.opts.OnBaselineSaved != nil {
		s.opts.OnBaselineSaved(b)
	}
	res, err := mcp.NewToolResultJSON(map[string]any{
		"saved_path": savedPath,
		"baseline":   b,
	})
	if err != nil {
		return mcp.NewToolResultErrorFromErr("marshal baseline", err), nil
	}
	return res, nil
}

// ExportSessionAsBaseline builds and saves a normalized baseline JSON from a captured session.
func ExportSessionAsBaseline(store *storage.Store, baselinesDir string, sessionID int64, name, displayName string) (*parity.Baseline, string, error) {
	sess, err := store.GetSessionByID(sessionID)
	if err != nil {
		return nil, "", err
	}
	analysis, err := AnalyzeHostResumption(store, sess.SNI)
	supportsPSK := sess.PSKResumed
	if err == nil && analysis != nil && analysis.Supports1RTTPSK {
		supportsPSK = true
	}

	b, err := parity.BuildBaselineFromSession(sess.ToCapturedSession(), name, displayName, supportsPSK)
	if err != nil {
		return nil, "", err
	}
	savedPath, err := parity.SaveBaseline(baselinesDir, b)
	if err != nil {
		return nil, "", err
	}
	return b, savedPath, nil
}

func (s *Server) resolveBaseline(name string) *parity.Baseline {
	if name != "" {
		if b, err := parity.LoadBaselineByName(s.opts.BaselinesDir, name); err == nil {
			return b
		}
	}
	if b := s.opts.Store.ActiveBaseline(); b != nil {
		return b
	}
	list, err := parity.LoadBaselines(s.opts.BaselinesDir)
	if err == nil && len(list) > 0 {
		return list[0]
	}
	return nil
}
