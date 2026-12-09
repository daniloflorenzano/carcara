package mcpserver

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/proxy"
	"github.com/daniloflorenzano/carcara/internal/storage"
)

func TestMCPToolsAndResources(t *testing.T) {
	dbPath := t.TempDir() + "/mcp.db"
	baselinesDir := t.TempDir()
	store, err := storage.OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	// Seed two sessions for www.google.com (1st full, 2nd 1-RTT PSK)
	ch1 := &inspector.ClientHelloInfo{
		ClientVersion:    0x0303,
		ClientVersionHex: "0x0303",
		MaxVersion:       0x0304,
		MaxVersionHex:    "0x0304",
		MaxVersionName:   "TLS 1.3",
		SNI:              "www.google.com",
		SNIType:          "d",
		GREASEPresent:    true,
		ALPN:             []string{"h2", "http/1.1"},
		CipherSuites: []inspector.CipherSuiteInfo{
			{ID: 0x1a1a, Name: "GREASE", IsGREASE: true},
			{ID: 0x1301, Name: "TLS_AES_128_GCM_SHA256"},
		},
		Extensions: []inspector.ExtensionInfo{
			{ID: 0x0a0a, Name: "GREASE", IsGREASE: true},
			{ID: 0x0000, Name: "server_name"},
			{ID: 0x0010, Name: "application_layer_protocol_negotiation"},
			{ID: 0x002b, Name: "supported_versions"},
			{ID: 0x0033, Name: "key_share"},
		},
		PQC: inspector.PQCInfo{
			Supported:       true,
			KeyShareSent:    true,
			PrimaryGroup:    "X25519MLKEM768",
			SupportedGroups: []string{"GREASE", "X25519MLKEM768", "X25519"},
			KeyShareGroups:  []string{"GREASE", "X25519MLKEM768"},
		},
	}
	ja4 := inspector.ComputeJA4(ch1)
	store.EnqueueSession(proxy.CapturedSession{
		SessionNumber:   1,
		CapturedAt:      time.Now().UTC(),
		SourceAddr:      "127.0.0.1:41001",
		Destination:     "www.google.com:443",
		SNI:             "www.google.com",
		Protocol:        "TLS 1.3 / H2",
		HandshakeMs:     18.2,
		JA4:             ja4.JA4,
		JA4r:            ja4.JA4r,
		PQCSupported:    true,
		PQCKeyShareSent: true,
		PQCPrimaryGroup: "X25519MLKEM768",
		GREASEPresent:   true,
		ALPN:            "h2",
		RawClientHello:  []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00},
		TLSInfo:         ch1,
		H2Info: &inspector.H2InitialInfo{
			PrefaceSeen:           true,
			Settings:              []inspector.H2Setting{{ID: 1, Name: "HEADER_TABLE_SIZE", Value: 65536}},
			WindowUpdateIncrement: 15663105,
			PseudoHeaderOrder:     []string{":method", ":authority", ":scheme", ":path"},
			AkamaiFingerprint:     "1:65536|15663105|0|m,a,s,p",
		},
		AkamaiH2: "1:65536|15663105|0|m,a,s,p",
	})
	store.EnqueueSession(proxy.CapturedSession{
		SessionNumber:   2,
		CapturedAt:      time.Now().UTC(),
		SourceAddr:      "127.0.0.1:41002",
		Destination:     "www.google.com:443",
		SNI:             "www.google.com",
		Protocol:        "TLS 1.3 / H2",
		HandshakeMs:     4.1,
		JA4:             ja4.JA4,
		PSKResumed:      true,
		PQCSupported:    true,
		PQCKeyShareSent: true,
		GREASEPresent:   true,
		ALPN:            "h2",
		TLSInfo:         ch1,
	})
	if err := store.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	srv := New(Options{Store: store, BaselinesDir: baselinesDir})
	c, err := client.NewInProcessClient(srv.MCPServer())
	if err != nil {
		t.Fatalf("NewInProcessClient: %v", err)
	}
	defer func() { _ = c.Close() }()

	ctx := context.Background()
	if _, err := c.Initialize(ctx, mcp.InitializeRequest{}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	toolsRes, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(toolsRes.Tools) != 6 {
		t.Fatalf("expected 6 MCP tools, got %d", len(toolsRes.Tools))
	}

	// Test export_session_as_baseline
	expRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name: "export_session_as_baseline",
			Arguments: map[string]any{
				"session_id":    1,
				"baseline_name": "chrome_mcp_test",
				"display_name":  "Chrome MCP Test",
			},
		},
	})
	if err != nil || expRes.IsError {
		t.Fatalf("export_session_as_baseline failed: err=%v res=%+v", err, expRes)
	}

	// Load saved baseline and verify supports_1rtt_psk == true because session 2 resumed!
	loaded, err := parity.LoadBaselineByName(baselinesDir, "chrome_mcp_test")
	if err != nil || !loaded.TLS.Supports1RTTPSK {
		t.Fatalf("expected saved baseline with Supports1RTTPSK=true, err=%v got=%+v", err, loaded)
	}

	// Test analyze_host_resumption
	resumpRes, err := c.CallTool(ctx, mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "analyze_host_resumption",
			Arguments: map[string]any{"sni": "www.google.com"},
		},
	})
	if err != nil || resumpRes.IsError {
		t.Fatalf("analyze_host_resumption failed: %v", err)
	}
	txt := resumpRes.Content[0].(mcp.TextContent).Text
	var ra ResumptionAnalysis
	if err := json.Unmarshal([]byte(txt), &ra); err != nil || ra.ResumedPSKCount != 1 || !ra.Supports1RTTPSK {
		t.Fatalf("unexpected resumption analysis: err=%v %+v", err, ra)
	}

	// Test resources: parity://sessions/latest/report & parity://baselines/chrome_mcp_test
	r1, err := c.ReadResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "parity://sessions/latest/report"},
	})
	if err != nil || len(r1.Contents) == 0 {
		t.Fatalf("read latest report resource failed: %v", err)
	}
	r2, err := c.ReadResource(ctx, mcp.ReadResourceRequest{
		Params: mcp.ReadResourceParams{URI: "parity://baselines/chrome_mcp_test"},
	})
	if err != nil || len(r2.Contents) == 0 {
		t.Fatalf("read baseline template resource failed: %v", err)
	}
}
