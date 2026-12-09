package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	mcpserver "github.com/daniloflorenzano/carcara/internal/mcp"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/proxy"
	"github.com/daniloflorenzano/carcara/internal/storage"
	"github.com/daniloflorenzano/carcara/internal/version"
)

func TestAppServiceAndAPIMiddleware(t *testing.T) {
	tmp := t.TempDir()
	store, err := storage.OpenStore(tmp + "/app.db")
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	b, err := parity.LoadBaselineByName("baselines", "chrome_158_linux")
	if err != nil {
		t.Fatalf("LoadBaselineByName: %v", err)
	}
	if err := store.SetActiveBaseline(b); err != nil {
		t.Fatalf("SetActiveBaseline: %v", err)
	}

	ca, err := proxy.NewCAManager(tmp + "/ca")
	if err != nil {
		t.Fatalf("NewCAManager: %v", err)
	}
	tracker := inspector.NewRTTTracker()
	mcpSrv := mcpserver.New(mcpserver.Options{Store: store, BaselinesDir: "baselines"})

	appSvc := NewApp(store, ca, tracker, nil, mcpSrv, "baselines", tmp+"/ca", "127.0.0.1:0", proxy.UpstreamStandard, "", "")

	st, err := appSvc.StartCapture("127.0.0.1:0", "standard")
	if err != nil || !st.ProxyRunning {
		t.Fatalf("StartCapture failed: err=%v st=%+v", err, st)
	}
	defer func() { _, _ = appSvc.StopCapture() }()

	if st.ActiveBaseline != "chrome_158_linux" || st.CASPKIHash == "" || st.Version != version.Version || st.DocsURL != "https://github.com/daniloflorenzano/carcara#readme" {
		t.Fatalf("unexpected status: %+v", st)
	}

	if err := appSvc.OpenExternalURL("javascript:alert(1)"); err == nil {
		t.Fatalf("expected error for javascript: scheme")
	}
	if err := appSvc.OpenExternalURL("file:///etc/passwd"); err == nil {
		t.Fatalf("expected error for file: scheme")
	}
	if err := appSvc.OpenExternalURL("https://github.com/daniloflorenzano/carcara#readme"); err == nil || err.Error() != "external browser launcher unavailable in headless mode" {
		t.Fatalf("expected headless-unavailable error for valid https URL, got: %v", err)
	}

	if stUp, err := appSvc.SetUpstreamProxy("socks5://127.0.0.1:1080"); err != nil || stUp.UpstreamProxy != "socks5://127.0.0.1:1080" {
		t.Fatalf("SetUpstreamProxy valid failed: err=%v st=%+v", err, stUp)
	}
	if _, err := appSvc.SetUpstreamProxy("ftp://127.0.0.1:21"); err == nil {
		t.Fatalf("expected error for invalid upstream proxy scheme")
	}
	if stCleared, err := appSvc.SetUpstreamProxy(""); err != nil || stCleared.UpstreamProxy != "" {
		t.Fatalf("SetUpstreamProxy clear failed: err=%v st=%+v", err, stCleared)
	}

	if v := appSvc.ValidateFilter(`sni == "example.com" && parity.score < 90`); !v.Valid {
		t.Fatalf("expected valid filter, got %+v", v)
	}
	if v := appSvc.ValidateFilter(`bad_field == 1`); v.Valid {
		t.Fatalf("expected invalid filter")
	}

	// Seed one session and query via GetSessions + GetSessionDetail + ExportReport
	store.EnqueueSession(proxy.CapturedSession{
		SessionNumber:  1,
		CapturedAt:     time.Now().UTC(),
		SourceAddr:     "127.0.0.1:51111",
		Destination:    "example.com:443",
		SNI:            "example.com",
		Protocol:       "TLS 1.3 / H2",
		UpstreamMode:   "standard",
		HandshakeMs:    5.4,
		JA4:            "t13d1517h2_8daaf6152771_cb7bf5808d99",
		RawClientHello: []byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00},
		TLSInfo: &inspector.ClientHelloInfo{
			MaxVersion:     0x0304,
			MaxVersionName: "TLS 1.3",
			SNI:            "example.com",
			GREASEPresent:  true,
		},
	})
	if err := store.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	page, err := appSvc.GetSessions(0, 50, "", "")
	if err != nil || page.TotalCount != 1 {
		t.Fatalf("GetSessions failed: err=%v page=%+v", err, page)
	}

	detail, err := appSvc.GetSessionDetail(page.Items[0].ID, "chrome_158_linux")
	if err != nil || detail.RawClientHelloHex == "" {
		t.Fatalf("GetSessionDetail failed: err=%v detail=%+v", err, detail)
	}

	exp, err := appSvc.ExportReport(page.Items[0].ID, "", "chrome_158_linux", "md")
	if err != nil || exp.Content == "" {
		t.Fatalf("ExportReport failed: err=%v", err)
	}

	// Verify /api/GetStatus HTTP middleware
	handler := appSvc.APIMiddleware(http.NotFoundHandler())
	req := httptest.NewRequest(http.MethodPost, "/api/GetStatus", bytes.NewReader([]byte("[]")))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("APIMiddleware /api/GetStatus code=%d", rec.Code)
	}
	var gotStatus AppStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &gotStatus); err != nil || !gotStatus.ProxyRunning {
		t.Fatalf("unexpected APIMiddleware JSON: %v %+v", err, gotStatus)
	}
}
