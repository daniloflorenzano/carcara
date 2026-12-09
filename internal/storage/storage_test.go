package storage

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/proxy"
)

func TestFilterEngineCompilation(t *testing.T) {
	cases := []struct {
		expr    string
		wantErr bool
	}{
		{`sni == "example.com" && parity.score < 90`, false},
		{`tls.pqc == false`, false},
		{`protocol contains "H2" || tls.psk == true`, false},
		{`!(ja4 == "t13d") && score >= 50`, false},
		{`google.com`, false},
		{``, false},
		{`unknown_field == 1`, true},
		{`sni == "unterminated`, true},
		{`parity.score < "abc"`, true},
	}

	for _, tc := range cases {
		sqlStr, args, err := CompileFilter(tc.expr)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected error for %q, got sql=%q", tc.expr, sqlStr)
			}
		} else {
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.expr, err)
			}
			if sqlStr == "" {
				t.Fatalf("empty SQL for %q", tc.expr)
			}
			_ = args
		}
	}
}

func TestSQLiteConcurrencyAndPagination(t *testing.T) {
	dbPath := t.TempDir() + "/test.db"
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	b := &parity.Baseline{
		Name:        "test_b",
		DisplayName: "Test Baseline",
		TLS: parity.TLSBaseline{
			MaxVersion:     "0x0304",
			GREASEExpected: true,
			PQC:            parity.PQCBaseline{Required: true},
			ALPN:           []string{"h2"},
		},
	}
	if err := store.SetActiveBaseline(b); err != nil {
		t.Fatalf("SetActiveBaseline: %v", err)
	}

	var wg sync.WaitGroup
	for i := 1; i <= 40; i++ {
		wg.Add(1)
		go func(n int64) {
			defer wg.Done()
			sni := "fast.example.com"
			pqc := true
			if n%2 == 0 {
				sni = "legacy.example.com"
				pqc = false
			}
			store.EnqueueSession(proxy.CapturedSession{
				SessionNumber:   n,
				CapturedAt:      time.Now().UTC(),
				SourceAddr:      fmt.Sprintf("127.0.0.1:%d", 50000+n),
				Destination:     sni + ":443",
				SNI:             sni,
				Protocol:        "TLS 1.3 / H2",
				UpstreamMode:    "standard",
				HandshakeMs:     12.5,
				JA4:             "t13d1516h2_000_000",
				PQCSupported:    pqc,
				PQCKeyShareSent: pqc,
				GREASEPresent:   true,
				ALPN:            "h2",
				TLSInfo: &inspector.ClientHelloInfo{
					MaxVersion:     0x0304,
					MaxVersionName: "TLS 1.3",
					SNI:            sni,
					GREASEPresent:  true,
					ALPN:           []string{"h2"},
					PQC:            inspector.PQCInfo{Supported: pqc, KeyShareSent: pqc},
				},
			})
		}(int64(i))
	}
	wg.Wait()

	if err := store.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	page, err := store.ListSessions(0, 10, `sni == "legacy.example.com" && tls.pqc == false`)
	if err != nil {
		t.Fatalf("ListSessions filtered: %v", err)
	}
	if page.TotalCount != 20 || len(page.Items) != 10 {
		t.Fatalf("expected total=20 len=10, got total=%d len=%d", page.TotalCount, len(page.Items))
	}

	// Test H2 update pipeline
	store.EnqueueH2Update(proxy.H2Update{
		SessionNumber: 1,
		AkamaiH2:      "1:65536|15663105|0|m,a,s,p",
		Method:        "GET",
		Path:          "/index.html",
		UserAgent:     "Chrome/158",
		Info:          "ClientHello -> GET /index.html",
		H2Info: inspector.H2InitialInfo{
			PrefaceSeen:       true,
			AkamaiFingerprint: "1:65536|15663105|0|m,a,s,p",
			Method:            "GET",
			Path:              "/index.html",
		},
	})
	if err := store.Flush(context.Background()); err != nil {
		t.Fatalf("Flush after H2 update: %v", err)
	}

	fullSess, err := store.GetSessionByNumber(1)
	if err != nil {
		t.Fatalf("GetSessionByNumber(1): %v", err)
	}
	if fullSess.Method != "GET" || fullSess.AkamaiH2 != "1:65536|15663105|0|m,a,s,p" {
		t.Fatalf("H2 update did not persist: %+v", fullSess)
	}
	byID, err := store.GetSessionByID(fullSess.ID)
	if err != nil || byID.SessionNumber != 1 {
		t.Fatalf("GetSessionByID(%d) mismatch: err=%v got=%+v", fullSess.ID, err, byID)
	}
}
