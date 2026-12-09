package report

import (
	"strings"
	"testing"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/storage"
)

func TestReportExporters(t *testing.T) {
	sess := &storage.StoredSession{
		SessionSummary: storage.SessionSummary{
			ID:           1,
			SessionNumber: 1,
			SNI:          "example.com",
			Destination:  "example.com:443",
			SourceAddr:   "127.0.0.1:40000",
			Protocol:     "TLS 1.3 / H2",
			JA4:          "t13d1516h2_abc_def",
			AkamaiH2:     "1:65536|15663105|0|m,a,s,p",
			PQCSupported: true,
			ALPN:         "h2",
		},
		JA4r: "t13d1516h2_1301_000a",
		TLSInfo: &inspector.ClientHelloInfo{
			MaxVersion:     0x0304,
			MaxVersionName: "TLS 1.3",
			SNI:            "example.com",
			ALPN:           []string{"h2"},
			Extensions: []inspector.ExtensionInfo{
				{ID: 0x0000, Hex: "0x0000", Name: "server_name", DataLength: 16, Summary: "example.com"},
			},
		},
	}

	b := &parity.Baseline{
		Name:        "chrome_test",
		DisplayName: "Chrome Test",
		TLS: parity.TLSBaseline{
			MaxVersion:     "0x0304",
			GREASEExpected: true,
			PQC:            parity.PQCBaseline{Required: true},
			ALPN:           []string{"h2"},
		},
	}

	bundle := BuildReportBundle([]*storage.StoredSession{sess}, b, "")
	for _, fmtKind := range []Format{FormatMarkdown, FormatJSON, FormatHTML} {
		out, err := Export(bundle, fmtKind)
		if err != nil {
			t.Fatalf("Export(%s): %v", fmtKind, err)
		}
		if !strings.Contains(out, "example.com") || !strings.Contains(out, "t13d1516h2_abc_def") {
			t.Fatalf("Export(%s) missing expected metadata", fmtKind)
		}
	}
}
