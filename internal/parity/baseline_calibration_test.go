package parity

import (
	"crypto/tls"
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/proxy"
)

func TestCalibratedChrome158BaselineSchemaAndDivergence(t *testing.T) {
	baselinesDir := filepath.Join("..", "..", "baselines")
	b, err := LoadBaselineByName(baselinesDir, "chrome_158_linux")
	if err != nil {
		t.Fatalf("LoadBaselineByName(chrome_158_linux): %v", err)
	}
	if b.JA4Template != "t13d1517h2_8daaf6152771_cb7bf5808d99" {
		t.Fatalf("unexpected JA4 template: %s", b.JA4Template)
	}
	if b.AkamaiH2Fingerprint != "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p" {
		t.Fatalf("unexpected Akamai H2 fingerprint: %s", b.AkamaiH2Fingerprint)
	}
	if !b.TLS.PQC.Required || !b.TLS.Supports1RTTPSK || !b.TLS.GREASEExpected {
		t.Fatalf("expected PQC, 1-RTT PSK, and GREASE in calibrated baseline: %+v", b.TLS)
	}

	// Capture a real standard Go crypto/tls ClientHello and evaluate against chrome_158_linux.
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	rawCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 8192)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		rawCh <- buf[:n]
		_ = c2.Close()
	}()

	go func() {
		tc := tls.Client(c1, &tls.Config{
			ServerName:         "www.google.com",
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: false,
		})
		_ = tc.Handshake()
	}()

	raw := <-rawCh
	// Normalize single record if needed and parse
	if len(raw) < 9 {
		t.Fatalf("failed to capture Go ClientHello")
	}
	_ = binary.BigEndian.Uint16(raw[3:5])
	ch, err := inspector.ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello(Go stdlib): %v", err)
	}
	ja4 := inspector.ComputeJA4(ch)
	goSess := &proxy.CapturedSession{
		SessionNumber:   1,
		CapturedAt:      time.Now().UTC(),
		SNI:             ch.SNI,
		JA4:             ja4.JA4,
		JA4r:            ja4.JA4r,
		GREASEPresent:   ch.GREASEPresent,
		PQCSupported:    ch.PQC.Supported,
		PQCKeyShareSent: ch.PQC.KeyShareSent,
		TLSInfo:         ch,
	}

	res := Evaluate(goSess, b)
	if res.Score >= 85 || res.WarningCount+res.CriticalCount == 0 {
		t.Fatalf("expected Go crypto/tls client to diverge visibly from Chrome 158 baseline, got %+v", res)
	}
}
