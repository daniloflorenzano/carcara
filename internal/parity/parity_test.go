package parity

import (
	"testing"
	"time"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/proxy"
)

func makeModernSession(psk bool, permuted bool) *proxy.CapturedSession {
	exts := []inspector.ExtensionInfo{
		{ID: 0x0a0a, Hex: "0x0a0a", Name: "GREASE", IsGREASE: true},
		{ID: 0x0000, Hex: "0x0000", Name: "server_name"},
		{ID: 0x000a, Hex: "0x000a", Name: "supported_groups"},
		{ID: 0x0010, Hex: "0x0010", Name: "application_layer_protocol_negotiation"},
		{ID: 0x001b, Hex: "0x001b", Name: "compress_certificate"},
		{ID: 0x002b, Hex: "0x002b", Name: "supported_versions"},
		{ID: 0x002d, Hex: "0x002d", Name: "psk_key_exchange_modes"},
		{ID: 0x0033, Hex: "0x0033", Name: "key_share"},
		{ID: 0x44cd, Hex: "0x44cd", Name: "application_settings_new"},
		{ID: 0xfe0d, Hex: "0xfe0d", Name: "encrypted_client_hello"},
	}
	if permuted {
		// Swap two non-PSK extensions like Chrome does randomly per connection
		exts[1], exts[4] = exts[4], exts[1]
	}
	if psk {
		exts = append(exts, inspector.ExtensionInfo{ID: 0x0029, Hex: "0x0029", Name: "pre_shared_key"})
	}

	ch := &inspector.ClientHelloInfo{
		ClientVersion:    0x0303,
		ClientVersionHex: "0x0303",
		MaxVersion:       0x0304,
		MaxVersionHex:    "0x0304",
		MaxVersionName:   "TLS 1.3",
		SNI:              "www.google.com",
		SNIType:          "d",
		GREASEPresent:    true,
		ALPSPresent:      true,
		ECHPresent:       true,
		PSKPresent:       psk,
		ALPN:             []string{"h2", "http/1.1"},
		CipherSuites: []inspector.CipherSuiteInfo{
			{ID: 0x1a1a, Name: "GREASE", IsGREASE: true},
			{ID: 0x1301, Name: "TLS_AES_128_GCM_SHA256"},
			{ID: 0x1302, Name: "TLS_AES_256_GCM_SHA384"},
			{ID: 0x1303, Name: "TLS_CHACHA20_POLY1305_SHA256"},
		},
		Extensions: exts,
		SignatureAlgorithms: []inspector.SignatureAlgInfo{
			{ID: 0x0403, Name: "ecdsa_secp256r1_sha256"},
		},
		PQC: inspector.PQCInfo{
			Supported:       true,
			KeyShareSent:    true,
			PrimaryGroup:    "X25519MLKEM768",
			SupportedGroups: []string{"GREASE", "X25519MLKEM768", "X25519", "secp256r1"},
			KeyShareGroups:  []string{"GREASE", "X25519MLKEM768"},
		},
	}
	ja4 := inspector.ComputeJA4(ch)
	h2 := &inspector.H2InitialInfo{
		PrefaceSeen: true,
		Settings: []inspector.H2Setting{
			{ID: 1, Name: "HEADER_TABLE_SIZE", Value: 65536},
			{ID: 2, Name: "ENABLE_PUSH", Value: 0},
			{ID: 4, Name: "INITIAL_WINDOW_SIZE", Value: 6291456},
			{ID: 6, Name: "MAX_HEADER_LIST_SIZE", Value: 262144},
		},
		WindowUpdateIncrement: 15663105,
		PseudoHeaderOrder:     []string{":method", ":authority", ":scheme", ":path"},
	}
	h2.AkamaiFingerprint = inspector.ComputeAkamaiH2Fingerprint(h2)

	return &proxy.CapturedSession{
		SessionNumber:   1,
		CapturedAt:      time.Now().UTC(),
		SNI:             "www.google.com",
		JA4:             ja4.JA4,
		JA4r:            ja4.JA4r,
		AkamaiH2:        h2.AkamaiFingerprint,
		PQCSupported:    true,
		PQCKeyShareSent: true,
		PSKResumed:      psk,
		GREASEPresent:   true,
		ALPN:            "h2",
		TLSInfo:         ch,
		H2Info:          h2,
	}
}

func TestBaselineSelfValidationAndDivergence(t *testing.T) {
	full := makeModernSession(false, false)
	b, err := BuildBaselineFromSession(full, "chrome_test", "Chrome Test", true)
	if err != nil {
		t.Fatalf("BuildBaselineFromSession: %v", err)
	}

	// Self-evaluation must yield 100%
	resSelf := Evaluate(full, b)
	if resSelf.Score != 100 || resSelf.CriticalCount != 0 || resSelf.WarningCount != 0 {
		t.Fatalf("expected 100%% self-validation, got %+v", resSelf)
	}

	// Permuted + 1-RTT PSK resumed Chrome session must also score 100%
	resumed := makeModernSession(true, true)
	resResumed := Evaluate(resumed, b)
	if resResumed.Score != 100 || resResumed.CriticalCount != 0 || resResumed.WarningCount != 0 {
		t.Fatalf("expected 100%% for permuted 1-RTT PSK Chrome session, got %+v", resResumed)
	}

	// Non-PQC, non-GREASE client must drop score significantly
	legacy := makeModernSession(false, false)
	legacy.TLSInfo.GREASEPresent = false
	legacy.TLSInfo.PQC.Supported = false
	legacy.TLSInfo.PQC.KeyShareSent = false
	legacy.TLSInfo.PQC.SupportedGroups = []string{"X25519", "secp256r1"}
	legacy.TLSInfo.PQC.KeyShareGroups = []string{"X25519"}
	resLegacy := Evaluate(legacy, b)
	if resLegacy.Score >= 75 || resLegacy.CriticalCount == 0 {
		t.Fatalf("expected legacy client to fail PQC/GREASE with low score, got %+v", resLegacy)
	}

	// Save & Reload
	dir := t.TempDir()
	if _, err := SaveBaseline(dir, b); err != nil {
		t.Fatalf("SaveBaseline: %v", err)
	}
	loaded, err := LoadBaselines(dir)
	if err != nil || len(loaded) != 1 || loaded[0].Name != "chrome_test" {
		t.Fatalf("LoadBaselines failed: %v %+v", err, loaded)
	}
}
