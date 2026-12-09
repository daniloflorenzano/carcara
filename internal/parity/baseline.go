package parity

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/daniloflorenzano/carcara/internal/proxy"
)

// Baseline represents a reference browser TLS + HTTP/2 fingerprint profile.
type Baseline struct {
	Name                string        `json:"name"`
	DisplayName         string        `json:"display_name"`
	CapturedAt          string        `json:"captured_at"`
	BrowserVersion      string        `json:"browser_version,omitempty"`
	OS                  string        `json:"os,omitempty"`
	JA4Template         string        `json:"ja4_template"`
	AkamaiH2Fingerprint string        `json:"akamai_h2_fingerprint"`
	TLS                 TLSBaseline   `json:"tls"`
	HTTP2               HTTP2Baseline `json:"http2"`
}

// TLSBaseline specifies expected TLS ClientHello characteristics.
type TLSBaseline struct {
	MinVersion      string      `json:"min_version"`
	MaxVersion      string      `json:"max_version"`
	GREASEExpected  bool        `json:"grease_expected"`
	CipherSuites    []string    `json:"cipher_suites"`
	ExtensionsOrder []string    `json:"extensions_order"`
	PQC             PQCBaseline `json:"pqc"`
	ALPN            []string    `json:"alpn"`
	Supports1RTTPSK bool        `json:"supports_1rtt_psk"`
}

// PQCBaseline defines Post-Quantum KEM expectations.
type PQCBaseline struct {
	Required        bool     `json:"required"`
	SupportedGroups []string `json:"supported_groups"`
	KeyShareGroups  []string `json:"key_share_groups"`
}

// HTTP2Baseline defines expected initial HTTP/2 frame parameters.
type HTTP2Baseline struct {
	SettingsOrder         []string          `json:"settings_order"`
	SettingsValues        map[string]uint32 `json:"settings_values"`
	WindowUpdateIncrement uint32            `json:"window_update_increment"`
	PseudoHeaderOrder     []string          `json:"pseudo_header_order"`
}

// BaselineSummary is a lightweight descriptor exposed to UI and MCP listings.
type BaselineSummary struct {
	Name                string `json:"name"`
	DisplayName         string `json:"display_name"`
	CapturedAt          string `json:"captured_at"`
	BrowserVersion      string `json:"browser_version,omitempty"`
	JA4Template         string `json:"ja4_template"`
	AkamaiH2Fingerprint string `json:"akamai_h2_fingerprint"`
	PQCRequired         bool   `json:"pqc_required"`
	Supports1RTTPSK     bool   `json:"supports_1rtt_psk"`
}

// Summary returns a lightweight descriptor for this baseline.
func (b *Baseline) Summary() BaselineSummary {
	return BaselineSummary{
		Name:                b.Name,
		DisplayName:         b.DisplayName,
		CapturedAt:          b.CapturedAt,
		BrowserVersion:      b.BrowserVersion,
		JA4Template:         b.JA4Template,
		AkamaiH2Fingerprint: b.AkamaiH2Fingerprint,
		PQCRequired:         b.TLS.PQC.Required,
		Supports1RTTPSK:     b.TLS.Supports1RTTPSK,
	}
}

// LoadBaselines reads all *.json baseline files from dir sorted by Name.
func LoadBaselines(dir string) ([]*Baseline, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("ensure baselines dir: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read baselines dir: %w", err)
	}

	var out []*Baseline
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var b Baseline
		if err := json.Unmarshal(data, &b); err != nil {
			continue
		}
		if b.Name == "" {
			b.Name = strings.TrimSuffix(entry.Name(), ".json")
		}
		out = append(out, &b)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// LoadBaselineByName reads a specific baseline by name from dir.
func LoadBaselineByName(dir, name string) (*Baseline, error) {
	list, err := LoadBaselines(dir)
	if err != nil {
		return nil, err
	}
	for _, b := range list {
		if b.Name == name {
			return b, nil
		}
	}
	return nil, fmt.Errorf("baseline %q not found in %s", name, dir)
}

// BuildBaselineFromSession converts a clean captured session (e.g., from real Chrome)
// into a normalized Baseline JSON model (replacing random GREASE IDs with "GREASE" markers).
func BuildBaselineFromSession(sess *proxy.CapturedSession, name, displayName string, supportsPSK bool) (*Baseline, error) {
	if sess == nil || sess.TLSInfo == nil {
		return nil, fmt.Errorf("session has no parsed TLS ClientHello")
	}
	ch := sess.TLSInfo

	ciphers := make([]string, 0, len(ch.CipherSuites))
	for _, cs := range ch.CipherSuites {
		if cs.IsGREASE {
			ciphers = append(ciphers, "GREASE")
		} else {
			ciphers = append(ciphers, cs.Name)
		}
	}

	exts := make([]string, 0, len(ch.Extensions))
	for _, ext := range ch.Extensions {
		if ext.IsGREASE {
			exts = append(exts, "GREASE")
		} else {
			exts = append(exts, ext.Name)
		}
	}

	supGroups := append([]string(nil), ch.PQC.SupportedGroups...)
	ksGroups := append([]string(nil), ch.PQC.KeyShareGroups...)

	b := &Baseline{
		Name:                sanitizeBaselineName(name),
		DisplayName:         displayName,
		CapturedAt:          sess.CapturedAt.UTC().Format(time.RFC3339),
		JA4Template:         sess.JA4,
		AkamaiH2Fingerprint: sess.AkamaiH2,
		TLS: TLSBaseline{
			MinVersion:      ch.ClientVersionHex,
			MaxVersion:      ch.MaxVersionHex,
			GREASEExpected:  ch.GREASEPresent,
			CipherSuites:    ciphers,
			ExtensionsOrder: exts,
			PQC: PQCBaseline{
				Required:        ch.PQC.Supported,
				SupportedGroups: supGroups,
				KeyShareGroups:  ksGroups,
			},
			ALPN:            append([]string(nil), ch.ALPN...),
			Supports1RTTPSK: supportsPSK || sess.PSKResumed || sess.ResumptionStats.Supports1RTTPSK,
		},
	}

	if sess.H2Info != nil && sess.H2Info.PrefaceSeen {
		settingsOrder := make([]string, 0, len(sess.H2Info.Settings))
		settingsValues := make(map[string]uint32, len(sess.H2Info.Settings))
		for _, st := range sess.H2Info.Settings {
			settingsOrder = append(settingsOrder, st.Name)
			settingsValues[st.Name] = st.Value
		}
		b.HTTP2 = HTTP2Baseline{
			SettingsOrder:         settingsOrder,
			SettingsValues:        settingsValues,
			WindowUpdateIncrement: sess.H2Info.WindowUpdateIncrement,
			PseudoHeaderOrder:     append([]string(nil), sess.H2Info.PseudoHeaderOrder...),
		}
	}

	if sess.UserAgent != "" {
		if idx := strings.Index(sess.UserAgent, "Chrome/"); idx >= 0 {
			rest := sess.UserAgent[idx+len("Chrome/"):]
			if sp := strings.IndexByte(rest, ' '); sp > 0 {
				b.BrowserVersion = rest[:sp]
			} else {
				b.BrowserVersion = rest
			}
		}
	}

	return b, nil
}

// SaveBaseline serializes b into <dir>/<b.Name>.json and returns the written file path.
func SaveBaseline(dir string, b *Baseline) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("create baselines dir: %w", err)
	}
	safeName := sanitizeBaselineName(b.Name)
	b.Name = safeName
	outPath := filepath.Join(dir, safeName+".json")
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal baseline: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		return "", fmt.Errorf("write baseline %s: %w", outPath, err)
	}
	return outPath, nil
}

func sanitizeBaselineName(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, ".json")
	var out strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			out.WriteRune(r)
		} else {
			out.WriteRune('_')
		}
	}
	if out.Len() == 0 {
		return "custom_baseline"
	}
	return out.String()
}
