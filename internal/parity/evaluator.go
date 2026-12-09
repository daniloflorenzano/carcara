package parity

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/proxy"
)

// Severity classifies parity deviations between captured traffic and a browser baseline.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityWarning  Severity = "WARNING"
	SeverityInfo     Severity = "INFO"
)

// ParityDiff describes one specific mismatch or observation against the target baseline.
type ParityDiff struct {
	Category string   `json:"category"`
	Field    string   `json:"field"`
	Severity Severity `json:"severity"`
	Expected string   `json:"expected"`
	Actual   string   `json:"actual"`
	Message  string   `json:"message"`
	SpanPath string   `json:"span_path,omitempty"`
}

// ParityResult summarizes the conformity evaluation of a captured session against a baseline.
type ParityResult struct {
	BaselineName        string       `json:"baseline_name"`
	BaselineDisplayName string       `json:"baseline_display_name"`
	Score               int          `json:"score"`
	CriticalCount       int          `json:"critical_count"`
	WarningCount        int          `json:"warning_count"`
	InfoCount           int          `json:"info_count"`
	Diffs               []ParityDiff `json:"diffs"`
}

// Evaluate compares sess against baseline and produces a 0..100 score and structured diffs.
func Evaluate(sess *proxy.CapturedSession, baseline *Baseline) ParityResult {
	res := ParityResult{
		Score: 100,
	}
	if baseline == nil {
		res.Diffs = append(res.Diffs, ParityDiff{
			Category: "Baseline",
			Field:    "baseline",
			Severity: SeverityInfo,
			Message:  "No target baseline selected; returning raw capture inspection only.",
		})
		res.InfoCount = 1
		return res
	}

	res.BaselineName = baseline.Name
	res.BaselineDisplayName = baseline.DisplayName

	if sess == nil || sess.TLSInfo == nil {
		res.Score = 0
		res.CriticalCount = 1
		res.Diffs = append(res.Diffs, ParityDiff{
			Category: "TLS",
			Field:    "client_hello",
			Severity: SeverityCritical,
			Expected: "TLS ClientHello",
			Actual:   "none",
			Message:  "No TLS ClientHello captured (plain HTTP or unparsed connection).",
		})
		return res
	}

	ch := sess.TLSInfo
	penalty := 0
	addDiff := func(d ParityDiff, pts int) {
		res.Diffs = append(res.Diffs, d)
		switch d.Severity {
		case SeverityCritical:
			res.CriticalCount++
		case SeverityWarning:
			res.WarningCount++
		case SeverityInfo:
			res.InfoCount++
		}
		penalty += pts
	}

	// 1. TLS Version
	expectedMaxVer := parseHexUint16(baseline.TLS.MaxVersion, 0x0304)
	if ch.MaxVersion < expectedMaxVer {
		addDiff(ParityDiff{
			Category: "TLS Version",
			Field:    "supported_versions",
			Severity: SeverityCritical,
			Expected: inspector.TLSVersionName(expectedMaxVer),
			Actual:   ch.MaxVersionName,
			Message:  fmt.Sprintf("Client negotiated max TLS %s, baseline requires %s", ch.MaxVersionName, inspector.TLSVersionName(expectedMaxVer)),
			SpanPath: "tls.ext.supported_versions",
		}, 25)
	}

	// 2. GREASE (RFC 8701)
	if baseline.TLS.GREASEExpected && !ch.GREASEPresent {
		addDiff(ParityDiff{
			Category: "GREASE",
			Field:    "grease_present",
			Severity: SeverityWarning,
			Expected: "true",
			Actual:   "false",
			Message:  "ClientHello contains zero GREASE values (cipher suites, extensions, groups, or versions)",
			SpanPath: "tls.cipher_suites",
		}, 10)
	}

	// 3. Post-Quantum Cryptography (PQC)
	if baseline.TLS.PQC.Required {
		if !ch.PQC.Supported {
			addDiff(ParityDiff{
				Category: "PQC",
				Field:    "supported_groups",
				Severity: SeverityCritical,
				Expected: strings.Join(nonGREASE(baseline.TLS.PQC.SupportedGroups), ", "),
				Actual:   strings.Join(nonGREASE(ch.PQC.SupportedGroups), ", "),
				Message:  "Missing Post-Quantum hybrid KEM group (e.g., X25519MLKEM768) in supported_groups",
				SpanPath: "tls.ext.supported_groups",
			}, 25)
		} else if !ch.PQC.KeyShareSent {
			addDiff(ParityDiff{
				Category: "PQC",
				Field:    "key_share",
				Severity: SeverityWarning,
				Expected: strings.Join(nonGREASE(baseline.TLS.PQC.KeyShareGroups), ", "),
				Actual:   strings.Join(nonGREASE(ch.PQC.KeyShareGroups), ", "),
				Message:  "PQC group advertised in supported_groups, but public key share was omitted from key_share",
				SpanPath: "tls.ext.key_share",
			}, 15)
		} else {
			expPrimary := firstNonGREASE(baseline.TLS.PQC.KeyShareGroups)
			actPrimary := firstNonGREASE(ch.PQC.KeyShareGroups)
			if expPrimary != "" && actPrimary != "" && expPrimary != actPrimary {
				addDiff(ParityDiff{
					Category: "PQC",
					Field:    "key_share_order",
					Severity: SeverityWarning,
					Expected: expPrimary,
					Actual:   actPrimary,
					Message:  fmt.Sprintf("Primary key_share group %q differs from baseline %q", actPrimary, expPrimary),
					SpanPath: "tls.ext.key_share",
				}, 5)
			}
		}
	}

	// 4. Cipher Suites
	expCiphers := nonGREASE(baseline.TLS.CipherSuites)
	actCiphers := make([]string, 0, len(ch.CipherSuites))
	for _, cs := range ch.CipherSuites {
		if !cs.IsGREASE {
			actCiphers = append(actCiphers, cs.Name)
		}
	}
	missingCiphers := diffMissing(expCiphers, actCiphers)
	if len(missingCiphers) > 0 {
		pts := min(15, 5*len(missingCiphers))
		addDiff(ParityDiff{
			Category: "Cipher Suites",
			Field:    "cipher_suites",
			Severity: SeverityWarning,
			Expected: strings.Join(expCiphers, ", "),
			Actual:   strings.Join(actCiphers, ", "),
			Message:  fmt.Sprintf("Missing %d baseline cipher suite(s): %s", len(missingCiphers), strings.Join(missingCiphers, ", ")),
			SpanPath: "tls.cipher_suites",
		}, pts)
	} else if !equalStringSlices(expCiphers, actCiphers) {
		addDiff(ParityDiff{
			Category: "Cipher Suites",
			Field:    "cipher_suites_order",
			Severity: SeverityInfo,
			Expected: strings.Join(expCiphers, ", "),
			Actual:   strings.Join(actCiphers, ", "),
			Message:  "Cipher suite count or ordering differs slightly from baseline",
			SpanPath: "tls.cipher_suites",
		}, 0)
	}

	// 5. Extensions (handling Chrome random extension permutation + ALPS codepoint variants + PSK last)
	expExts := normalizeExtList(baseline.TLS.ExtensionsOrder)
	actExts := make([]string, 0, len(ch.Extensions))
	var actNonGREASEOrdered []string
	for _, ext := range ch.Extensions {
		if ext.IsGREASE {
			continue
		}
		actNonGREASEOrdered = append(actNonGREASEOrdered, canonicalExtName(ext.Name))
		if ext.Name == "padding" || ext.Name == "pre_shared_key" {
			continue
		}
		actExts = append(actExts, canonicalExtName(ext.Name))
	}

	// RFC 8446: pre_shared_key MUST be the final extension if present.
	if ch.PSKPresent && len(actNonGREASEOrdered) > 0 && actNonGREASEOrdered[len(actNonGREASEOrdered)-1] != "pre_shared_key" {
		addDiff(ParityDiff{
			Category: "Extensions",
			Field:    "pre_shared_key",
			Severity: SeverityCritical,
			Expected: "last extension",
			Actual:   actNonGREASEOrdered[len(actNonGREASEOrdered)-1],
			Message:  "RFC 8446 violation: pre_shared_key must be the final extension in ClientHello",
			SpanPath: "tls.ext.pre_shared_key",
		}, 15)
	}

	missingExts := diffMissing(expExts, actExts)
	// Do not penalize missing session_ticket or ech on PSK/non-ECH if optional, or penalize modern extensions clearly.
	var significantMissing []string
	for _, m := range missingExts {
		if m == "padding" || m == "pre_shared_key" {
			continue
		}
		significantMissing = append(significantMissing, m)
	}
	if len(significantMissing) > 0 {
		pts := min(20, 4*len(significantMissing))
		addDiff(ParityDiff{
			Category: "Extensions",
			Field:    "extensions_set",
			Severity: SeverityWarning,
			Expected: strings.Join(expExts, ", "),
			Actual:   strings.Join(actExts, ", "),
			Message:  fmt.Sprintf("Missing baseline TLS extension(s): %s", strings.Join(significantMissing, ", ")),
			SpanPath: "tls.extensions",
		}, pts)
	} else if !equalStringSlices(expExts, actExts) {
		// Modern Chrome randomizes TLS extension order on every handshake — report as INFO with 0 penalty.
		addDiff(ParityDiff{
			Category: "Extensions",
			Field:    "extensions_order",
			Severity: SeverityInfo,
			Expected: strings.Join(expExts, ", "),
			Actual:   strings.Join(actExts, ", "),
			Message:  "All baseline extensions present; extension ordering permuted (normal modern browser behavior)",
			SpanPath: "tls.extensions",
		}, 0)
	}

	// 6. ALPN
	if len(baseline.TLS.ALPN) > 0 {
		if !equalStringSlices(baseline.TLS.ALPN, ch.ALPN) {
			hasH2 := containsString(ch.ALPN, "h2")
			wantsH2 := containsString(baseline.TLS.ALPN, "h2")
			if wantsH2 && !hasH2 {
				addDiff(ParityDiff{
					Category: "ALPN",
					Field:    "alpn",
					Severity: SeverityCritical,
					Expected: strings.Join(baseline.TLS.ALPN, ", "),
					Actual:   strings.Join(ch.ALPN, ", "),
					Message:  "Client did not advertise HTTP/2 (h2) in ALPN",
					SpanPath: "tls.ext.application_layer_protocol_negotiation",
				}, 15)
			} else {
				addDiff(ParityDiff{
					Category: "ALPN",
					Field:    "alpn",
					Severity: SeverityWarning,
					Expected: strings.Join(baseline.TLS.ALPN, ", "),
					Actual:   strings.Join(ch.ALPN, ", "),
					Message:  "ALPN protocol list differs from baseline",
					SpanPath: "tls.ext.application_layer_protocol_negotiation",
				}, 5)
			}
		}
	}

	// 7. JA4 Template comparison
	if baseline.JA4Template != "" && sess.JA4 != "" && sess.JA4 != baseline.JA4Template {
		if isCompatibleJA4(baseline.JA4Template, sess.JA4, ch.PSKPresent) {
			addDiff(ParityDiff{
				Category: "JA4",
				Field:    "ja4",
				Severity: SeverityInfo,
				Expected: baseline.JA4Template,
				Actual:   sess.JA4,
				Message:  "JA4 hash differs only by 1-RTT PSK / extension permutation relative to full handshake template",
			}, 0)
		} else {
			addDiff(ParityDiff{
				Category: "JA4",
				Field:    "ja4",
				Severity: SeverityWarning,
				Expected: baseline.JA4Template,
				Actual:   sess.JA4,
				Message:  fmt.Sprintf("JA4 fingerprint mismatch: got %s, expected %s", sess.JA4, baseline.JA4Template),
			}, 5)
		}
	}

	// 8. HTTP/2 & Akamai H2 Fingerprint
	if baseline.AkamaiH2Fingerprint != "" {
		if sess.H2Info != nil && sess.H2Info.PrefaceSeen {
			if sess.AkamaiH2 != "" && sess.AkamaiH2 != baseline.AkamaiH2Fingerprint {
				// Break down H2 differences for clarity.
				var h2Issues []string
				if len(baseline.HTTP2.SettingsOrder) > 0 {
					actSettings := make([]string, 0, len(sess.H2Info.Settings))
					for _, st := range sess.H2Info.Settings {
						actSettings = append(actSettings, fmt.Sprintf("%s=%d", st.Name, st.Value))
					}
					expSettings := make([]string, 0, len(baseline.HTTP2.SettingsOrder))
					for _, name := range baseline.HTTP2.SettingsOrder {
						expSettings = append(expSettings, fmt.Sprintf("%s=%d", name, baseline.HTTP2.SettingsValues[name]))
					}
					if !equalStringSlices(expSettings, actSettings) {
						h2Issues = append(h2Issues, fmt.Sprintf("SETTINGS [%s] vs [%s]", strings.Join(actSettings, ", "), strings.Join(expSettings, ", ")))
					}
				}
				if baseline.HTTP2.WindowUpdateIncrement > 0 && sess.H2Info.WindowUpdateIncrement != baseline.HTTP2.WindowUpdateIncrement {
					h2Issues = append(h2Issues, fmt.Sprintf("WINDOW_UPDATE %d vs %d", sess.H2Info.WindowUpdateIncrement, baseline.HTTP2.WindowUpdateIncrement))
				}
				if len(baseline.HTTP2.PseudoHeaderOrder) > 0 && !equalStringSlices(baseline.HTTP2.PseudoHeaderOrder, sess.H2Info.PseudoHeaderOrder) {
					h2Issues = append(h2Issues, fmt.Sprintf("pseudo-headers [%s] vs [%s]", strings.Join(sess.H2Info.PseudoHeaderOrder, ","), strings.Join(baseline.HTTP2.PseudoHeaderOrder, ",")))
				}

				if len(h2Issues) > 0 {
					addDiff(ParityDiff{
						Category: "HTTP/2",
						Field:    "akamai_h2_fingerprint",
						Severity: SeverityWarning,
						Expected: baseline.AkamaiH2Fingerprint,
						Actual:   sess.AkamaiH2,
						Message:  "HTTP/2 fingerprint differs: " + strings.Join(h2Issues, "; "),
					}, 10)
				}
			}
		} else if sess.ALPN == "http/1.1" {
			addDiff(ParityDiff{
				Category: "HTTP/2",
				Field:    "protocol",
				Severity: SeverityWarning,
				Expected: "h2",
				Actual:   "http/1.1",
				Message:  "Connection negotiated HTTP/1.1 instead of HTTP/2",
			}, 10)
		}
	}

	// 9. 1-RTT PSK Session Resumption check across repeated connections to same SNI
	if baseline.TLS.Supports1RTTPSK && sess.ResumptionStats.TotalConnections >= 2 && sess.ResumptionStats.ResumedPSKCount == 0 {
		addDiff(ParityDiff{
			Category: "Session Resumption",
			Field:    "supports_1rtt_psk",
			Severity: SeverityWarning,
			Expected: "1-RTT PSK resumption on repeat connection",
			Actual:   fmt.Sprintf("0/%d resumed", sess.ResumptionStats.TotalConnections),
			Message:  fmt.Sprintf("Client made %d connections to %s without reusing NewSessionTicket (no 1-RTT PSK)", sess.ResumptionStats.TotalConnections, sess.SNI),
			SpanPath: "tls.ext.pre_shared_key",
		}, 5)
	}

	res.Score = max(0, min(100, 100-penalty))
	return res
}

func isCompatibleJA4(expected, actual string, psk bool) bool {
	ep := strings.Split(expected, "_")
	ap := strings.Split(actual, "_")
	if len(ep) != 3 || len(ap) != 3 {
		return false
	}
	if len(ep[0]) != 10 || len(ap[0]) != 10 {
		return false
	}
	// Part A prefix (proto + version + sni + cipher_cnt) and suffix (alpn) must match,
	// and part B (sorted cipher suites) must match.
	if ep[0][:6] != ap[0][:6] || ep[0][8:10] != ap[0][8:10] || ep[1] != ap[1] {
		return false
	}
	eExtCnt, err1 := strconv.Atoi(ep[0][6:8])
	aExtCnt, err2 := strconv.Atoi(ap[0][6:8])
	if err1 != nil || err2 != nil {
		return false
	}
	diff := aExtCnt - eExtCnt
	if diff < 0 {
		diff = -diff
	}
	// On 1-RTT PSK resumption Chrome adds pre_shared_key (and possibly drops/adds padding or early_data).
	if psk && diff <= 2 {
		return true
	}
	return diff == 0
}

func nonGREASE(items []string) []string {
	var out []string
	for _, s := range items {
		if s != "GREASE" && s != "" {
			out = append(out, s)
		}
	}
	return out
}

func firstNonGREASE(items []string) string {
	for _, s := range items {
		if s != "GREASE" && s != "" {
			return s
		}
	}
	return ""
}

func normalizeExtList(items []string) []string {
	var out []string
	for _, s := range items {
		if s == "GREASE" || s == "padding" || s == "pre_shared_key" || s == "" {
			continue
		}
		out = append(out, canonicalExtName(s))
	}
	return out
}

func canonicalExtName(name string) string {
	if name == "application_settings_new" {
		return "application_settings"
	}
	return name
}

func diffMissing(expected, actual []string) []string {
	have := make(map[string]struct{}, len(actual))
	for _, s := range actual {
		have[s] = struct{}{}
	}
	var missing []string
	seen := make(map[string]struct{})
	for _, s := range expected {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		if _, ok := have[s]; !ok {
			missing = append(missing, s)
		}
	}
	return missing
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

func parseHexUint16(s string, def uint16) uint16 {
	s = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(s), "0x"))
	if s == "" {
		return def
	}
	v, err := strconv.ParseUint(s, 16, 16)
	if err != nil {
		return def
	}
	return uint16(v)
}
