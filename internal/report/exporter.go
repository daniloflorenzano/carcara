package report

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/storage"
	"github.com/daniloflorenzano/carcara/internal/version"
)

// Format identifies a static report export format.
type Format string

const (
	FormatMarkdown Format = "md"
	FormatJSON     Format = "json"
	FormatHTML     Format = "html"
)

// SessionReportBundle is the structured export payload for one or more sessions.
type SessionReportBundle struct {
	AppVersion   string               `json:"app_version,omitempty"`
	GeneratedAt  string               `json:"generated_at"`
	BaselineName string               `json:"baseline_name"`
	Filter       string               `json:"filter,omitempty"`
	TotalCount   int                  `json:"total_count"`
	Sessions     []SessionReportEntry `json:"sessions"`
}

// SessionReportEntry pairs a stored session with its evaluated parity result.
type SessionReportEntry struct {
	Session *storage.StoredSession `json:"session"`
	Parity  parity.ParityResult    `json:"parity"`
}

// BuildReportBundle evaluates each session against baseline and assembles a report bundle.
func BuildReportBundle(sessions []*storage.StoredSession, baseline *parity.Baseline, filter string) SessionReportBundle {
	bName := "(none)"
	if baseline != nil {
		bName = baseline.Name
	}
	entries := make([]SessionReportEntry, 0, len(sessions))
	for _, st := range sessions {
		pRes := parity.Evaluate(st.ToCapturedSession(), baseline)
		entries = append(entries, SessionReportEntry{
			Session: st,
			Parity:  pRes,
		})
	}
	return SessionReportBundle{
		AppVersion:   version.Version,
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		BaselineName: bName,
		Filter:       filter,
		TotalCount:   len(entries),
		Sessions:     entries,
	}
}

// Export renders the report bundle in the requested static format (md, json, or html).
func Export(bundle SessionReportBundle, format Format) (string, error) {
	switch strings.ToLower(string(format)) {
	case "md", "markdown":
		return renderMarkdown(bundle), nil
	case "json":
		raw, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			return "", err
		}
		return string(raw) + "\n", nil
	case "html":
		return renderHTML(bundle), nil
	default:
		return "", fmt.Errorf("unsupported export format %q (expected md, json, html)", format)
	}
}

func renderMarkdown(bundle SessionReportBundle) string {
	var sb strings.Builder
	sb.WriteString("# Carcara — Browser Networking & TLS Parity Report\n\n")
	if bundle.AppVersion != "" {
		sb.WriteString(fmt.Sprintf("- **Carcará Version:** `v%s`\n", bundle.AppVersion))
	}
	sb.WriteString(fmt.Sprintf("- **Generated:** %s\n", bundle.GeneratedAt))
	sb.WriteString(fmt.Sprintf("- **Target Baseline:** `%s`\n", bundle.BaselineName))
	if bundle.Filter != "" {
		sb.WriteString(fmt.Sprintf("- **Display Filter:** `%s`\n", bundle.Filter))
	}
	sb.WriteString(fmt.Sprintf("- **Sessions Included:** %d\n\n", bundle.TotalCount))

	for _, entry := range bundle.Sessions {
		s := entry.Session
		p := entry.Parity
		sb.WriteString(fmt.Sprintf("---\n\n## Session #%d — `%s` (%s)\n\n", s.SessionNumber, s.SNI, s.Protocol))
		sb.WriteString(fmt.Sprintf("| Metric | Value |\n| :--- | :--- |\n"))
		sb.WriteString(fmt.Sprintf("| **Parity Score** | **%d%%** (Critical: %d, Warning: %d, Info: %d) |\n", p.Score, p.CriticalCount, p.WarningCount, p.InfoCount))
		sb.WriteString(fmt.Sprintf("| **Destination** | `%s` (from `%s`) |\n", s.Destination, s.SourceAddr))
		sb.WriteString(fmt.Sprintf("| **Handshake RTT** | %.2f ms (Inspect overhead: %d us) |\n", s.HandshakeMs, s.InspectOverheadUs))
		sb.WriteString(fmt.Sprintf("| **JA4** | `%s` |\n", s.JA4))
		sb.WriteString(fmt.Sprintf("| **JA4_r** | `%s` |\n", s.JA4r))
		sb.WriteString(fmt.Sprintf("| **Akamai H2** | `%s` |\n", emptyDash(s.AkamaiH2)))
		sb.WriteString(fmt.Sprintf("| **PQC Support** | Supported=%v, KeyShareSent=%v, Group=`%s` |\n", s.PQCSupported, s.PQCKeyShareSent, emptyDash(s.PQCPrimaryGroup)))
		sb.WriteString(fmt.Sprintf("| **1-RTT PSK / 0-RTT** | PSK Resumed=%v, EarlyData=%v (Host resumed: %d/%d) |\n\n",
			s.PSKResumed, s.EarlyData, s.ResumptionStats.ResumedPSKCount, s.ResumptionStats.TotalConnections))

		sb.WriteString("### Parity Comparison (Expected vs Captured)\n\n")
		if len(p.Diffs) == 0 {
			sb.WriteString("All TLS and HTTP/2 parity checks matched the target baseline.\n\n")
		} else {
			sb.WriteString("| Severity | Category | Field | Expected | Actual | Notes |\n| :--- | :--- | :--- | :--- | :--- | :--- |\n")
			for _, d := range p.Diffs {
				sb.WriteString(fmt.Sprintf("| `%s` | %s | `%s` | `%s` | `%s` | %s |\n",
					d.Severity, d.Category, d.Field, escapeMDCell(d.Expected), escapeMDCell(d.Actual), escapeMDCell(d.Message)))
			}
			sb.WriteString("\n")
		}

		if s.TLSInfo != nil && len(s.TLSInfo.Extensions) > 0 {
			sb.WriteString("### Captured TLS Extensions\n\n")
			sb.WriteString("| # | ID | Name | Length | Summary |\n| :--- | :--- | :--- | :--- | :--- |\n")
			for idx, ext := range s.TLSInfo.Extensions {
				sb.WriteString(fmt.Sprintf("| %d | `%s` | `%s` | %d | %s |\n", idx, ext.Hex, ext.Name, ext.DataLength, escapeMDCell(ext.Summary)))
			}
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func renderHTML(bundle SessionReportBundle) string {
	var sb strings.Builder
	sb.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Carcara — TLS & HTTP/2 Parity Report</title>
<style>
  :root { --bg: #0f1117; --panel: #161922; --border: #272b38; --text: #e2e8f0; --muted: #94a3b8; --ok: #22c55e; --warn: #eab308; --crit: #ef4444; --info: #38bdf8; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; font-size: 13px; line-height: 1.5; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; }
  h1 { margin: 0 0 8px 0; font-size: 20px; }
  .meta { color: var(--muted); margin-bottom: 20px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 16px; margin-bottom: 18px; }
  .card-hdr { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 10px; margin-bottom: 12px; }
  .score { font-weight: 700; padding: 3px 10px; border-radius: 4px; font-family: monospace; }
  .score-ok { background: rgba(34,197,94,0.16); color: var(--ok); border: 1px solid rgba(34,197,94,0.4); }
  .score-warn { background: rgba(234,179,8,0.16); color: var(--warn); border: 1px solid rgba(234,179,8,0.4); }
  .score-crit { background: rgba(239,68,68,0.16); color: var(--crit); border: 1px solid rgba(239,68,68,0.4); }
  table { width: 100%; border-collapse: collapse; margin: 10px 0 14px 0; }
  th, td { border: 1px solid var(--border); padding: 6px 8px; text-align: left; vertical-align: top; word-break: break-word; }
  th { background: #1d212d; color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
  .sev-CRITICAL { color: var(--crit); font-weight: 700; }
  .sev-WARNING { color: var(--warn); font-weight: 700; }
  .sev-INFO { color: var(--info); font-weight: 600; }
</style>
</head>
<body>
<h1>Carcara — Browser Networking &amp; TLS Parity Report</h1>
`)
	verPrefix := ""
	if bundle.AppVersion != "" {
		verPrefix = fmt.Sprintf(`Carcará <code>v%s</code> &middot; `, html.EscapeString(bundle.AppVersion))
	}
	sb.WriteString(fmt.Sprintf(`<div class="meta">%sGenerated: <code>%s</code> &middot; Baseline: <code>%s</code> &middot; Sessions: <strong>%d</strong></div>`,
		verPrefix, html.EscapeString(bundle.GeneratedAt), html.EscapeString(bundle.BaselineName), bundle.TotalCount))

	for _, entry := range bundle.Sessions {
		s := entry.Session
		p := entry.Parity
		scoreClass := "score-ok"
		if p.Score < 70 {
			scoreClass = "score-crit"
		} else if p.Score < 95 {
			scoreClass = "score-warn"
		}

		sb.WriteString(`<div class="card">`)
		sb.WriteString(fmt.Sprintf(`<div class="card-hdr"><div><strong>#%d &middot; %s</strong> <code>(%s)</code></div><div class="score %s">Score: %d%%</div></div>`,
			s.SessionNumber, html.EscapeString(s.SNI), html.EscapeString(s.Protocol), scoreClass, p.Score))

		sb.WriteString(`<table><tbody>`)
		sb.WriteString(fmt.Sprintf(`<tr><th>JA4</th><td><code>%s</code></td><th>JA4_r</th><td><code>%s</code></td></tr>`,
			html.EscapeString(s.JA4), html.EscapeString(s.JA4r)))
		sb.WriteString(fmt.Sprintf(`<tr><th>Akamai H2</th><td><code>%s</code></td><th>Handshake RTT</th><td>%.2f ms (%d &mu;s inspect)</td></tr>`,
			html.EscapeString(emptyDash(s.AkamaiH2)), s.HandshakeMs, s.InspectOverheadUs))
		sb.WriteString(fmt.Sprintf(`<tr><th>PQC</th><td>Supported=%v, KeyShare=%v (%s)</td><th>1-RTT PSK</th><td>PSK=%v, EarlyData=%v (%d/%d host)</td></tr>`,
			s.PQCSupported, s.PQCKeyShareSent, html.EscapeString(emptyDash(s.PQCPrimaryGroup)), s.PSKResumed, s.EarlyData, s.ResumptionStats.ResumedPSKCount, s.ResumptionStats.TotalConnections))
		sb.WriteString(`</tbody></table>`)

		sb.WriteString(`<strong>Parity Audit Diffs</strong>`)
		if len(p.Diffs) == 0 {
			sb.WriteString(`<p>100% compliant — no differences detected against baseline.</p>`)
		} else {
			sb.WriteString(`<table><thead><tr><th>Severity</th><th>Category</th><th>Field</th><th>Expected</th><th>Actual</th><th>Details</th></tr></thead><tbody>`)
			for _, d := range p.Diffs {
				sb.WriteString(fmt.Sprintf(`<tr><td class="sev-%s">%s</td><td>%s</td><td><code>%s</code></td><td><code>%s</code></td><td><code>%s</code></td><td>%s</td></tr>`,
					html.EscapeString(string(d.Severity)), html.EscapeString(string(d.Severity)),
					html.EscapeString(d.Category), html.EscapeString(d.Field),
					html.EscapeString(d.Expected), html.EscapeString(d.Actual), html.EscapeString(d.Message)))
			}
			sb.WriteString(`</tbody></table>`)
		}

		if s.TLSInfo != nil && len(s.TLSInfo.Extensions) > 0 {
			sb.WriteString(`<strong>TLS Extensions</strong><table><thead><tr><th>#</th><th>ID</th><th>Name</th><th>Bytes</th><th>Summary</th></tr></thead><tbody>`)
			for i, ext := range s.TLSInfo.Extensions {
				sb.WriteString(fmt.Sprintf(`<tr><td>%d</td><td><code>%s</code></td><td><code>%s</code></td><td>%d</td><td>%s</td></tr>`,
					i, html.EscapeString(ext.Hex), html.EscapeString(ext.Name), ext.DataLength, html.EscapeString(ext.Summary)))
			}
			sb.WriteString(`</tbody></table>`)
		}
		sb.WriteString(`</div>`)
	}
	sb.WriteString(`</body></html>`)
	return sb.String()
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}
