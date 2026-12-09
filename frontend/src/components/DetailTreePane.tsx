import React, { useMemo, useState } from "react";
import type { HeaderPair, HighlightRange, ParityDiff, SessionDetail } from "../types";

function formatHpackBadge(hdr: HeaderPair): string {
  if (!hdr.hpack_repr) return "";
  const parts: string[] = [];
  if (hdr.hpack_repr === "indexed") {
    parts.push(`indexed #${hdr.hpack_index ?? 0}${hdr.hpack_table ? ` (${hdr.hpack_table})` : ""}`);
  } else {
    const reprShort =
      hdr.hpack_repr === "literal_incremental"
        ? "lit+idx"
        : hdr.hpack_repr === "literal_never_indexed"
        ? "lit-neveridx"
        : "lit-noidx";
    parts.push(reprShort);
    if (hdr.hpack_index && hdr.hpack_index > 0) {
      parts.push(`name=#${hdr.hpack_index}(${hdr.hpack_table || "tbl"})`);
    } else if (hdr.name_huffman !== undefined) {
      parts.push(`name=${hdr.name_huffman ? "huff" : "raw"}`);
    }
    if (hdr.value_huffman !== undefined) {
      parts.push(`val=${hdr.value_huffman ? "huff" : "raw"}`);
    }
  }
  if (hdr.wire_byte_len) {
    parts.push(`${hdr.wire_byte_len}B`);
  }
  return ` [${parts.join(", ")}]`;
}

function formatH2HeadersFlags(flags?: number): string {
  if (flags === undefined) return "-";
  const names: string[] = [];
  if (flags & 0x01) names.push("END_STREAM");
  if (flags & 0x04) names.push("END_HEADERS");
  if (flags & 0x08) names.push("PADDED");
  if (flags & 0x20) names.push("PRIORITY");
  const hex = `0x${flags.toString(16).padStart(2, "0")}`;
  return names.length > 0 ? `${hex} (${names.join("|")})` : hex;
}

interface DetailTreePaneProps {
  detail: SessionDetail | null;
  highlight: HighlightRange | null;
  onSelectSpan: (range: HighlightRange | null) => void;
  onSaveAsBaseline: () => void;
}

export const DetailTreePane: React.FC<DetailTreePaneProps> = ({
  detail,
  highlight,
  onSelectSpan,
  onSaveAsBaseline
}) => {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({
    frame: true,
    tls: true,
    tls_ciphers: false,
    tls_exts: true,
    h2: true,
    h2_frames: true,
    h2_headers: true,
    parity: true
  });

  const toggle = (key: string) =>
    setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));

  const diffBySpanPath = useMemo(() => {
    const m = new Map<string, ParityDiff>();
    for (const d of detail?.parity?.diffs || []) {
      if (d.span_path && !m.has(d.span_path)) {
        m.set(d.span_path, d);
      }
    }
    return m;
  }, [detail]);

  if (!detail) {
    return (
      <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
        <div className="pane-subheader">
          <span>Pane 2 — Protocol &amp; Parity Inspection Tree</span>
        </div>
        <div className="tree-scroll" style={{ color: "var(--text-muted)", padding: 14 }}>
          Select a captured session in Pane 1 to inspect raw ClientHello extensions, HTTP/2 frames, and parity audit diffs.
        </div>
      </div>
    );
  }

  const s = detail.session;
  const ch = s.tls_info;
  const h2 = s.h2_info;
  const parity = detail.parity;

  const selectByPath = (path: string, fallbackLabel: string) => {
    const sp = ch?.spans?.find((x) => x.path === path);
    if (sp) {
      onSelectSpan({ offset: sp.offset, length: sp.length, label: sp.label || fallbackLabel });
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="pane-subheader">
        <span>
          Pane 2 — Protocol &amp; Parity Tree (#{s.session_number} &middot; {s.sni || s.destination})
        </span>
        {ch && (
          <button
            type="button"
            className="btn"
            style={{ padding: "1px 7px", fontSize: "var(--font-size-2xs)" }}
            onClick={onSaveAsBaseline}
          >
            Save Session as Baseline
          </button>
        )}
      </div>

      <div className="tree-scroll" role="tree">
        {/* 1. Frame / TCP Metadata */}
        <TreeBranch
          label={`Frame / TCP Metadata (${s.protocol}, Handshake ${s.handshake_ms.toFixed(2)} ms, Inspect ${s.inspect_overhead_us} us)`}
          isOpen={!!expanded.frame}
          onToggle={() => toggle("frame")}
        >
          <TreeLeaf label={`Source: ${s.source_addr}  ->  Destination: ${s.destination} (SNI: ${s.sni || "-"})`} />
          <TreeLeaf label={`Upstream Mode: ${s.upstream_mode} | ALPN: ${s.alpn || "-"}`} />
          <TreeLeaf
            label={`Host Resumption History (${s.sni}): ${s.resumption_stats.resumed_psk_count} PSK / ${s.resumption_stats.total_connections} total | Avg Full ${s.resumption_stats.avg_full_handshake_ms.toFixed(2)} ms, Avg PSK ${s.resumption_stats.avg_resumed_ms.toFixed(2)} ms`}
          />
        </TreeBranch>

        {/* 2. TLS ClientHello Analysis */}
        {ch ? (
          <TreeBranch
            label={`TLS ClientHello Analysis (JA4: ${s.ja4} | Max: ${ch.max_version_name} | ${ch.raw_length} bytes)`}
            isOpen={!!expanded.tls}
            onToggle={() => toggle("tls")}
          >
            <TreeLeaf label={`JA4: ${s.ja4}`} />
            <TreeLeaf label={`JA4_r: ${s.ja4_r}`} />
            <TreeLeaf
              label={`Record / Client Version: ${ch.record_version_hex} / ${ch.client_version_hex} -> Max Supported: ${ch.max_version_name} (${ch.max_version_hex})`}
              onClick={() => selectByPath("tls.client_version", "Client Version")}
            />
            <TreeLeaf
              label={`GREASE (RFC 8701): ${ch.grease_present ? `Present (${ch.grease_count} occurrences)` : "Missing"}`}
              severity={diffBySpanPath.get("tls.cipher_suites")?.severity}
              onClick={() => selectByPath("tls.cipher_suites", "Cipher Suites")}
            />
            <TreeLeaf
              label={`Post-Quantum KEM (PQC): Supported=${String(ch.pqc.supported)}, KeyShareSent=${String(ch.pqc.key_share_sent)}, Primary=${ch.pqc.primary_group || "none"}`}
              severity={
                diffBySpanPath.get("tls.ext.supported_groups")?.severity ||
                diffBySpanPath.get("tls.ext.key_share")?.severity
              }
              onClick={() => selectByPath("tls.ext.key_share", "Key Share")}
            />
            <TreeLeaf
              label={`1-RTT PSK / 0-RTT: PSK=${String(ch.psk_present)} (${ch.psk_identities_count} ids), EarlyData=${String(ch.early_data_present)}, ALPS=${ch.alps_present ? ch.alps_codepoint : "false"}, ECH=${String(ch.ech_present)}`}
              onClick={() => selectByPath("tls.ext.pre_shared_key", "Pre-Shared Key")}
            />

            <TreeBranch
              label={`Cipher Suites (${ch.cipher_suites?.length || 0})`}
              isOpen={!!expanded.tls_ciphers}
              onToggle={() => toggle("tls_ciphers")}
              onHeaderClick={() => selectByPath("tls.cipher_suites", "Cipher Suites")}
            >
              {(ch.cipher_suites || []).map((cs, idx) => (
                <TreeLeaf
                  key={`${cs.hex}-${idx}`}
                  label={`[${idx}] ${cs.name} (${cs.hex})${cs.is_grease ? " [GREASE]" : ""}`}
                  onClick={() => selectByPath(`tls.cipher_suites.${idx}`, cs.name)}
                />
              ))}
            </TreeBranch>

            <TreeBranch
              label={`TLS Extensions (${ch.extensions?.length || 0})`}
              isOpen={!!expanded.tls_exts}
              onToggle={() => toggle("tls_exts")}
              severity={diffBySpanPath.get("tls.extensions")?.severity}
              onHeaderClick={() => selectByPath("tls.extensions", "TLS Extensions")}
            >
              {(ch.extensions || []).map((ext, idx) => {
                const isActive =
                  highlight?.offset === ext.span_offset && highlight?.length === ext.span_length;
                const diff = diffBySpanPath.get(`tls.ext.${ext.name}`);
                return (
                  <TreeLeaf
                    key={`${ext.hex}-${idx}`}
                    active={isActive}
                    severity={diff?.severity}
                    label={`[${idx}] ${ext.name} (${ext.hex}, ${ext.data_length}B)${ext.summary ? ` — ${ext.summary}` : ""}`}
                    onClick={() =>
                      onSelectSpan({
                        offset: ext.span_offset,
                        length: ext.span_length,
                        label: `${ext.name} (${ext.hex})`
                      })
                    }
                  />
                );
              })}
            </TreeBranch>
          </TreeBranch>
        ) : (
          <TreeLeaf label="TLS ClientHello Analysis: No TLS handshake recorded (Plain HTTP)" />
        )}

        {/* 3. HTTP / HTTP/2 Settings & Headers */}
        <TreeBranch
          label={`HTTP / HTTP/2 Settings & Headers (Akamai H2: ${s.akamai_h2_fingerprint || "n/a"})`}
          isOpen={!!expanded.h2}
          onToggle={() => toggle("h2")}
        >
          {h2 && h2.preface_seen ? (
            <>
              <TreeLeaf label={`Akamai Fingerprint: ${h2.akamai_fingerprint}`} />
              <TreeLeaf
                label={`SETTINGS: ${(h2.settings || []).map((x) => `${x.name}=${x.value}`).join("; ")}`}
              />
              <TreeLeaf label={`WINDOW_UPDATE Increment: ${h2.window_update_increment}`} />
              {h2.priorities && h2.priorities.length > 0 && (
                <TreeLeaf label={`Standalone PRIORITY Frames: ${h2.priorities.join(", ")}`} />
              )}
              <TreeLeaf
                label={`HEADERS Frame (stream #${h2.headers_stream_id || 1}): flags=${formatH2HeadersFlags(h2.headers_flags)} | Priority: ${
                  h2.header_priority
                    ? `exclusive=${h2.header_priority.exclusive}, depends_on=${h2.header_priority.depends_on}, weight=${h2.header_priority.weight}`
                    : "none (PRIORITY flag unset)"
                }`}
              />
              <TreeLeaf label={`Pseudo-Header Order: ${(h2.pseudo_header_order || []).join(", ")}`} />
              <TreeLeaf
                label={`First Request: ${h2.method || "-"} ${h2.scheme || "https"}://${h2.authority || s.sni}${h2.path || "/"}`}
              />
              {h2.user_agent && <TreeLeaf label={`User-Agent: ${h2.user_agent}`} />}
            </>
          ) : (
            <TreeLeaf label={`HTTP/1.1 or Pending H2 Frames (${s.method || "-"} ${s.path || ""})`} />
          )}
          {h2?.frame_sequence && h2.frame_sequence.length > 0 && (
            <TreeBranch
              label={`Frame Sequence & Coalescing (${h2.frame_sequence.length} items across ${h2.initial_read_count ?? h2.read_chunks?.length ?? 1} write(s)${
                h2.frames_coalesced ? " — coalesced" : (h2.initial_read_count ?? 0) > 1 ? " — split" : ""
              })`}
              isOpen={!!expanded.h2_frames}
              onToggle={() => toggle("h2_frames")}
            >
              <TreeLeaf
                label={`Sequence: ${h2.frame_sequence
                  .map((f) => (f.type === "SETTINGS" && (f.flags ?? 0) & 0x01 ? "SETTINGS(ACK)" : f.type))
                  .join(" -> ")}`}
              />
              {(h2.read_chunks || []).map((chunk) => (
                <TreeLeaf
                  key={`chunk-${chunk.index}`}
                  label={`Write/Record #${chunk.index} (${chunk.byte_len}B): ${(chunk.frames || []).join(" + ") || "(continuation bytes)"}`}
                />
              ))}
              {h2.frame_sequence.map((f, idx) => {
                const labelType = f.type === "SETTINGS" && (f.flags ?? 0) & 0x01 ? "SETTINGS(ACK)" : f.type;
                const readSpan =
                  f.end_read_index && f.end_read_index > f.read_index
                    ? `writes #${f.read_index}..#${f.end_read_index}`
                    : `write #${f.read_index}`;
                return (
                  <TreeLeaf
                    key={`frame-${idx}`}
                    label={`[${idx}] ${labelType} (stream #${f.stream_id ?? 0}, flags=0x${(f.flags ?? 0)
                      .toString(16)
                      .padStart(2, "0")}, ${f.length}B, ${readSpan})`}
                  />
                );
              })}
            </TreeBranch>
          )}
          {h2?.wire_headers && h2.wire_headers.length > 0 && (
            <TreeBranch
              label={`Wire Header Order (${h2.wire_headers.length}${h2.hpack_raw_len ? `, HPACK ${h2.hpack_raw_len}B` : ""})`}
              isOpen={!!expanded.h2_headers}
              onToggle={() => toggle("h2_headers")}
            >
              {h2.hpack_table_size_updates && h2.hpack_table_size_updates.length > 0 && (
                <TreeLeaf
                  label={`HPACK Dynamic Table Size Updates: ${h2.hpack_table_size_updates.join(", ")} bytes`}
                />
              )}
              {h2.wire_headers.map((hdr, idx) => (
                <TreeLeaf
                  key={`${hdr.name}-${idx}`}
                  label={`[${idx}] ${hdr.name}: ${hdr.value}${formatHpackBadge(hdr)}`}
                />
              ))}
            </TreeBranch>
          )}
        </TreeBranch>

        {/* 4. Parity Audit Verdict */}
        <TreeBranch
          label={`Parity Audit Verdict — Baseline: ${parity.baseline_display_name || parity.baseline_name || "(none)"} | Score: ${parity.score}% (${parity.critical_count} critical, ${parity.warning_count} warning, ${parity.info_count} info)`}
          isOpen={!!expanded.parity}
          onToggle={() => toggle("parity")}
        >
          {(!parity.diffs || parity.diffs.length === 0) ? (
            <TreeLeaf label="PASS: 100% conformant with target baseline." />
          ) : (
            parity.diffs.map((d, i) => (
              <TreeLeaf
                key={`${d.field}-${i}`}
                severity={d.severity}
                label={`[${d.severity}] ${d.category}.${d.field}: ${d.message} (expected: ${d.expected || "-"} | actual: ${d.actual || "-"})`}
                onClick={() => {
                  if (d.span_path) {
                    selectByPath(d.span_path, d.field);
                  }
                }}
              />
            ))
          )}
        </TreeBranch>
      </div>
    </div>
  );
};

interface TreeBranchProps {
  label: string;
  isOpen: boolean;
  onToggle: () => void;
  onHeaderClick?: () => void;
  severity?: "CRITICAL" | "WARNING" | "INFO";
  children: React.ReactNode;
}

const TreeBranch: React.FC<TreeBranchProps> = ({
  label,
  isOpen,
  onToggle,
  onHeaderClick,
  severity,
  children
}) => (
  <div className="tree-node" role="treeitem" aria-expanded={isOpen}>
    <div
      className={`tree-row ${severity ? `diff-${severity}` : ""}`}
      onClick={() => {
        onToggle();
        onHeaderClick?.();
      }}
    >
      <span className="tree-caret">{isOpen ? "▾" : "▸"}</span>
      <span style={{ fontWeight: 600 }}>{label}</span>
    </div>
    {isOpen && <div className="tree-children">{children}</div>}
  </div>
);

interface TreeLeafProps {
  label: string;
  active?: boolean;
  severity?: "CRITICAL" | "WARNING" | "INFO";
  onClick?: () => void;
}

const TreeLeaf: React.FC<TreeLeafProps> = ({ label, active, severity, onClick }) => (
  <div
    className={`tree-row ${active ? "active-span" : ""} ${severity ? `diff-${severity}` : ""}`}
    onClick={onClick}
    role="treeitem"
  >
    <span className="tree-caret">&bull;</span>
    <span>{label}</span>
  </div>
);
