import React, { useEffect, useMemo, useRef, useState } from "react";
import type { FieldSpan, HighlightRange, SessionDetail } from "../types";

interface RawViewerPaneProps {
  detail: SessionDetail | null;
  highlight: HighlightRange | null;
  onSelectSpan: (range: HighlightRange | null) => void;
}

export const RawViewerPane: React.FC<RawViewerPaneProps> = ({
  detail,
  highlight,
  onSelectSpan
}) => {
  const [tab, setTab] = useState<"hex" | "json">("hex");
  const scrollRef = useRef<HTMLDivElement>(null);

  const bytes = useMemo(() => {
    const hex = detail?.raw_client_hello_hex || "";
    const out: number[] = [];
    for (let i = 0; i + 1 < hex.length; i += 2) {
      out.push(Number.parseInt(hex.slice(i, i + 2), 16));
    }
    return out;
  }, [detail]);

  const rows = useMemo(() => {
    const out: { offset: number; slice: number[] }[] = [];
    for (let i = 0; i < bytes.length; i += 16) {
      out.push({ offset: i, slice: bytes.slice(i, i + 16) });
    }
    return out;
  }, [bytes]);

  useEffect(() => {
    if (!highlight || tab !== "hex" || !scrollRef.current) return;
    const rowIdx = Math.floor(highlight.offset / 16);
    const el = scrollRef.current.querySelector(`[data-hex-row="${rowIdx}"]`);
    if (el) {
      el.scrollIntoView({ block: "nearest", behavior: "smooth" });
    }
  }, [highlight, tab]);

  const handleByteClick = (absOffset: number) => {
    const spans = detail?.session?.tls_info?.spans || [];
    // Pick narrowest span containing absOffset
    let best: FieldSpan | null = null;
    for (const sp of spans) {
      if (absOffset >= sp.offset && absOffset < sp.offset + sp.length) {
        if (!best || sp.length < best.length) {
          best = sp;
        }
      }
    }
    if (best) {
      onSelectSpan({ offset: best.offset, length: best.length, label: best.label });
    } else {
      onSelectSpan({ offset: absOffset, length: 1, label: `Byte 0x${absOffset.toString(16)}` });
    }
  };

  const isHighlighted = (idx: number) =>
    !!highlight && idx >= highlight.offset && idx < highlight.offset + highlight.length;

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="pane-subheader">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span>Pane 3 — Raw Wire Viewer</span>
          <div className="tab-bar">
            <button
              className={`tab-btn ${tab === "hex" ? "active" : ""}`}
              onClick={() => setTab("hex")}
            >
              Hex / ASCII Dump ({bytes.length} B)
            </button>
            <button
              className={`tab-btn ${tab === "json" ? "active" : ""}`}
              onClick={() => setTab("json")}
            >
              Raw JSON
            </button>
          </div>
        </div>
        {highlight && (
          <span style={{ color: "var(--accent)", fontFamily: "var(--font-mono)" }}>
            {highlight.label} [@0x{highlight.offset.toString(16).padStart(4, "0")}, {highlight.length}B]
          </span>
        )}
      </div>

      <div ref={scrollRef} className="hex-scroll">
        {!detail ? (
          <div style={{ color: "var(--text-muted)" }}>No session selected.</div>
        ) : tab === "hex" ? (
          bytes.length === 0 ? (
            <div style={{ color: "var(--text-muted)" }}>No ClientHello wire bytes for this session.</div>
          ) : (
            rows.map((row, rIdx) => (
              <div key={row.offset} className="hex-line" data-hex-row={rIdx}>
                <span className="hex-offset">{row.offset.toString(16).padStart(4, "0")}</span>
                <span className="hex-bytes">
                  {row.slice.map((b, cIdx) => {
                    const abs = row.offset + cIdx;
                    return (
                      <span
                        key={abs}
                        className={`hex-byte ${isHighlighted(abs) ? "hl" : ""}`}
                        onClick={() => handleByteClick(abs)}
                      >
                        {b.toString(16).padStart(2, "0")}
                      </span>
                    );
                  })}
                </span>
                <span className="hex-ascii">
                  {row.slice.map((b, cIdx) => {
                    const abs = row.offset + cIdx;
                    const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
                    return (
                      <span
                        key={abs}
                        className={`ascii-char ${isHighlighted(abs) ? "hl" : ""}`}
                        onClick={() => handleByteClick(abs)}
                      >
                        {ch}
                      </span>
                    );
                  })}
                </span>
              </div>
            ))
          )
        ) : (
          <pre className="raw-json">{JSON.stringify(detail, null, 2)}</pre>
        )}
      </div>
    </div>
  );
};
