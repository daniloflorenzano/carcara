import React, { useCallback, useEffect, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { api } from "../api";
import type { SessionSummary } from "../types";

interface SessionListPaneProps {
  filterExpr: string;
  activeBaseline: string;
  refreshSeq: number;
  selectedID: number | null;
  onSelectSession: (s: SessionSummary | null) => void;
  onTotalCountChange: (count: number) => void;
}

const PAGE_SIZE = 100;
const ROW_HEIGHT = 24;

const COLUMNS = [
  { key: "no", label: "No.", width: 52 },
  { key: "time", label: "Time", width: 88 },
  { key: "rtt", label: "Delta (RTT)", width: 84 },
  { key: "src", label: "Source", width: 132 },
  { key: "dst", label: "Destination (SNI)", width: 200 },
  { key: "proto", label: "Protocol", width: 112 },
  { key: "score", label: "Parity Score", width: 92 },
  { key: "pqc", label: "PQC", width: 120 },
  { key: "psk", label: "1-RTT PSK", width: 82 },
  { key: "info", label: "Info", width: 320 }
] as const;

export const SessionListPane: React.FC<SessionListPaneProps> = ({
  filterExpr,
  activeBaseline,
  refreshSeq,
  selectedID,
  onSelectSession,
  onTotalCountChange
}) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [totalCount, setTotalCount] = useState(0);
  const [pages, setPages] = useState<Map<number, SessionSummary[]>>(() => new Map());
  const loadingPagesRef = useRef<Set<number>>(new Set());

  const loadPage = useCallback(
    async (pageIdx: number, force = false) => {
      if (loadingPagesRef.current.has(pageIdx)) return;
      if (!force && pages.has(pageIdx)) return;
      loadingPagesRef.current.add(pageIdx);
      try {
        const res = await api.getSessions(pageIdx * PAGE_SIZE, PAGE_SIZE, filterExpr, activeBaseline);
        setTotalCount(res.total_count);
        onTotalCountChange(res.total_count);
        setPages((prev) => {
          const next = new Map(prev);
          next.set(pageIdx, res.items);
          return next;
        });
      } catch {
        // Ignore transient IPC errors
      } finally {
        loadingPagesRef.current.delete(pageIdx);
      }
    },
    [filterExpr, activeBaseline, pages, onTotalCountChange]
  );

  // Reset cache and fetch page 0 when filter, baseline, or refreshSeq updates
  useEffect(() => {
    let cancelled = false;
    loadingPagesRef.current.clear();
    (async () => {
      try {
        const res = await api.getSessions(0, PAGE_SIZE, filterExpr, activeBaseline);
        if (cancelled) return;
        const fresh = new Map<number, SessionSummary[]>();
        fresh.set(0, res.items);
        setPages(fresh);
        setTotalCount(res.total_count);
        onTotalCountChange(res.total_count);
      } catch {
        // Ignore
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [filterExpr, activeBaseline, refreshSeq, onTotalCountChange]);

  const rowVirtualizer = useVirtualizer({
    count: totalCount,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => ROW_HEIGHT,
    overscan: 12
  });

  const virtualItems = rowVirtualizer.getVirtualItems();

  useEffect(() => {
    if (virtualItems.length === 0) return;
    const firstPage = Math.floor(virtualItems[0].index / PAGE_SIZE);
    const lastPage = Math.floor(virtualItems[virtualItems.length - 1].index / PAGE_SIZE);
    for (let p = firstPage; p <= lastPage; p++) {
      if (!pages.has(p)) {
        void loadPage(p);
      }
    }
  }, [virtualItems, pages, loadPage]);

  const getRowAt = useCallback(
    (index: number): SessionSummary | undefined => {
      const pageIdx = Math.floor(index / PAGE_SIZE);
      const offset = index % PAGE_SIZE;
      return pages.get(pageIdx)?.[offset];
    },
    [pages]
  );

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (totalCount === 0) return;
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();

    let curIndex = -1;
    if (selectedID !== null) {
      for (const [pIdx, arr] of pages.entries()) {
        const idx = arr.findIndex((x) => x.id === selectedID);
        if (idx >= 0) {
          curIndex = pIdx * PAGE_SIZE + idx;
          break;
        }
      }
    }
    const nextIndex =
      e.key === "ArrowDown"
        ? Math.min(totalCount - 1, curIndex < 0 ? 0 : curIndex + 1)
        : Math.max(0, curIndex < 0 ? 0 : curIndex - 1);

    rowVirtualizer.scrollToIndex(nextIndex);
    const target = getRowAt(nextIndex);
    if (target) {
      onSelectSession(target);
    }
  };

  const totalWidth = COLUMNS.reduce((acc, c) => acc + c.width, 0);

  return (
    <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
      <div className="pane-subheader">
        <span>Pane 1 — Packet / Session List</span>
        <span>{totalCount} session(s)</span>
      </div>

      <div
        ref={scrollRef}
        className="table-scroll"
        tabIndex={0}
        role="region"
        aria-label="Captured TLS and HTTP/2 sessions"
        onKeyDown={handleKeyDown}
      >
        <div style={{ minWidth: totalWidth }}>
          <table className="session-table" style={{ width: totalWidth }}>
            <thead>
              <tr>
                {COLUMNS.map((c) => (
                  <th key={c.key} style={{ width: c.width }}>
                    {c.label}
                  </th>
                ))}
              </tr>
            </thead>
          </table>

          <div
            style={{
              height: `${rowVirtualizer.getTotalSize()}px`,
              width: totalWidth,
              position: "relative"
            }}
          >
            {virtualItems.map((vr) => {
              const row = getRowAt(vr.index);
              const selected = row && selectedID === row.id;
              const rowClass = !row
                ? "session-row"
                : row.parity_score < 70
                  ? "session-row row-crit"
                  : row.parity_score < 95
                    ? "session-row row-warn"
                    : "session-row";

              return (
                <div
                  key={vr.key}
                  className={`${rowClass} ${selected ? "selected" : ""}`}
                  style={{
                    position: "absolute",
                    top: 0,
                    left: 0,
                    width: "100%",
                    height: `${vr.size}px`,
                    transform: `translateY(${vr.start}px)`
                  }}
                  onClick={() => row && onSelectSession(row)}
                >
                  {row ? (
                    <>
                      <div className="col-cell" style={{ width: COLUMNS[0].width }}>
                        {row.session_number}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[1].width }}>
                        {formatShortTime(row.captured_at)}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[2].width }}>
                        {row.handshake_ms > 0 ? `${row.handshake_ms.toFixed(2)} ms` : "-"}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[3].width }}>
                        {row.source_addr}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[4].width }} title={row.destination}>
                        {row.sni || row.destination}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[5].width }}>
                        {row.protocol}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[6].width }}>
                        <ScoreBadge score={row.parity_score} hasBaseline={!!activeBaseline} />
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[7].width }}>
                        {row.pqc_supported ? (
                          <span className="badge badge-ok">
                            {row.pqc_primary_group || "PQC"}
                          </span>
                        ) : (
                          <span className="badge badge-crit">No PQC</span>
                        )}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[8].width }}>
                        {row.psk_resumed ? (
                          <span className="badge badge-info">1-RTT PSK</span>
                        ) : (
                          <span style={{ color: "var(--text-muted)" }}>Full</span>
                        )}
                      </div>
                      <div className="col-cell" style={{ width: COLUMNS[9].width }} title={row.info}>
                        {row.info}
                      </div>
                    </>
                  ) : (
                    <div className="col-cell" style={{ width: "100%", color: "var(--text-muted)" }}>
                      Loading...
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
};

function ScoreBadge({ score, hasBaseline }: { score: number; hasBaseline: boolean }) {
  if (!hasBaseline) {
    return <span style={{ color: "var(--text-muted)" }}>-</span>;
  }
  const cls = score >= 95 ? "badge-ok" : score >= 70 ? "badge-warn" : "badge-crit";
  return <span className={`badge ${cls}`}>{score}%</span>;
}

function formatShortTime(iso: string): string {
  if (!iso) return "-";
  const t = new Date(iso);
  if (Number.isNaN(t.getTime())) return iso;
  return t.toISOString().slice(11, 23);
}
