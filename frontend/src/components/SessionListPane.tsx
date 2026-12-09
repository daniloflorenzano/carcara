import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useVirtualizer } from "@tanstack/react-virtual";
import { api } from "../api";
import type { SessionSummary } from "../types";

interface SessionListPaneProps {
  filterExpr: string;
  activeBaseline: string;
  refreshSeq: number;
  selectedID: number | null;
  rowHeight: number;
  columnResetSeq: number;
  onSelectSession: (s: SessionSummary | null) => void;
  onTotalCountChange: (count: number) => void;
}

const PAGE_SIZE = 100;
const COLUMN_STORAGE_KEY = "carcara.columnWidths";

export interface ColumnDef {
  key: string;
  label: string;
  defaultWidth: number;
  minWidth: number;
  flexWeight: number;
}

const SESSION_COLUMNS: readonly ColumnDef[] = [
  { key: "no", label: "No.", defaultWidth: 52, minWidth: 44, flexWeight: 0 },
  { key: "time", label: "Time", defaultWidth: 92, minWidth: 74, flexWeight: 0 },
  { key: "rtt", label: "Delta (RTT)", defaultWidth: 86, minWidth: 68, flexWeight: 0 },
  { key: "src", label: "Source", defaultWidth: 132, minWidth: 92, flexWeight: 0.5 },
  { key: "dst", label: "Destination (SNI)", defaultWidth: 210, minWidth: 120, flexWeight: 1.5 },
  { key: "proto", label: "Protocol", defaultWidth: 112, minWidth: 82, flexWeight: 0.4 },
  { key: "score", label: "Parity Score", defaultWidth: 94, minWidth: 76, flexWeight: 0 },
  { key: "pqc", label: "PQC", defaultWidth: 126, minWidth: 86, flexWeight: 0.6 },
  { key: "psk", label: "1-RTT PSK", defaultWidth: 86, minWidth: 74, flexWeight: 0 },
  { key: "info", label: "Info", defaultWidth: 300, minWidth: 140, flexWeight: 2.5 }
];

const DEFAULT_WIDTHS = SESSION_COLUMNS.map((c) => c.defaultWidth);

interface StoredColumnLayout {
  widths: number[];
  refWidth: number | null;
}

function loadStoredColumnLayout(): StoredColumnLayout {
  try {
    const raw = localStorage.getItem(COLUMN_STORAGE_KEY);
    if (!raw) return { widths: [...DEFAULT_WIDTHS], refWidth: null };
    const parsed = JSON.parse(raw) as { widths?: unknown; refWidth?: unknown };
    if (
      !parsed ||
      !Array.isArray(parsed.widths) ||
      parsed.widths.length !== SESSION_COLUMNS.length ||
      typeof parsed.refWidth !== "number" ||
      !Number.isFinite(parsed.refWidth) ||
      parsed.refWidth <= 0
    ) {
      return { widths: [...DEFAULT_WIDTHS], refWidth: null };
    }
    const validWidths = parsed.widths.every(
      (w, idx) => typeof w === "number" && Number.isFinite(w) && w >= SESSION_COLUMNS[idx].minWidth
    );
    if (!validWidths) {
      return { widths: [...DEFAULT_WIDTHS], refWidth: null };
    }
    return {
      widths: parsed.widths.map((w) => Math.round(w as number)),
      refWidth: Math.round(parsed.refWidth)
    };
  } catch {
    return { widths: [...DEFAULT_WIDTHS], refWidth: null };
  }
}

function saveStoredColumnLayout(widths: number[], refWidth: number) {
  try {
    localStorage.setItem(COLUMN_STORAGE_KEY, JSON.stringify({ widths, refWidth }));
  } catch {
    // Ignore storage quota or disabled localStorage
  }
}

function computeRenderedWidths(
  baseWidths: number[],
  containerWidth: number,
  customRefWidth: number | null,
  dragColIndex: number | null
): number[] {
  if (containerWidth <= 0) {
    return baseWidths;
  }

  if (dragColIndex !== null) {
    const next = [...baseWidths];
    const sum = next.reduce((acc, w) => acc + w, 0);
    if (sum < containerWidth && dragColIndex < next.length - 1) {
      next[next.length - 1] += containerWidth - sum;
    }
    return next;
  }

  const baseSum = baseWidths.reduce((acc, w) => acc + w, 0);
  const targetTotal =
    customRefWidth === null
      ? containerWidth
      : Math.max(containerWidth, baseSum + Math.min(0, containerWidth - customRefWidth));

  const delta = Math.round(targetTotal - baseSum);
  const next = [...baseWidths];

  if (delta > 0) {
    const flexIndices = SESSION_COLUMNS.map((c, idx) => (c.flexWeight > 0 ? idx : -1)).filter((idx) => idx >= 0);
    const totalFlex = flexIndices.reduce((acc, idx) => acc + SESSION_COLUMNS[idx].flexWeight, 0);
    if (totalFlex > 0 && flexIndices.length > 0) {
      let distributed = 0;
      for (let i = 0; i < flexIndices.length - 1; i++) {
        const idx = flexIndices[i];
        const share = Math.floor((delta * SESSION_COLUMNS[idx].flexWeight) / totalFlex);
        next[idx] += share;
        distributed += share;
      }
      const lastFlexIdx = flexIndices[flexIndices.length - 1];
      next[lastFlexIdx] += delta - distributed;
    } else {
      next[next.length - 1] += delta;
    }
  } else if (delta < 0) {
    let deficit = -delta;

    // Pass 1: shrink flexible columns proportionally down to minWidth
    const flexIndices = SESSION_COLUMNS.map((c, idx) =>
      c.flexWeight > 0 && next[idx] > c.minWidth ? idx : -1
    ).filter((idx) => idx >= 0);
    const totalFlex = flexIndices.reduce((acc, idx) => acc + SESSION_COLUMNS[idx].flexWeight, 0);
    if (totalFlex > 0 && deficit > 0) {
      let reduced = 0;
      for (const idx of flexIndices) {
        const want = Math.round((deficit * SESSION_COLUMNS[idx].flexWeight) / totalFlex);
        const slack = next[idx] - SESSION_COLUMNS[idx].minWidth;
        const cut = Math.min(slack, want, deficit - reduced);
        if (cut > 0) {
          next[idx] -= cut;
          reduced += cut;
        }
      }
      deficit -= reduced;
    }

    // Pass 2: if deficit still remains, shrink any columns with remaining slack
    if (deficit > 0) {
      const slackIndices = SESSION_COLUMNS.map((c, idx) => (next[idx] > c.minWidth ? idx : -1)).filter(
        (idx) => idx >= 0
      );
      const totalSlack = slackIndices.reduce((acc, idx) => acc + (next[idx] - SESSION_COLUMNS[idx].minWidth), 0);
      if (totalSlack > 0) {
        let reduced = 0;
        for (const idx of slackIndices) {
          const slack = next[idx] - SESSION_COLUMNS[idx].minWidth;
          const want = Math.ceil((deficit * slack) / totalSlack);
          const cut = Math.min(slack, want, deficit - reduced);
          if (cut > 0) {
            next[idx] -= cut;
            reduced += cut;
          }
        }
      }
    }
  }

  const finalSum = next.reduce((acc, w) => acc + w, 0);
  if (finalSum < containerWidth) {
    next[next.length - 1] += containerWidth - finalSum;
  }

  return next;
}

export const SessionListPane: React.FC<SessionListPaneProps> = ({
  filterExpr,
  activeBaseline,
  refreshSeq,
  selectedID,
  rowHeight,
  columnResetSeq,
  onSelectSession,
  onTotalCountChange
}) => {
  const scrollRef = useRef<HTMLDivElement>(null);
  const [totalCount, setTotalCount] = useState(0);
  const [pages, setPages] = useState<Map<number, SessionSummary[]>>(() => new Map());
  const loadingPagesRef = useRef<Set<number>>(new Set());

  const initialLayout = useMemo(() => loadStoredColumnLayout(), []);
  const [baseWidths, setBaseWidths] = useState<number[]>(initialLayout.widths);
  const [customRefWidth, setCustomRefWidth] = useState<number | null>(initialLayout.refWidth);
  const [containerWidth, setContainerWidth] = useState<number>(0);
  const [dragColIndex, setDragColIndex] = useState<number | null>(null);
  const dragStateRef = useRef<{
    colIndex: number;
    startX: number;
    startWidths: number[];
    latestWidths: number[];
  } | null>(null);
  const prevResetSeqRef = useRef(columnResetSeq);

  // Measure scroll viewport clientWidth (excluding scrollbar width)
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;

    const updateWidth = () => {
      const cw = el.clientWidth;
      if (cw > 0) {
        setContainerWidth((prev) => (prev === cw ? prev : cw));
      }
    };

    updateWidth();

    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(() => {
        updateWidth();
      });
      ro.observe(el);
      return () => ro.disconnect();
    }

    window.addEventListener("resize", updateWidth);
    return () => window.removeEventListener("resize", updateWidth);
  }, []);

  // Re-check clientWidth when vertical scrollbar appears/disappears due to session count changes
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const cw = el.clientWidth;
    if (cw > 0) {
      setContainerWidth((prev) => (prev === cw ? prev : cw));
    }
  }, [totalCount]);

  // Reset column widths when triggered from View menu
  useEffect(() => {
    if (prevResetSeqRef.current === columnResetSeq) return;
    prevResetSeqRef.current = columnResetSeq;
    try {
      localStorage.removeItem(COLUMN_STORAGE_KEY);
    } catch {
      // Ignore
    }
    setBaseWidths([...DEFAULT_WIDTHS]);
    setCustomRefWidth(null);
  }, [columnResetSeq]);

  const renderedWidths = useMemo(
    () => computeRenderedWidths(baseWidths, containerWidth, customRefWidth, dragColIndex),
    [baseWidths, containerWidth, customRefWidth, dragColIndex]
  );

  const startColResize = (colIndex: number, e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();

    const startWidths = [...renderedWidths];
    dragStateRef.current = {
      colIndex,
      startX: e.clientX,
      startWidths,
      latestWidths: startWidths
    };
    setBaseWidths(startWidths);
    setDragColIndex(colIndex);
    document.body.classList.add("is-col-resizing");
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // Ignore if pointer capture is unsupported
    }
  };

  const handleColPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const st = dragStateRef.current;
    if (!st) return;
    const minW = SESSION_COLUMNS[st.colIndex].minWidth;
    const nextW = Math.max(minW, Math.round(st.startWidths[st.colIndex] + (e.clientX - st.startX)));
    const next = [...st.startWidths];
    next[st.colIndex] = nextW;
    st.latestWidths = next;
    setBaseWidths(next);
  };

  const finishColResize = (e: React.PointerEvent<HTMLDivElement>) => {
    const st = dragStateRef.current;
    if (!st) return;
    dragStateRef.current = null;
    document.body.classList.remove("is-col-resizing");
    try {
      if (e.currentTarget.hasPointerCapture(e.pointerId)) {
        e.currentTarget.releasePointerCapture(e.pointerId);
      }
    } catch {
      // Ignore
    }

    const cw = scrollRef.current?.clientWidth || containerWidth;
    const finalized = [...st.latestWidths];
    const sum = finalized.reduce((acc, w) => acc + w, 0);
    if (cw > 0 && sum < cw) {
      finalized[finalized.length - 1] += cw - sum;
    }

    setBaseWidths(finalized);
    const refW = cw > 0 ? cw : sum;
    setCustomRefWidth(refW);
    saveStoredColumnLayout(finalized, refW);
    setDragColIndex(null);
  };

  const resetSingleColumn = (colIndex: number) => {
    const cw = scrollRef.current?.clientWidth || containerWidth;
    const baked = [...renderedWidths];
    baked[colIndex] = SESSION_COLUMNS[colIndex].defaultWidth;
    const sum = baked.reduce((acc, w) => acc + w, 0);
    if (cw > 0 && sum < cw) {
      baked[baked.length - 1] += cw - sum;
    }
    const refW = cw > 0 ? cw : sum;
    setBaseWidths(baked);
    setCustomRefWidth(refW);
    saveStoredColumnLayout(baked, refW);
  };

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
    estimateSize: () => rowHeight,
    overscan: 12
  });

  useEffect(() => {
    rowVirtualizer.measure();
  }, [rowHeight, rowVirtualizer]);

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

  const totalWidth = renderedWidths.reduce((acc, w) => acc + w, 0);

  const cellStyle = (idx: number): React.CSSProperties => ({
    width: renderedWidths[idx],
    flex: `0 0 ${renderedWidths[idx]}px`
  });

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
        <div
          role="table"
          aria-label="Captured TLS and HTTP/2 sessions"
          style={{ width: totalWidth, minWidth: "100%" }}
        >
          <div className="session-header-row" role="rowgroup">
            <div className="session-header-inner" role="row">
              {SESSION_COLUMNS.map((col, idx) => (
                <div
                  key={col.key}
                  className="session-th"
                  role="columnheader"
                  style={cellStyle(idx)}
                  title={`${col.label} — Drag right edge to resize, double-click to reset`}
                >
                  <span className="session-th-label">{col.label}</span>
                  <div
                    className={`col-resizer ${dragColIndex === idx ? "active" : ""}`}
                    role="separator"
                    aria-orientation="vertical"
                    aria-label={`Resize ${col.label} column`}
                    onPointerDown={(e) => startColResize(idx, e)}
                    onPointerMove={handleColPointerMove}
                    onPointerUp={finishColResize}
                    onPointerCancel={finishColResize}
                    onDoubleClick={(e) => {
                      e.stopPropagation();
                      resetSingleColumn(idx);
                    }}
                  />
                </div>
              ))}
            </div>
          </div>

          {totalCount === 0 ? (
            <div className="table-empty-state">
              No sessions captured yet. Click <strong>Start Capture</strong> or launch Chrome with the proxy command.
            </div>
          ) : (
            <div
              role="rowgroup"
              style={{
                height: `${rowVirtualizer.getTotalSize()}px`,
                width: totalWidth,
                position: "relative"
              }}
            >
              {virtualItems.map((vr) => {
                const row = getRowAt(vr.index);
                const selected = !!(row && selectedID === row.id);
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
                    role="row"
                    aria-selected={selected}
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
                        <div className="col-cell" role="cell" style={cellStyle(0)}>
                          {row.session_number}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(1)}>
                          {formatShortTime(row.captured_at)}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(2)}>
                          {row.handshake_ms > 0 ? `${row.handshake_ms.toFixed(2)} ms` : "-"}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(3)} title={row.source_addr}>
                          {row.source_addr}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(4)} title={row.destination}>
                          {row.sni || row.destination}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(5)} title={row.protocol}>
                          {row.protocol}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(6)}>
                          <ScoreBadge score={row.parity_score} hasBaseline={!!activeBaseline} />
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(7)}>
                          {row.pqc_supported ? (
                            <span className="badge badge-ok">
                              {row.pqc_primary_group || "PQC"}
                            </span>
                          ) : (
                            <span className="badge badge-crit">No PQC</span>
                          )}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(8)}>
                          {row.psk_resumed ? (
                            <span className="badge badge-info">1-RTT PSK</span>
                          ) : (
                            <span style={{ color: "var(--text-muted)" }}>Full</span>
                          )}
                        </div>
                        <div className="col-cell" role="cell" style={cellStyle(9)} title={row.info}>
                          {row.info}
                        </div>
                      </>
                    ) : (
                      <div className="col-cell" role="cell" style={{ width: "100%", color: "var(--text-muted)" }}>
                        Loading...
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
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
