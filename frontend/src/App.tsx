import React, { useCallback, useEffect, useRef, useState } from "react";
import { api, subscribeSessionCaptured } from "./api";
import { DetailTreePane } from "./components/DetailTreePane";
import { FilterBar } from "./components/FilterBar";
import { RawViewerPane } from "./components/RawViewerPane";
import { SessionListPane } from "./components/SessionListPane";
import { Toolbar } from "./components/Toolbar";
import type {
  AppStatus,
  BaselineSummary,
  HighlightRange,
  SessionDetail,
  SessionSummary
} from "./types";

export const App: React.FC = () => {
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [listenAddr, setListenAddr] = useState("127.0.0.1:8080");
  const [baselines, setBaselines] = useState<BaselineSummary[]>([]);
  const [activeBaseline, setActiveBaseline] = useState("");
  const [filterExpr, setFilterExpr] = useState("");
  const [refreshSeq, setRefreshSeq] = useState(0);
  const [totalCount, setTotalCount] = useState(0);

  const [selectedID, setSelectedID] = useState<number | null>(null);
  const [detail, setDetail] = useState<SessionDetail | null>(null);
  const [highlight, setHighlight] = useState<HighlightRange | null>(null);
  const [message, setMessage] = useState<string>("");
  const [errorMsg, setErrorMsg] = useState<string>("");

  // Resizable 3-pane vertical heights (percent of workspace)
  const [paneHeights, setPaneHeights] = useState<[number, number, number]>([36, 36, 28]);
  const containerRef = useRef<HTMLDivElement>(null);

  const showToast = useCallback((msg: string) => {
    setErrorMsg("");
    setMessage(msg);
    window.setTimeout(() => setMessage(""), 4500);
  }, []);

  const showError = useCallback((err: unknown) => {
    const text = err instanceof Error ? err.message : String(err);
    setErrorMsg(text);
  }, []);

  const refreshMeta = useCallback(async () => {
    try {
      const [st, bl] = await Promise.all([api.getStatus(), api.listBaselines()]);
      setStatus(st);
      setListenAddr((prev) => (st.proxy_running ? st.listen_addr : prev || st.listen_addr));
      setBaselines(bl || []);
      setActiveBaseline(st.active_baseline || (bl?.[0]?.name ?? ""));
    } catch (e) {
      showError(e);
    }
  }, [showError]);

  useEffect(() => {
    void refreshMeta();
    let unsub: (() => void) | undefined;
    void subscribeSessionCaptured(() => {
      setRefreshSeq((n) => n + 1);
      void api.getStatus().then(setStatus).catch(() => {});
    }).then((fn) => {
      unsub = fn;
    });
    return () => {
      unsub?.();
    };
  }, [refreshMeta]);

  useEffect(() => {
    if (selectedID === null) {
      setDetail(null);
      setHighlight(null);
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const d = await api.getSessionDetail(selectedID, activeBaseline);
        if (!cancelled) {
          setDetail(d);
          setHighlight(null);
        }
      } catch (e) {
        if (!cancelled) showError(e);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selectedID, activeBaseline, showError]);

  const handleToggleCapture = async () => {
    try {
      const next = status?.proxy_running
        ? await api.stopCapture()
        : await api.startCapture(listenAddr, status?.upstream_mode || "standard");
      setStatus(next);
      showToast(next.proxy_running ? `Listening on ${next.listen_addr}` : "Capture stopped");
    } catch (e) {
      showError(e);
    }
  };

  const handleClear = async () => {
    try {
      await api.clearSessions();
      setSelectedID(null);
      setDetail(null);
      setHighlight(null);
      setRefreshSeq((n) => n + 1);
      showToast("Cleared captured sessions");
    } catch (e) {
      showError(e);
    }
  };

  const handleUpstreamChange = async (mode: string) => {
    try {
      const next = await api.setUpstreamMode(mode);
      setStatus(next);
      showToast(`Upstream mode: ${next.upstream_mode}`);
    } catch (e) {
      showError(e);
    }
  };

  const handleBaselineChange = async (name: string) => {
    try {
      setActiveBaseline(name);
      if (name) {
        await api.setActiveBaseline(name);
      }
      setRefreshSeq((n) => n + 1);
      showToast(name ? `Active baseline: ${name}` : "Cleared active baseline");
    } catch (e) {
      showError(e);
    }
  };

  const handleExport = async (format: "md" | "json" | "html") => {
    try {
      const res = await api.exportReport(selectedID ?? 0, filterExpr, activeBaseline, format);
      const blob = new Blob([res.content], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = res.filename;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported ${res.filename} (saved to ${res.saved_path})`);
    } catch (e) {
      showError(e);
    }
  };

  const handleSaveAsBaseline = async () => {
    if (!detail) return;
    const defaultName = `captured_${(detail.session.sni || "session").replace(/[^a-zA-Z0-9]/g, "_")}`;
    const name = window.prompt("Baseline filename stem (e.g. chrome_local):", defaultName);
    if (!name) return;
    const displayName = window.prompt("Baseline display name:", `Captured (${detail.session.sni})`) || name;
    try {
      await api.exportSessionAsBaseline(detail.session.id, name, displayName);
      const bl = await api.listBaselines();
      setBaselines(bl || []);
      showToast(`Saved baseline ${name}.json`);
    } catch (e) {
      showError(e);
    }
  };

  const handleCopyChromeCmd = async () => {
    if (!status?.chrome_launch_cmd) return;
    try {
      await navigator.clipboard.writeText(status.chrome_launch_cmd);
      showToast("Copied Chrome launch command with --proxy-server & --ignore-certificate-errors-spki-list");
    } catch {
      showToast(status.chrome_launch_cmd);
    }
  };

  const startResize = (splitterIndex: 0 | 1) => (e: React.MouseEvent) => {
    e.preventDefault();
    const startY = e.clientY;
    const startHeights = [...paneHeights] as [number, number, number];
    const totalH = containerRef.current?.clientHeight || 600;

    const onMove = (mv: MouseEvent) => {
      const deltaPct = ((mv.clientY - startY) / totalH) * 100;
      const next = [...startHeights] as [number, number, number];
      const minPct = 15;
      if (splitterIndex === 0) {
        const sum = startHeights[0] + startHeights[1];
        next[0] = Math.max(minPct, Math.min(sum - minPct, startHeights[0] + deltaPct));
        next[1] = sum - next[0];
      } else {
        const sum = startHeights[1] + startHeights[2];
        next[1] = Math.max(minPct, Math.min(sum - minPct, startHeights[1] + deltaPct));
        next[2] = sum - next[1];
      }
      setPaneHeights(next);
    };
    const onUp = () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
  };

  return (
    <div className="app-shell">
      <Toolbar
        status={status}
        listenAddr={listenAddr}
        onListenAddrChange={setListenAddr}
        baselines={baselines}
        activeBaseline={activeBaseline}
        selectedSessionID={selectedID}
        onToggleCapture={handleToggleCapture}
        onClear={handleClear}
        onUpstreamChange={handleUpstreamChange}
        onBaselineChange={handleBaselineChange}
        onExport={handleExport}
        onCopyChromeCmd={handleCopyChromeCmd}
      />

      <FilterBar appliedFilter={filterExpr} onApply={setFilterExpr} />

      <div ref={containerRef} className="panes-container">
        <div className="pane" style={{ height: `${paneHeights[0]}%` }}>
          <SessionListPane
            filterExpr={filterExpr}
            activeBaseline={activeBaseline}
            refreshSeq={refreshSeq}
            selectedID={selectedID}
            onSelectSession={(s: SessionSummary | null) => setSelectedID(s ? s.id : null)}
            onTotalCountChange={setTotalCount}
          />
        </div>

        <div className="splitter" onMouseDown={startResize(0)} />

        <div className="pane" style={{ height: `${paneHeights[1]}%` }}>
          <DetailTreePane
            detail={detail}
            highlight={highlight}
            onSelectSpan={setHighlight}
            onSaveAsBaseline={handleSaveAsBaseline}
          />
        </div>

        <div className="splitter" onMouseDown={startResize(1)} />

        <div className="pane" style={{ height: `${paneHeights[2]}%` }}>
          <RawViewerPane
            detail={detail}
            highlight={highlight}
            onSelectSpan={setHighlight}
          />
        </div>
      </div>

      <footer className="statusbar">
        <span>
          CA: {status?.ca_cert_path || "-"} &middot; SPKI: {status?.ca_spki_hash || "-"}
        </span>
        <span>
          {errorMsg ? (
            <span className="error-text">{errorMsg}</span>
          ) : message ? (
            <span className="toast">{message}</span>
          ) : (
            <span>Sessions: {totalCount}</span>
          )}
        </span>
      </footer>
    </div>
  );
};
