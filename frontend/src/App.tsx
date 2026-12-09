import React, { useCallback, useEffect, useRef, useState } from "react";
import { api, subscribeSessionCaptured, subscribeThemeChanged } from "./api";
import { DetailTreePane } from "./components/DetailTreePane";
import { FilterBar } from "./components/FilterBar";
import { MenuBar } from "./components/MenuBar";
import { RawViewerPane } from "./components/RawViewerPane";
import { SessionListPane } from "./components/SessionListPane";
import { Toolbar } from "./components/Toolbar";
import type {
  AppStatus,
  BaselineSummary,
  HighlightRange,
  SessionDetail,
  SessionSummary,
  ThemePalette,
  ThemePreference
} from "./types";

const THEME_STORAGE_KEY = "carcara.theme";
const FONT_SIZE_STORAGE_KEY = "carcara.fontSize";
const MIN_FONT_SIZE = 10;
const MAX_FONT_SIZE = 18;
const DEFAULT_FONT_SIZE = 12;
const DEFAULT_DOCS_URL = "https://github.com/daniloflorenzano/carcara#readme";

const OMAR_VAR_KEYS = [
  "--bg-root",
  "--bg-panel",
  "--bg-header",
  "--bg-menubar",
  "--bg-popover",
  "--bg-table-head",
  "--bg-btn",
  "--bg-btn-hover",
  "--bg-chip",
  "--bg-hover",
  "--bg-selected",
  "--bg-splitter-hover",
  "--bg-row-alt",
  "--border",
  "--border-row",
  "--border-strong",
  "--text-main",
  "--text-dim",
  "--text-muted",
  "--accent",
  "--accent-fg",
  "--ok",
  "--warn",
  "--crit",
  "--info",
  "--hex-ascii",
  "--raw-json",
  "--scrollbar-track",
  "--scrollbar-thumb",
  "--scrollbar-thumb-hover",
  "--shadow-popover"
];

function clearOmarchyVars() {
  const root = document.documentElement;
  for (const key of OMAR_VAR_KEYS) {
    root.style.removeProperty(key);
  }
}

function applyThemePalette(palette: ThemePalette | null) {
  const root = document.documentElement;

  if (!palette || palette.source !== "omarchy") {
    root.removeAttribute("data-theme");
    root.style.colorScheme = "";
    clearOmarchyVars();
    return;
  }

  const c = palette.colors || {};
  const mode = palette.is_light ? "light" : "dark";
  root.setAttribute("data-theme", mode);
  root.style.colorScheme = mode;

  const bg = palette.background || c.background || (palette.is_light ? "#fafafa" : "#111318");
  const darkBg = c.dark_background || bg;
  const darkerBg = c.darker_background || darkBg;
  const lighterBg = c.lighter_background || bg;
  const fg = palette.foreground || c.foreground || (palette.is_light ? "#212121" : "#e2e8f0");
  const dimFg = c.light_foreground || c.dark_foreground || fg;
  const mutedFg = palette.muted || c.muted || c.dark_foreground || dimFg;
  const accent = palette.accent || c.accent || c.blue || "#3264eb";
  const accentFg = palette.accent_foreground || "#ffffff";
  const sel = palette.selection || c.selection || darkerBg;

  const setVar = (k: string, v: string) => root.style.setProperty(k, v);

  setVar("--bg-panel", bg);
  setVar("--bg-root", palette.is_light ? darkBg : darkerBg);
  setVar("--bg-header", palette.is_light ? darkBg : lighterBg);
  setVar("--bg-menubar", palette.is_light ? darkerBg : darkerBg);
  setVar("--bg-popover", palette.is_light ? bg : lighterBg);
  setVar("--bg-table-head", palette.is_light ? darkerBg : lighterBg);
  setVar("--bg-btn", palette.is_light ? lighterBg : lighterBg);
  setVar("--bg-btn-hover", darkerBg);
  setVar("--bg-chip", darkBg);
  setVar("--bg-hover", `color-mix(in srgb, ${sel} 45%, ${bg})`);
  setVar("--bg-selected", `color-mix(in srgb, ${accent} 18%, ${sel})`);
  setVar("--bg-splitter-hover", sel);
  setVar("--bg-row-alt", `color-mix(in srgb, ${darkBg} 28%, ${bg})`);
  setVar("--border", darkerBg);
  setVar("--border-row", `color-mix(in srgb, ${darkerBg} 65%, ${bg})`);
  setVar("--border-strong", c.muted || sel);
  setVar("--text-main", fg);
  setVar("--text-dim", dimFg);
  setVar("--text-muted", mutedFg);
  setVar("--accent", accent);
  setVar("--accent-fg", accentFg);
  setVar("--ok", c.green || (palette.is_light ? "#15803d" : "#22c55e"));
  setVar("--warn", c.yellow || c.orange || (palette.is_light ? "#b45309" : "#eab308"));
  setVar("--crit", c.red || (palette.is_light ? "#dc2626" : "#ef4444"));
  setVar("--info", c.cyan || c.blue || accent);
  setVar("--hex-ascii", c.blue || accent);
  setVar("--raw-json", fg);
  setVar("--scrollbar-track", darkBg);
  setVar("--scrollbar-thumb", sel);
  setVar("--scrollbar-thumb-hover", mutedFg);
  setVar(
    "--shadow-popover",
    palette.is_light
      ? "0 8px 24px rgba(0, 0, 0, 0.14), 0 1px 3px rgba(0, 0, 0, 0.08)"
      : "0 10px 28px rgba(0, 0, 0, 0.45), 0 1px 3px rgba(0, 0, 0, 0.28)"
  );
}

function readStoredThemePreference(): ThemePreference {
  try {
    const v = localStorage.getItem(THEME_STORAGE_KEY);
    if (v === "light" || v === "dark") return v;
  } catch {
    // Ignore storage access errors
  }
  return "system";
}

function clampFontSize(val: number): number {
  if (!Number.isFinite(val)) return DEFAULT_FONT_SIZE;
  return Math.max(MIN_FONT_SIZE, Math.min(MAX_FONT_SIZE, Math.round(val)));
}

function readStoredFontSize(): number {
  try {
    const raw = localStorage.getItem(FONT_SIZE_STORAGE_KEY);
    if (!raw) return DEFAULT_FONT_SIZE;
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) ? clampFontSize(parsed) : DEFAULT_FONT_SIZE;
  } catch {
    return DEFAULT_FONT_SIZE;
  }
}

export const App: React.FC = () => {
  const [status, setStatus] = useState<AppStatus | null>(null);
  const [listenAddr, setListenAddr] = useState("127.0.0.1:8080");
  const [upstreamProxy, setUpstreamProxy] = useState("");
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

  const [themePreference, setThemePreference] = useState<ThemePreference>(() => readStoredThemePreference());
  const [omarchyPalette, setOmarchyPalette] = useState<ThemePalette | null>(null);
  const [systemPrefersLight, setSystemPrefersLight] = useState<boolean>(
    () => window.matchMedia?.("(prefers-color-scheme: light)").matches ?? false
  );
  const [themeLabel, setThemeLabel] = useState<string>("System");
  const [systemThemeSummary, setSystemThemeSummary] = useState<string>("Dark");

  const [fontSize, setFontSize] = useState<number>(() => readStoredFontSize());
  const rowHeight = Math.max(22, Math.round(fontSize * 2));

  // Resizable 3-pane vertical heights (percent of workspace)
  const [paneHeights, setPaneHeights] = useState<[number, number, number]>([36, 36, 28]);
  const [columnResetSeq, setColumnResetSeq] = useState(0);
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
      setUpstreamProxy(st.upstream_proxy || "");
      setBaselines(bl || []);
      setActiveBaseline(st.active_baseline || (bl?.[0]?.name ?? ""));
    } catch (e) {
      showError(e);
    }
  }, [showError]);

  useEffect(() => {
    void refreshMeta();
    const mq = window.matchMedia?.("(prefers-color-scheme: light)");
    if (mq) {
      setSystemPrefersLight(mq.matches);
    }

    const onSystemMediaChange = (ev: MediaQueryListEvent) => {
      setSystemPrefersLight(ev.matches);
      void api
        .getTheme()
        .then((p) => setOmarchyPalette(p))
        .catch(() => {});
    };
    mq?.addEventListener?.("change", onSystemMediaChange);

    void api
      .getTheme()
      .then((p) => setOmarchyPalette(p))
      .catch(() => setOmarchyPalette(null));

    let unsubSessions: (() => void) | undefined;
    void subscribeSessionCaptured(() => {
      setRefreshSeq((n) => n + 1);
      void api.getStatus().then(setStatus).catch(() => {});
    }).then((fn) => {
      unsubSessions = fn;
    });

    let unsubTheme: (() => void) | undefined;
    void subscribeThemeChanged((p) => {
      if (p) {
        setOmarchyPalette(p);
      } else {
        void api
          .getTheme()
          .then((fresh) => setOmarchyPalette(fresh))
          .catch(() => {});
      }
    }).then((fn) => {
      unsubTheme = fn;
    });

    const onStorage = (ev: StorageEvent) => {
      if (ev.key === THEME_STORAGE_KEY) {
        setThemePreference(ev.newValue === "light" || ev.newValue === "dark" ? ev.newValue : "system");
      } else if (ev.key === FONT_SIZE_STORAGE_KEY) {
        setFontSize(readStoredFontSize());
      }
    };
    window.addEventListener("storage", onStorage);

    return () => {
      mq?.removeEventListener?.("change", onSystemMediaChange);
      window.removeEventListener("storage", onStorage);
      unsubSessions?.();
      unsubTheme?.();
    };
  }, [refreshMeta]);

  // Apply resolved theme preference (System/Omarchy, Light, or Dark)
  useEffect(() => {
    const root = document.documentElement;
    const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');

    const summary =
      omarchyPalette?.source === "omarchy"
        ? `Omarchy: ${omarchyPalette.name || omarchyPalette.mode}`
        : systemPrefersLight
          ? "Light"
          : "Dark";
    setSystemThemeSummary(summary);

    try {
      if (themePreference === "system") {
        localStorage.removeItem(THEME_STORAGE_KEY);
      } else {
        localStorage.setItem(THEME_STORAGE_KEY, themePreference);
      }
    } catch {
      // Ignore storage errors
    }

    if (meta) {
      meta.content = themePreference === "system" ? "light dark" : themePreference;
    }

    if (themePreference === "system") {
      if (omarchyPalette?.source === "omarchy") {
        applyThemePalette(omarchyPalette);
        setThemeLabel(`Omarchy: ${omarchyPalette.name || omarchyPalette.mode}`);
      } else {
        applyThemePalette(null);
        setThemeLabel(`System (${systemPrefersLight ? "Light" : "Dark"})`);
      }
    } else {
      clearOmarchyVars();
      root.setAttribute("data-theme", themePreference);
      root.style.colorScheme = themePreference;
      setThemeLabel(themePreference === "light" ? "Light" : "Dark");
    }
  }, [themePreference, omarchyPalette, systemPrefersLight]);

  // Apply font size & virtual row height tokens
  useEffect(() => {
    const root = document.documentElement;
    root.style.setProperty("--ui-font-size", `${fontSize}px`);
    root.style.setProperty("--row-height", `${rowHeight}px`);
    try {
      if (fontSize === DEFAULT_FONT_SIZE) {
        localStorage.removeItem(FONT_SIZE_STORAGE_KEY);
      } else {
        localStorage.setItem(FONT_SIZE_STORAGE_KEY, String(fontSize));
      }
    } catch {
      // Ignore storage errors
    }
  }, [fontSize, rowHeight]);

  // Global font-size keyboard shortcuts (Ctrl/Cmd + +, -, 0)
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
      if (e.key === "=" || e.key === "+") {
        e.preventDefault();
        setFontSize((prev) => clampFontSize(prev + 1));
      } else if (e.key === "-") {
        e.preventDefault();
        setFontSize((prev) => clampFontSize(prev - 1));
      } else if (e.key === "0") {
        e.preventDefault();
        setFontSize(DEFAULT_FONT_SIZE);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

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

  const handleApplyUpstreamProxy = async () => {
    try {
      const next = await api.setUpstreamProxy(upstreamProxy);
      setStatus(next);
      if (next.upstream_proxy) {
        setUpstreamProxy(next.upstream_proxy);
      }
      showToast(
        next.upstream_proxy
          ? `Upstream proxy enabled: ${next.upstream_proxy}`
          : "Upstream proxy disabled (Direct)"
      );
    } catch (e) {
      showError(e);
    }
  };

  const handleToggleUpstreamProxy = async () => {
    try {
      const target = status?.upstream_proxy ? "" : upstreamProxy.trim();
      const next = await api.setUpstreamProxy(target);
      setStatus(next);
      if (next.upstream_proxy) {
        setUpstreamProxy(next.upstream_proxy);
      }
      showToast(
        next.upstream_proxy
          ? `Upstream proxy enabled: ${next.upstream_proxy}`
          : "Upstream proxy disabled (Direct)"
      );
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

  const handleFontSizeChange = (nextSize: number) => {
    const clamped = clampFontSize(nextSize);
    setFontSize(clamped);
    showToast(`Font size: ${clamped}px`);
  };

  const handleThemePreferenceChange = (pref: ThemePreference) => {
    setThemePreference(pref);
    showToast(`Theme: ${pref === "system" ? "System" : pref === "light" ? "Light" : "Dark"}`);
  };

  const handleResetColumns = () => {
    setColumnResetSeq((n) => n + 1);
    showToast("Reset table column widths");
  };

  const handleResetPanes = () => {
    setPaneHeights([36, 36, 28]);
    showToast("Reset pane heights");
  };

  const docsURL = status?.docs_url || DEFAULT_DOCS_URL;

  const handleOpenDocs = async () => {
    try {
      await api.openExternalURL(docsURL);
      showToast(`Opening README: ${docsURL}`);
    } catch {
      window.open(docsURL, "_blank", "noopener,noreferrer");
      showToast(`Opening README: ${docsURL}`);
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
      <MenuBar
        status={status}
        appVersion={status?.version || "1.0.0"}
        selectedSessionID={selectedID}
        canSaveBaseline={Boolean(detail?.session?.tls_info)}
        themePreference={themePreference}
        systemThemeSummary={systemThemeSummary}
        fontSize={fontSize}
        minFontSize={MIN_FONT_SIZE}
        maxFontSize={MAX_FONT_SIZE}
        docsURL={docsURL}
        onExport={handleExport}
        onSaveAsBaseline={handleSaveAsBaseline}
        onCopyChromeCmd={handleCopyChromeCmd}
        onClear={handleClear}
        onThemePreferenceChange={handleThemePreferenceChange}
        onFontSizeChange={handleFontSizeChange}
        onResetColumns={handleResetColumns}
        onResetPanes={handleResetPanes}
        onOpenDocs={handleOpenDocs}
      />

      <Toolbar
        status={status}
        listenAddr={listenAddr}
        onListenAddrChange={setListenAddr}
        upstreamProxy={upstreamProxy}
        onUpstreamProxyChange={setUpstreamProxy}
        onApplyUpstreamProxy={handleApplyUpstreamProxy}
        onToggleUpstreamProxy={handleToggleUpstreamProxy}
        baselines={baselines}
        activeBaseline={activeBaseline}
        onToggleCapture={handleToggleCapture}
        onClear={handleClear}
        onUpstreamChange={handleUpstreamChange}
        onBaselineChange={handleBaselineChange}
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
            rowHeight={rowHeight}
            columnResetSeq={columnResetSeq}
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
        <span
          className="statusbar-left"
          title={`CA: ${status?.ca_cert_path || "-"} | SPKI: ${status?.ca_spki_hash || "-"}`}
        >
          CA: {status?.ca_cert_path || "-"} &middot; SPKI: {status?.ca_spki_hash || "-"}
        </span>
        <span className="statusbar-right">
          {errorMsg ? (
            <span className="error-text">{errorMsg}</span>
          ) : message ? (
            <span className="toast">{message}</span>
          ) : (
            <span>
              Theme: {themeLabel} &middot; Font: {fontSize}px &middot; Sessions: {totalCount}
            </span>
          )}
        </span>
      </footer>
    </div>
  );
};
