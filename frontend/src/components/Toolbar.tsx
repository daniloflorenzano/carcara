import React from "react";
import type { AppStatus, BaselineSummary } from "../types";

interface ToolbarProps {
  status: AppStatus | null;
  listenAddr: string;
  onListenAddrChange: (val: string) => void;
  upstreamProxy: string;
  onUpstreamProxyChange: (val: string) => void;
  onApplyUpstreamProxy: () => void;
  onToggleUpstreamProxy: () => void;
  baselines: BaselineSummary[];
  activeBaseline: string;
  selectedSessionID: number | null;
  onToggleCapture: () => void;
  onClear: () => void;
  onUpstreamChange: (mode: string) => void;
  onBaselineChange: (name: string) => void;
  onExport: (format: "md" | "json" | "html") => void;
  onCopyChromeCmd: () => void;
}

export const Toolbar: React.FC<ToolbarProps> = ({
  status,
  listenAddr,
  onListenAddrChange,
  upstreamProxy,
  onUpstreamProxyChange,
  onApplyUpstreamProxy,
  onToggleUpstreamProxy,
  baselines,
  activeBaseline,
  selectedSessionID,
  onToggleCapture,
  onClear,
  onUpstreamChange,
  onBaselineChange,
  onExport,
  onCopyChromeCmd
}) => {
  const running = status?.proxy_running ?? false;
  const upProxyActive = Boolean(status?.upstream_proxy);

  return (
    <header className="toolbar">
      <div className="brand">
        <span>CARCARÁ</span>
      </div>

      <button
        className={`btn ${running ? "btn-stop" : "btn-start"}`}
        onClick={onToggleCapture}
        title={running ? "Stop MITM Capture" : "Start MITM Capture"}
      >
        <span className={`dot ${running ? "dot-live" : ""}`} />
        {running ? "Stop Capture" : "Start Capture"}
      </button>

      <div className="toolbar-group">
        <span className="toolbar-label">Proxy</span>
        <input
          type="text"
          value={listenAddr}
          onChange={(e) => onListenAddrChange(e.target.value)}
          disabled={running}
          style={{ width: 132 }}
          title="Listen host:port"
        />
      </div>

      <button className="btn" onClick={onClear} title="Clear captured sessions">
        Clear
      </button>

      <div className="toolbar-group">
        <span className="toolbar-label">Upstream</span>
        <select
          value={status?.upstream_mode || "standard"}
          onChange={(e) => onUpstreamChange(e.target.value)}
        >
          <option value="standard">Standard TLS</option>
          <option value="utls_mirror">uTLS Mirror</option>
          <option value="passthrough">Passthrough</option>
        </select>
      </div>

      <div className="toolbar-group">
        <span className="toolbar-label">Up Proxy</span>
        <input
          type="text"
          value={upstreamProxy}
          onChange={(e) => onUpstreamProxyChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              onApplyUpstreamProxy();
            }
          }}
          placeholder="Direct (http/socks5://...)"
          style={{ width: 175 }}
          title="Optional upstream proxy URL (e.g. http://127.0.0.1:8888 or socks5://127.0.0.1:1080)."
        />
        <button
          type="button"
          className={`btn ${upProxyActive ? "btn-start" : ""}`}
          aria-pressed={upProxyActive}
          disabled={!upProxyActive && !upstreamProxy.trim()}
          onClick={onToggleUpstreamProxy}
          title={
            upProxyActive
              ? `Upstream proxy enabled (${status?.upstream_proxy}). Click to disable.`
              : upstreamProxy.trim()
                ? "Enable upstream proxy"
                : "Enter an upstream proxy URL to enable"
          }
        >
          <span className={`dot ${upProxyActive ? "dot-live" : ""}`} />
          {upProxyActive ? "On" : "Off"}
        </button>
      </div>

      <div className="toolbar-group">
        <span className="toolbar-label">Baseline</span>
        <select
          value={activeBaseline}
          onChange={(e) => onBaselineChange(e.target.value)}
        >
          <option value="">(None — Raw Only)</option>
          {baselines.map((b) => (
            <option key={b.name} value={b.name}>
              {b.display_name || b.name}
            </option>
          ))}
        </select>
      </div>

      <div className="toolbar-group">
        <span className="toolbar-label">
          Export{selectedSessionID ? ` (#${selectedSessionID})` : " (Filtered)"}
        </span>
        <button className="btn" onClick={() => onExport("md")}>
          MD
        </button>
        <button className="btn" onClick={() => onExport("json")}>
          JSON
        </button>
        <button className="btn" onClick={() => onExport("html")}>
          HTML
        </button>
      </div>

      <div className="spacer" />

      {status?.ca_spki_hash && (
        <button
          className="btn"
          onClick={onCopyChromeCmd}
          title={`SPKI: ${status.ca_spki_hash}\nClick to copy isolated Chrome proxy command`}
        >
          Copy Chrome Proxy Cmd
        </button>
      )}

      <div className="pill" title={`MCP StreamableHTTP endpoint: http://${status?.mcp_http_addr || "-"}/mcp`}>
        <span className={`dot ${status?.mcp_http_running ? "dot-live" : ""}`} />
        <span>MCP {status?.mcp_http_running ? status.mcp_http_addr : "off"}</span>
      </div>
    </header>
  );
};
