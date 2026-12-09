import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { AppStatus, BaselineSummary } from "../types";

interface UpstreamModeDoc {
  title: string;
  description: string;
}

const UPSTREAM_MODE_INFO: Record<string, UpstreamModeDoc> = {
  standard: {
    title: "Standard TLS",
    description:
      "Terminates client TLS locally and opens a standard Go TLS connection upstream. Decrypts HTTP/2 frames for full inspection."
  },
  utls_mirror: {
    title: "uTLS Mirror",
    description:
      "Mirrors the client's captured TLS ClientHello upstream via uTLS (fallback: Chrome Auto) to avoid CDN/WAF fingerprint mismatches while still decrypting HTTP/2."
  },
  passthrough: {
    title: "Passthrough",
    description:
      "Captures and dissects raw ClientHello bytes on entry, then forwards TCP straight upstream without terminating TLS. HTTP/2 traffic is not decrypted."
  }
};

function detectHintPopoverSupport(): boolean {
  if (typeof document === "undefined") return false;
  try {
    const probe = document.createElement("div");
    (probe as unknown as { popover: string }).popover = "hint";
    return (probe as unknown as { popover: string }).popover === "hint";
  } catch {
    return false;
  }
}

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
  onToggleCapture: () => void;
  onClear: () => void;
  onUpstreamChange: (mode: string) => void;
  onBaselineChange: (name: string) => void;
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
  onToggleCapture,
  onClear,
  onUpstreamChange,
  onBaselineChange,
  onCopyChromeCmd
}) => {
  const running = status?.proxy_running ?? false;
  const upProxyActive = Boolean(status?.upstream_proxy);
  const currentMode = status?.upstream_mode || "standard";
  const modeInfo = UPSTREAM_MODE_INFO[currentMode] || UPSTREAM_MODE_INFO.standard;

  const triggerRef = useRef<HTMLButtonElement>(null);
  const tipRef = useRef<HTMLDivElement>(null);
  const closeTimerRef = useRef<number | null>(null);
  const [tipOpen, setTipOpen] = useState(false);

  const supportsInterestFor = useMemo(
    () => typeof HTMLButtonElement !== "undefined" && "interestForElement" in HTMLButtonElement.prototype,
    []
  );
  const supportsHintPopover = useMemo(() => detectHintPopoverSupport(), []);
  const supportsAnchorPosition = useMemo(
    () => typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("position-area: block-end"),
    []
  );

  const positionTipFallback = useCallback(() => {
    if (supportsAnchorPosition) return;
    const trigger = triggerRef.current;
    const tip = tipRef.current;
    if (!trigger || !tip) return;

    const rect = trigger.getBoundingClientRect();
    const tipRect = tip.getBoundingClientRect();
    const tipW = tipRect.width || 270;
    const tipH = tipRect.height || 88;

    const centeredLeft = rect.left + rect.width / 2 - tipW / 2;
    const left = Math.max(8, Math.min(centeredLeft, window.innerWidth - tipW - 8));
    let top = rect.bottom + 6;
    if (top + tipH > window.innerHeight - 8 && rect.top - tipH - 6 >= 8) {
      top = rect.top - tipH - 6;
    }

    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
  }, [supportsAnchorPosition]);

  const clearCloseTimer = useCallback(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
  }, []);

  const showTip = useCallback(() => {
    clearCloseTimer();
    const tip = tipRef.current;
    const trigger = triggerRef.current;
    if (!tip || !trigger) return;

    if (typeof tip.showPopover === "function") {
      try {
        if (!tip.matches(":popover-open")) {
          try {
            (tip as HTMLDivElement & { showPopover: (opts?: { source?: HTMLElement }) => void }).showPopover({
              source: trigger
            });
          } catch {
            tip.showPopover();
          }
        }
      } catch {
        // Ignore invalid popover state
      }
    } else {
      tip.setAttribute("data-fallback-open", "true");
      setTipOpen(true);
    }
    positionTipFallback();
  }, [clearCloseTimer, positionTipFallback]);

  const hideTipNow = useCallback(() => {
    const tip = tipRef.current;
    if (!tip) return;
    if (typeof tip.hidePopover === "function") {
      try {
        if (tip.matches(":popover-open")) {
          tip.hidePopover();
        }
      } catch {
        // Ignore
      }
    } else {
      tip.removeAttribute("data-fallback-open");
      setTipOpen(false);
    }
  }, []);

  const scheduleHideTip = useCallback(() => {
    clearCloseTimer();
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null;
      hideTipNow();
    }, 120);
  }, [clearCloseTimer, hideTipNow]);

  useEffect(() => {
    const tip = tipRef.current;
    if (!tip) return;
    const onToggle = (ev: Event) => {
      const toggleEv = ev as ToggleEvent;
      const isOpen = toggleEv.newState === "open";
      setTipOpen(isOpen);
      if (isOpen) {
        positionTipFallback();
      }
    };
    tip.addEventListener("toggle", onToggle);
    return () => {
      tip.removeEventListener("toggle", onToggle);
    };
  }, [positionTipFallback]);

  useEffect(() => {
    return () => clearCloseTimer();
  }, [clearCloseTimer]);

  const triggerExtraAttrs = {
    interestfor: "upstream-mode-tip",
    popovertarget: "upstream-mode-tip",
    popovertargetaction: "show"
  } as React.ButtonHTMLAttributes<HTMLButtonElement>;

  const popoverExtraAttrs = {
    popover: supportsHintPopover ? "hint" : "auto"
  } as React.HTMLAttributes<HTMLDivElement>;

  return (
    <header className="toolbar">
      <button
        type="button"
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

      <button type="button" className="btn" onClick={onClear} title="Clear captured sessions">
        Clear
      </button>

      <div className="toolbar-sep" aria-hidden="true" />

      <div className="toolbar-group">
        <span className="toolbar-label">Upstream</span>
        <select
          value={currentMode}
          onChange={(e) => onUpstreamChange(e.target.value)}
        >
          <option value="standard">Standard TLS</option>
          <option value="utls_mirror">uTLS Mirror</option>
          <option value="passthrough">Passthrough</option>
        </select>

        <button
          ref={triggerRef}
          type="button"
          className="info-tip-btn"
          aria-label={`About ${modeInfo.title} upstream mode`}
          aria-expanded={tipOpen}
          aria-controls="upstream-mode-tip"
          style={{ anchorName: "--upstream-info-tip" } as React.CSSProperties}
          {...triggerExtraAttrs}
          onMouseEnter={() => {
            if (!supportsInterestFor) showTip();
          }}
          onMouseLeave={() => {
            if (!supportsInterestFor) scheduleHideTip();
          }}
          onFocus={() => {
            if (!supportsInterestFor) showTip();
          }}
          onBlur={() => {
            if (!supportsInterestFor) scheduleHideTip();
          }}
          onClick={() => {
            if (!supportsInterestFor) showTip();
          }}
        >
          <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
            <circle cx="8" cy="8" r="6.25" stroke="currentColor" strokeWidth="1.3" />
            <circle cx="8" cy="4.9" r="0.85" fill="currentColor" />
            <path d="M8 7.4v4.1" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          </svg>
        </button>

        <div
          ref={tipRef}
          id="upstream-mode-tip"
          role="tooltip"
          className="info-tip-popover"
          style={{ positionAnchor: "--upstream-info-tip" } as React.CSSProperties}
          {...popoverExtraAttrs}
          onMouseEnter={() => {
            if (!supportsInterestFor) clearCloseTimer();
          }}
          onMouseLeave={() => {
            if (!supportsInterestFor) scheduleHideTip();
          }}
        >
          <div className="info-tip-title">{modeInfo.title}</div>
          <div className="info-tip-desc">{modeInfo.description}</div>
        </div>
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

      <div className="toolbar-sep" aria-hidden="true" />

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

      <div className="spacer" />

      {status?.ca_spki_hash && (
        <button
          type="button"
          className="btn"
          onClick={onCopyChromeCmd}
          title={`SPKI: ${status.ca_spki_hash}\nClick to copy isolated Chrome proxy command`}
        >
          Copy Chrome Cmd
        </button>
      )}
    </header>
  );
};
