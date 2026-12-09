import React, { useCallback, useEffect, useRef, useState } from "react";
import type { AppStatus, ThemePreference } from "../types";

export type MenuKey = "export" | "view" | "help";

const MENU_KEYS: readonly MenuKey[] = ["export", "view", "help"];

interface MenuBarProps {
  status: AppStatus | null;
  appVersion: string;
  selectedSessionID: number | null;
  canSaveBaseline: boolean;
  themePreference: ThemePreference;
  systemThemeSummary: string;
  fontSize: number;
  minFontSize: number;
  maxFontSize: number;
  docsURL: string;
  onExport: (format: "md" | "json" | "html") => void;
  onSaveAsBaseline: () => void;
  onCopyChromeCmd: () => void;
  onClear: () => void;
  onThemePreferenceChange: (pref: ThemePreference) => void;
  onFontSizeChange: (nextSize: number) => void;
  onResetColumns: () => void;
  onResetPanes: () => void;
  onOpenDocs: () => void;
}

export const MenuBar: React.FC<MenuBarProps> = ({
  status,
  appVersion,
  selectedSessionID,
  canSaveBaseline,
  themePreference,
  systemThemeSummary,
  fontSize,
  minFontSize,
  maxFontSize,
  docsURL,
  onExport,
  onSaveAsBaseline,
  onCopyChromeCmd,
  onClear,
  onThemePreferenceChange,
  onFontSizeChange,
  onResetColumns,
  onResetPanes,
  onOpenDocs
}) => {
  const [openMenu, setOpenMenu] = useState<MenuKey | null>(null);
  const [activeIndex, setActiveIndex] = useState<number>(0);

  const triggerRefs = useRef<Record<MenuKey, HTMLButtonElement | null>>({
    export: null,
    view: null,
    help: null
  });
  const popoverRefs = useRef<Record<MenuKey, HTMLDivElement | null>>({
    export: null,
    view: null,
    help: null
  });
  const aboutDialogRef = useRef<HTMLDialogElement>(null);
  const windowBlurredRef = useRef(false);
  const enterModeRef = useRef<"first" | "last" | null>(null);

  const supportsAnchorPosition =
    typeof CSS !== "undefined" && typeof CSS.supports === "function" && CSS.supports("position-area: block-end");

  const positionPopoverFallback = useCallback(
    (key: MenuKey) => {
      if (supportsAnchorPosition) return;
      const trigger = triggerRefs.current[key];
      const pop = popoverRefs.current[key];
      if (!trigger || !pop) return;

      const rect = trigger.getBoundingClientRect();
      const popRect = pop.getBoundingClientRect();
      const popW = popRect.width || 236;
      const popH = popRect.height || 180;

      const left = Math.max(4, Math.min(rect.left, window.innerWidth - popW - 4));
      let top = rect.bottom + 2;
      if (top + popH > window.innerHeight - 4 && rect.top - popH - 2 >= 4) {
        top = rect.top - popH - 2;
      }

      pop.style.left = `${Math.round(left)}px`;
      pop.style.top = `${Math.round(top)}px`;
    },
    [supportsAnchorPosition]
  );

  const getMenuItems = useCallback((key: MenuKey): HTMLButtonElement[] => {
    const pop = popoverRefs.current[key];
    if (!pop) return [];
    return Array.from(pop.querySelectorAll<HTMLButtonElement>('button[role^="menuitem"]')).filter(
      (btn) => !btn.disabled && btn.getAttribute("aria-disabled") !== "true"
    );
  }, []);

  const hidePopover = useCallback((key: MenuKey) => {
    const pop = popoverRefs.current[key];
    if (!pop) return;
    if (typeof pop.hidePopover === "function") {
      try {
        if (pop.matches(":popover-open")) {
          pop.hidePopover();
        }
      } catch {
        // Ignore if not open
      }
    } else {
      pop.removeAttribute("data-fallback-open");
      setOpenMenu((cur) => (cur === key ? null : cur));
    }
  }, []);

  const closeAllMenus = useCallback(() => {
    for (const k of MENU_KEYS) {
      hidePopover(k);
    }
    setOpenMenu(null);
  }, [hidePopover]);

  const showPopover = useCallback(
    (key: MenuKey, enterItem?: "first" | "last") => {
      for (const k of MENU_KEYS) {
        if (k !== key) {
          hidePopover(k);
        }
      }
      const pop = popoverRefs.current[key];
      const trigger = triggerRefs.current[key];
      if (!pop || !trigger) return;

      enterModeRef.current = enterItem ?? null;

      if (typeof pop.showPopover === "function") {
        try {
          if (!pop.matches(":popover-open")) {
            try {
              (pop as HTMLDivElement & { showPopover: (opts?: { source?: HTMLElement }) => void }).showPopover({
                source: trigger
              });
            } catch {
              pop.showPopover();
            }
          }
          positionPopoverFallback(key);
        } catch {
          // Ignore invalid state
        }
      } else {
        pop.setAttribute("data-fallback-open", "true");
        setOpenMenu(key);
        positionPopoverFallback(key);
      }

      if (enterItem) {
        requestAnimationFrame(() => {
          const items = getMenuItems(key);
          if (items.length > 0) {
            const target = enterItem === "last" ? items[items.length - 1] : items[0];
            target.focus({ preventScroll: true });
          }
          enterModeRef.current = null;
        });
      }
    },
    [getMenuItems, hidePopover, positionPopoverFallback]
  );

  // Sync openMenu state with native Popover toggle events (handles Escape and light-dismiss clicks)
  useEffect(() => {
    const cleanups: (() => void)[] = [];

    for (const key of MENU_KEYS) {
      const pop = popoverRefs.current[key];
      if (!pop) continue;

      const onToggle = (ev: Event) => {
        const toggleEv = ev as ToggleEvent;
        if (toggleEv.newState === "open") {
          setOpenMenu(key);
          positionPopoverFallback(key);
          if (enterModeRef.current) {
            const mode = enterModeRef.current;
            requestAnimationFrame(() => {
              const items = getMenuItems(key);
              if (items.length > 0) {
                (mode === "last" ? items[items.length - 1] : items[0]).focus({ preventScroll: true });
              }
              enterModeRef.current = null;
            });
          }
        } else {
          setOpenMenu((cur) => (cur === key ? null : cur));
        }
      };

      pop.addEventListener("toggle", onToggle);
      cleanups.push(() => pop.removeEventListener("toggle", onToggle));
    }

    return () => {
      for (const fn of cleanups) fn();
    };
  }, [getMenuItems, positionPopoverFallback]);

  // Track window blur/focus so alt-tabbing back does not treat trigger focus as menu switch
  useEffect(() => {
    const onBlur = () => {
      windowBlurredRef.current = true;
      closeAllMenus();
    };
    const onFocus = () => {
      window.setTimeout(() => {
        windowBlurredRef.current = false;
      }, 0);
    };
    window.addEventListener("blur", onBlur);
    window.addEventListener("focus", onFocus);
    return () => {
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focus", onFocus);
    };
  }, [closeAllMenus]);

  // Reposition fallback popovers on window resize
  useEffect(() => {
    if (!openMenu || supportsAnchorPosition) return;
    const onResize = () => positionPopoverFallback(openMenu);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [openMenu, positionPopoverFallback, supportsAnchorPosition]);

  // Close menus on outside pointerdown when Popover API is unavailable
  useEffect(() => {
    if (typeof HTMLElement !== "undefined" && Object.hasOwn(HTMLElement.prototype, "popover")) {
      return;
    }
    if (!openMenu) return;
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      const pop = popoverRefs.current[openMenu];
      const trig = triggerRefs.current[openMenu];
      if (target && (pop?.contains(target) || trig?.contains(target))) return;
      closeAllMenus();
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [openMenu, closeAllMenus]);

  const switchMenuByDirection = useCallback(
    (fromKey: MenuKey, delta: -1 | 1, reopen: boolean) => {
      const curIdx = MENU_KEYS.indexOf(fromKey);
      const nextIdx = (curIdx + delta + MENU_KEYS.length) % MENU_KEYS.length;
      const nextKey = MENU_KEYS[nextIdx];
      setActiveIndex(nextIdx);
      closeAllMenus();
      const nextTrigger = triggerRefs.current[nextKey];
      nextTrigger?.focus({ preventScroll: true });
      if (reopen) {
        showPopover(nextKey);
      }
    },
    [closeAllMenus, showPopover]
  );

  const handleTriggerClick = (key: MenuKey, idx: number) => {
    setActiveIndex(idx);
    if (openMenu === key) {
      closeAllMenus();
    } else {
      showPopover(key);
    }
  };

  const handleTriggerPointerEnter = (key: MenuKey, idx: number) => {
    if (openMenu && openMenu !== key) {
      setActiveIndex(idx);
      showPopover(key);
      triggerRefs.current[key]?.focus({ preventScroll: true });
    }
  };

  const handleTriggerKeyDown = (key: MenuKey, idx: number, e: React.KeyboardEvent<HTMLButtonElement>) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      switchMenuByDirection(key, 1, openMenu !== null);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      switchMenuByDirection(key, -1, openMenu !== null);
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex(idx);
      showPopover(key, "first");
    } else if (e.key === "Home") {
      e.preventDefault();
      setActiveIndex(idx);
      showPopover(key, "first");
    } else if (e.key === "End") {
      e.preventDefault();
      setActiveIndex(idx);
      showPopover(key, "last");
    } else if (e.key === "Escape" && openMenu) {
      e.preventDefault();
      closeAllMenus();
    } else if (e.key === "Tab" && openMenu) {
      closeAllMenus();
    }
  };

  const handlePanelKeyDown = (key: MenuKey, e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      switchMenuByDirection(key, 1, true);
      return;
    }
    if (e.key === "ArrowLeft") {
      e.preventDefault();
      switchMenuByDirection(key, -1, true);
      return;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      closeAllMenus();
      triggerRefs.current[key]?.focus({ preventScroll: true });
      return;
    }
    if (e.key === "Tab") {
      closeAllMenus();
      return;
    }

    if (!("focusGroup" in HTMLElement.prototype) && ["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) {
      const items = getMenuItems(key);
      if (items.length === 0) return;
      e.preventDefault();
      const current = items.indexOf(document.activeElement as HTMLButtonElement);
      let nextIdx = 0;
      if (e.key === "Home") {
        nextIdx = 0;
      } else if (e.key === "End") {
        nextIdx = items.length - 1;
      } else if (e.key === "ArrowDown") {
        nextIdx = current < 0 ? 0 : (current + 1) % items.length;
      } else if (e.key === "ArrowUp") {
        nextIdx = current < 0 ? items.length - 1 : (current - 1 + items.length) % items.length;
      }
      items[nextIdx]?.focus({ preventScroll: true });
    }
  };

  const runAndClose = (action: () => void) => {
    closeAllMenus();
    action();
  };

  const openAboutDialog = () => {
    closeAllMenus();
    aboutDialogRef.current?.showModal();
  };

  const exportScopeLabel = selectedSessionID ? `Session #${selectedSessionID}` : "Filtered Sessions";

  const popoverAttrs = { popover: "auto" } as React.HTMLAttributes<HTMLDivElement>;
  const focusgroupAttrs = { focusgroup: "menu nomemory" } as React.HTMLAttributes<HTMLDivElement>;

  return (
    <>
      <div className="menubar-shell">
        <div className="menubar-left">
          <div className="brand-mark" title="Carcará — Browser Networking & TLS Parity Analyzer">
            <svg className="brand-icon" viewBox="0 0 16 16" fill="none" aria-hidden="true">
              <path
                d="M8 1.5L14 5v6l-6 3.5L2 11V5l6-3.5z"
                stroke="currentColor"
                strokeWidth="1.4"
                strokeLinejoin="round"
              />
              <path
                d="M5.2 7.2L8 4.6l2.8 2.6-2.8 4.2-2.8-4.2z"
                fill="currentColor"
              />
            </svg>
            <span>CARCARÁ</span>
          </div>

          <div className="menubar" role="menubar" aria-label="Application menu">
            {/* Export menu */}
            <button
              ref={(el) => {
                triggerRefs.current.export = el;
              }}
              id="menu-trigger-export"
              type="button"
              className="menubar-trigger"
              role="menuitem"
              aria-haspopup="menu"
              aria-expanded={openMenu === "export"}
              aria-controls="menu-popover-export"
              tabIndex={activeIndex === 0 ? 0 : -1}
              style={{ anchorName: "--menubar-export" } as React.CSSProperties}
              onClick={() => handleTriggerClick("export", 0)}
              onPointerEnter={() => handleTriggerPointerEnter("export", 0)}
              onKeyDown={(e) => handleTriggerKeyDown("export", 0, e)}
            >
              Export
            </button>
            <div
              ref={(el) => {
                popoverRefs.current.export = el;
              }}
              id="menu-popover-export"
              className="menubar-popover"
              style={{ positionAnchor: "--menubar-export" } as React.CSSProperties}
              {...popoverAttrs}
            >
              <div
                className="menu-panel"
                role="menu"
                aria-labelledby="menu-trigger-export"
                onKeyDown={(e) => handlePanelKeyDown("export", e)}
                {...focusgroupAttrs}
              >
                <div className="menu-group-label">Report Scope: {exportScopeLabel}</div>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={() => runAndClose(() => onExport("md"))}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Markdown Report (.md)</span>
                  </span>
                  <span className="menu-shortcut">MD</span>
                </button>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={() => runAndClose(() => onExport("json"))}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>JSON Report (.json)</span>
                  </span>
                  <span className="menu-shortcut">JSON</span>
                </button>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={() => runAndClose(() => onExport("html"))}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>HTML Report (.html)</span>
                  </span>
                  <span className="menu-shortcut">HTML</span>
                </button>

                <hr className="menu-sep" />

                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  disabled={!canSaveBaseline}
                  onClick={() => runAndClose(onSaveAsBaseline)}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Save Session as Baseline…</span>
                  </span>
                </button>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  disabled={!status?.chrome_launch_cmd}
                  onClick={() => runAndClose(onCopyChromeCmd)}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Copy Chrome Proxy Command</span>
                  </span>
                </button>

                <hr className="menu-sep" />

                <button
                  type="button"
                  className="menu-item menu-item-danger"
                  role="menuitem"
                  onClick={() => runAndClose(onClear)}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Clear All Sessions</span>
                  </span>
                </button>
              </div>
            </div>

            {/* View menu */}
            <button
              ref={(el) => {
                triggerRefs.current.view = el;
              }}
              id="menu-trigger-view"
              type="button"
              className="menubar-trigger"
              role="menuitem"
              aria-haspopup="menu"
              aria-expanded={openMenu === "view"}
              aria-controls="menu-popover-view"
              tabIndex={activeIndex === 1 ? 0 : -1}
              style={{ anchorName: "--menubar-view" } as React.CSSProperties}
              onClick={() => handleTriggerClick("view", 1)}
              onPointerEnter={() => handleTriggerPointerEnter("view", 1)}
              onKeyDown={(e) => handleTriggerKeyDown("view", 1, e)}
            >
              View
            </button>
            <div
              ref={(el) => {
                popoverRefs.current.view = el;
              }}
              id="menu-popover-view"
              className="menubar-popover"
              style={{ positionAnchor: "--menubar-view" } as React.CSSProperties}
              {...popoverAttrs}
            >
              <div
                className="menu-panel"
                role="menu"
                aria-labelledby="menu-trigger-view"
                onKeyDown={(e) => handlePanelKeyDown("view", e)}
                {...focusgroupAttrs}
              >
                <div className="menu-group-label">Theme</div>
                <div role="group" aria-label="Theme">
                  <button
                    type="button"
                    className="menu-item"
                    role="menuitemradio"
                    aria-checked={themePreference === "system"}
                    onClick={() => runAndClose(() => onThemePreferenceChange("system"))}
                  >
                    <span className="menu-item-main">
                      <span className="menu-check" aria-hidden="true">
                        {themePreference === "system" ? "✓" : ""}
                      </span>
                      <span>System</span>
                    </span>
                    <span className="menu-meta">{systemThemeSummary}</span>
                  </button>
                  <button
                    type="button"
                    className="menu-item"
                    role="menuitemradio"
                    aria-checked={themePreference === "light"}
                    onClick={() => runAndClose(() => onThemePreferenceChange("light"))}
                  >
                    <span className="menu-item-main">
                      <span className="menu-check" aria-hidden="true">
                        {themePreference === "light" ? "✓" : ""}
                      </span>
                      <span>Light</span>
                    </span>
                  </button>
                  <button
                    type="button"
                    className="menu-item"
                    role="menuitemradio"
                    aria-checked={themePreference === "dark"}
                    onClick={() => runAndClose(() => onThemePreferenceChange("dark"))}
                  >
                    <span className="menu-item-main">
                      <span className="menu-check" aria-hidden="true">
                        {themePreference === "dark" ? "✓" : ""}
                      </span>
                      <span>Dark</span>
                    </span>
                  </button>
                </div>

                <hr className="menu-sep" />

                <div className="menu-group-label">Font Size ({fontSize}px)</div>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  disabled={fontSize >= maxFontSize}
                  onClick={() => runAndClose(() => onFontSizeChange(fontSize + 1))}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Increase Font Size</span>
                  </span>
                  <span className="menu-shortcut">Ctrl++</span>
                </button>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  disabled={fontSize <= minFontSize}
                  onClick={() => runAndClose(() => onFontSizeChange(fontSize - 1))}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Decrease Font Size</span>
                  </span>
                  <span className="menu-shortcut">Ctrl+-</span>
                </button>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  disabled={fontSize === 12}
                  onClick={() => runAndClose(() => onFontSizeChange(12))}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Reset Font Size</span>
                  </span>
                  <span className="menu-shortcut">Ctrl+0</span>
                </button>

                <hr className="menu-sep" />

                <div className="menu-group-label">Layout</div>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={() => runAndClose(onResetColumns)}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Reset Column Widths</span>
                  </span>
                </button>
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={() => runAndClose(onResetPanes)}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Reset Pane Heights</span>
                  </span>
                </button>
              </div>
            </div>

            {/* Help menu */}
            <button
              ref={(el) => {
                triggerRefs.current.help = el;
              }}
              id="menu-trigger-help"
              type="button"
              className="menubar-trigger"
              role="menuitem"
              aria-haspopup="menu"
              aria-expanded={openMenu === "help"}
              aria-controls="menu-popover-help"
              tabIndex={activeIndex === 2 ? 0 : -1}
              style={{ anchorName: "--menubar-help" } as React.CSSProperties}
              onClick={() => handleTriggerClick("help", 2)}
              onPointerEnter={() => handleTriggerPointerEnter("help", 2)}
              onKeyDown={(e) => handleTriggerKeyDown("help", 2, e)}
            >
              Help
            </button>
            <div
              ref={(el) => {
                popoverRefs.current.help = el;
              }}
              id="menu-popover-help"
              className="menubar-popover"
              style={{ positionAnchor: "--menubar-help" } as React.CSSProperties}
              {...popoverAttrs}
            >
              <div
                className="menu-panel"
                role="menu"
                aria-labelledby="menu-trigger-help"
                onKeyDown={(e) => handlePanelKeyDown("help", e)}
                {...focusgroupAttrs}
              >
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={() => runAndClose(onOpenDocs)}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>Documentation (README)</span>
                  </span>
                  <span className="menu-shortcut" aria-hidden="true">
                    ↗
                  </span>
                </button>
                <hr className="menu-sep" />
                <button
                  type="button"
                  className="menu-item"
                  role="menuitem"
                  onClick={openAboutDialog}
                >
                  <span className="menu-item-main">
                    <span className="menu-check" aria-hidden="true" />
                    <span>About Carcará</span>
                  </span>
                </button>
              </div>
            </div>
          </div>
        </div>

        <div className="menubar-right">
          <div
            className="pill"
            title={`MCP StreamableHTTP endpoint: http://${status?.mcp_http_addr || "-"}/mcp`}
          >
            <span className={`dot ${status?.mcp_http_running ? "dot-live" : ""}`} />
            <span>MCP {status?.mcp_http_running ? status.mcp_http_addr : "off"}</span>
          </div>
        </div>
      </div>

      <dialog
        ref={aboutDialogRef}
        className="about-dialog"
        aria-labelledby="about-dialog-title"
        onClick={(e) => {
          if (e.target === aboutDialogRef.current) {
            aboutDialogRef.current?.close();
          }
        }}
      >
        <div className="about-dialog-header">
          <div>
            <h2 id="about-dialog-title" className="about-dialog-title">
              Carcará <span className="about-version">v{appVersion}</span>
            </h2>
            <p className="about-dialog-subtitle">Browser Networking &amp; TLS Parity Analyzer</p>
          </div>
          <button
            type="button"
            className="btn"
            aria-label="Close dialog"
            onClick={() => aboutDialogRef.current?.close()}
          >
            Close
          </button>
        </div>

        <p className="about-dialog-desc">
          Passive MITM observer proxy and TLS / HTTP/2 parity analyzer. Captures raw ClientHello wire
          bytes, HPACK / HTTP/2 frames, PQC key shares, and 1-RTT PSK resumptions against reference
          browser baselines.
        </p>

        <div className="about-section">
          <div className="about-section-label">GitHub Documentation</div>
          <div className="about-docs-row">
            <code className="about-code">{docsURL}</code>
            <button
              type="button"
              className="btn"
              onClick={() => {
                aboutDialogRef.current?.close();
                onOpenDocs();
              }}
            >
              Open README ↗
            </button>
          </div>
        </div>

        <div className="about-section">
          <div className="about-section-label">Shortcuts &amp; Controls</div>
          <div className="about-shortcuts">
            <span>Navigate sessions</span>
            <kbd>↑ / ↓</kbd>
            <span>Adjust font size</span>
            <kbd>Ctrl + / - / 0</kbd>
            <span>Resize column</span>
            <kbd>Drag column edge</kbd>
            <span>Reset column width</span>
            <kbd>Double-click divider</kbd>
          </div>
        </div>

        <div className="about-section">
          <div className="about-section-label">Runtime</div>
          <div className="about-runtime">
            <div>
              <strong>Version:</strong> <code>v{appVersion}</code>
            </div>
            <div>
              <strong>CA Cert:</strong> <code>{status?.ca_cert_path || "-"}</code>
            </div>
            <div>
              <strong>MCP HTTP:</strong>{" "}
              <code>{status?.mcp_http_running ? `http://${status.mcp_http_addr}/mcp` : "disabled"}</code>
            </div>
          </div>
        </div>
      </dialog>
    </>
  );
};
