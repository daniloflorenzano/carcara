import type {
  AppStatus,
  BaselineSummary,
  ExportResult,
  FilterValidation,
  SessionDetail,
  SessionPage,
  ThemePalette
} from "./types";

interface WailsRuntimeModule {
  Call: {
    ByName: <T = unknown>(methodName: string, ...args: unknown[]) => Promise<T>;
  };
  Events?: {
    On: (eventName: string, callback: (ev?: { data?: unknown }) => void) => () => void;
  };
}

let wailsPromise: Promise<WailsRuntimeModule | null> | null = null;

async function getWailsRuntime(): Promise<WailsRuntimeModule | null> {
  if (!wailsPromise) {
    wailsPromise = (async () => {
      try {
        // Wails v3 serves /wails/runtime.js from its embedded asset server.
        const runtimePath = "/wails/runtime.js";
        const mod = (await import(/* @vite-ignore */ runtimePath)) as WailsRuntimeModule;
        if (mod && mod.Call && typeof mod.Call.ByName === "function") {
          return mod;
        }
      } catch {
        // Fallback to HTTP /api/<Method> middleware when previewing outside Wails.
      }
      return null;
    })();
  }
  return wailsPromise;
}

async function callBackend<T>(method: string, ...args: unknown[]): Promise<T> {
  const rt = await getWailsRuntime();
  if (rt) {
    try {
      return await rt.Call.ByName<T>(`main.App.${method}`, ...args);
    } catch {
      // Fallback to /api/ bridge if Wails binding FQN differs or during dev mode
    }
  }
  const resp = await fetch(`/api/${method}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(args)
  });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data?.error || `Request ${method} failed`);
  }
  return data as T;
}

export async function subscribeSessionCaptured(cb: () => void): Promise<() => void> {
  const rt = await getWailsRuntime();
  if (rt?.Events?.On) {
    return rt.Events.On("session:captured", () => cb());
  }
  const timer = window.setInterval(cb, 1500);
  return () => window.clearInterval(timer);
}

export async function subscribeThemeChanged(cb: (palette?: ThemePalette) => void): Promise<() => void> {
  const rt = await getWailsRuntime();
  if (rt?.Events?.On) {
    return rt.Events.On("theme:changed", (ev) => {
      const raw = ev && typeof ev === "object" && "data" in ev ? ev.data : ev;
      const payload = Array.isArray(raw) ? raw[0] : raw;
      if (payload && typeof payload === "object") {
        cb(payload as ThemePalette);
      } else {
        cb(undefined);
      }
    });
  }
  return () => {};
}

export const api = {
  getStatus: () => callBackend<AppStatus>("GetStatus"),
  getTheme: () => callBackend<ThemePalette>("GetTheme"),
  startCapture: (listenAddr: string, upstreamMode: string) =>
    callBackend<AppStatus>("StartCapture", listenAddr, upstreamMode),
  stopCapture: () => callBackend<AppStatus>("StopCapture"),
  setUpstreamMode: (mode: string) => callBackend<AppStatus>("SetUpstreamMode", mode),
  setUpstreamProxy: (proxyURL: string) => callBackend<AppStatus>("SetUpstreamProxy", proxyURL),
  clearSessions: () => callBackend<void>("ClearSessions"),
  listBaselines: () => callBackend<BaselineSummary[]>("ListBaselines"),
  setActiveBaseline: (name: string) => callBackend<BaselineSummary>("SetActiveBaseline", name),
  validateFilter: (expr: string) => callBackend<FilterValidation>("ValidateFilter", expr),
  getSessions: (offset: number, limit: number, filterExpr: string, baselineName: string) =>
    callBackend<SessionPage>("GetSessions", offset, limit, filterExpr, baselineName),
  getSessionDetail: (id: number, baselineName: string) =>
    callBackend<SessionDetail>("GetSessionDetail", id, baselineName),
  exportReport: (sessionID: number, filterExpr: string, baselineName: string, format: string) =>
    callBackend<ExportResult>("ExportReport", sessionID, filterExpr, baselineName, format),
  exportSessionAsBaseline: (sessionID: number, name: string, displayName: string) =>
    callBackend<unknown>("ExportSessionAsBaseline", sessionID, name, displayName),
  openExternalURL: (url: string) => callBackend<void>("OpenExternalURL", url)
};
