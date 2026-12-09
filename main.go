package main

import (
	"context"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	mcpserver "github.com/daniloflorenzano/carcara/internal/mcp"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/proxy"
	"github.com/daniloflorenzano/carcara/internal/storage"
	"github.com/daniloflorenzano/carcara/internal/theme"
	"github.com/daniloflorenzano/carcara/internal/version"
)

//go:embed all:frontend/dist
var embeddedAssets embed.FS

func main() {
	var (
		flagMCP          = flag.Bool("mcp", false, "Run embedded MCP server over stdio")
		flagHeadless     = flag.Bool("headless", false, "Run MITM proxy + HTTP MCP server without desktop GUI")
		flagListen        = flag.String("listen", "127.0.0.1:8080", "Proxy listen address")
		flagMCPHTTP       = flag.String("mcp-http", "127.0.0.1:8081", "Embedded MCP Streamable HTTP listen address (empty to disable)")
		flagDB            = flag.String("db", defaultDataPath("carcara.db"), "SQLite database path")
		flagBaselines     = flag.String("baselines", "baselines", "Directory containing baseline JSON profiles")
		flagCADir         = flag.String("ca-dir", defaultDataPath("ca"), "Directory for Carcara MITM Root CA")
		flagUpstreamMode  = flag.String("upstream-mode", "standard", "Upstream mode: standard, utls_mirror, passthrough")
		flagUpstreamProxy = flag.String("upstream-proxy", "", "Optional upstream proxy URL (http://, https://, socks5://, socks5h://)")
		flagVersion       = flag.Bool("version", false, "Print Carcará version and exit")
	)
	flag.Parse()

	if *flagVersion {
		fmt.Printf("Carcará %s\n", version.String())
		return
	}

	mode, err := proxy.ParseUpstreamMode(*flagUpstreamMode)
	if err != nil {
		log.Fatalf("invalid upstream mode: %v", err)
	}
	parsedUpstreamProxy, err := proxy.ParseUpstreamProxy(*flagUpstreamProxy)
	if err != nil {
		log.Fatalf("invalid upstream proxy: %v", err)
	}
	upstreamProxyStr := ""
	if parsedUpstreamProxy != nil {
		upstreamProxyStr = parsedUpstreamProxy.String()
	}

	store, err := storage.OpenStore(*flagDB)
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()

	baselines, err := parity.LoadBaselines(*flagBaselines)
	if err == nil && len(baselines) > 0 {
		_ = store.SetActiveBaseline(baselines[0])
	}

	mcpSrv := mcpserver.New(mcpserver.Options{
		Store:        store,
		BaselinesDir: *flagBaselines,
	})

	if *flagMCP {
		if err := mcpSrv.ServeStdio(); err != nil {
			log.Fatalf("mcp stdio error: %v", err)
		}
		return
	}

	ca, err := proxy.NewCAManager(*flagCADir)
	if err != nil {
		log.Fatalf("init CA: %v", err)
	}

	tracker := inspector.NewRTTTracker()
	var appSvc *App

	proxySrv, err := proxy.NewServer(proxy.ServerOptions{
		ListenAddr:    *flagListen,
		UpstreamMode:  mode,
		UpstreamProxy: upstreamProxyStr,
		CA:            ca,
		Tracker:       tracker,
		OnSession: func(sess proxy.CapturedSession) {
			store.EnqueueSession(sess)
			if appSvc != nil {
				appSvc.NotifySessionUpdated()
			}
		},
		OnH2Update: func(u proxy.H2Update) {
			store.EnqueueH2Update(u)
			if appSvc != nil {
				appSvc.NotifySessionUpdated()
			}
		},
		OnError: func(err error) {
			log.Printf("[proxy] %v", err)
		},
	})
	if err != nil {
		log.Fatalf("init proxy: %v", err)
	}
	if maxSeq, err := store.MaxSessionNumber(); err == nil && maxSeq > 0 {
		proxySrv.SetSessionSeq(maxSeq)
	}

	appSvc = NewApp(store, ca, tracker, proxySrv, mcpSrv, *flagBaselines, *flagCADir, *flagListen, mode, upstreamProxyStr, *flagMCPHTTP)

	if *flagHeadless {
		if err := proxySrv.Start(); err != nil {
			log.Fatalf("start proxy: %v", err)
		}
		defer func() { _ = proxySrv.Stop() }()

		fmt.Printf("CARCARA_PROXY_ADDR=%s\n", proxySrv.Addr())
		fmt.Printf("CARCARA_CA_CERT=%s\n", ca.CertPath())
		fmt.Printf("CARCARA_CA_SPKI=%s\n", ca.SPKIHash())

		var ctrlSrv *http.Server
		if *flagMCPHTTP != "" {
			mux := http.NewServeMux()
			mux.Handle("/mcp", mcpSrv.StreamableHandler())
			mux.HandleFunc("/control/close-idle", func(w http.ResponseWriter, r *http.Request) {
				proxySrv.CloseActiveClientConns()
				_ = store.Flush(r.Context())
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok\n"))
			})
			mux.HandleFunc("/control/flush", func(w http.ResponseWriter, r *http.Request) {
				_ = store.Flush(r.Context())
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("ok\n"))
			})
			ctrlSrv = &http.Server{
				Addr:    *flagMCPHTTP,
				Handler: mux,
			}
			go func() {
				if err := ctrlSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
					log.Printf("[mcp-http] %v", err)
				}
			}()
			fmt.Printf("CARCARA_MCP_HTTP=http://%s/mcp\n", *flagMCPHTTP)
		}

		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if ctrlSrv != nil {
			_ = ctrlSrv.Shutdown(ctx)
		}
		_ = store.Flush(ctx)
		return
	}

	// Desktop GUI Mode (Wails v3)
	if *flagMCPHTTP != "" {
		if err := mcpSrv.StartHTTP(*flagMCPHTTP); err != nil {
			log.Printf("warning: start embedded MCP HTTP server on %s: %v", *flagMCPHTTP, err)
		}
	}

	distFS, err := fs.Sub(embeddedAssets, "frontend/dist")
	if err != nil {
		log.Fatalf("embedded frontend dist missing: %v", err)
	}

	var themeWatcher *theme.Watcher

	wailsApp := application.New(application.Options{
		Name:        "Carcará",
		Description: "Browser Networking & TLS Parity Analyzer (v" + version.Version + ")",
		Flags: map[string]any{
			"version": version.Version,
		},
		Services: []application.Service{
			application.NewService(appSvc),
		},
		Assets: application.AssetOptions{
			Handler:    application.BundledAssetFileServer(distFS),
			Middleware: appSvc.APIMiddleware,
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
		OnShutdown: func() {
			if themeWatcher != nil {
				themeWatcher.Close()
			}
			_, _ = appSvc.StopCapture()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = mcpSrv.ShutdownHTTP(ctx)
			_ = store.Flush(ctx)
		},
	})

	appSvc.BindWailsApp(wailsApp)
	if w, wErr := theme.StartWatcher(theme.OmarchyStateDir(), appSvc.EmitThemeChanged); wErr == nil {
		themeWatcher = w
	}

	wailsApp.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:           "Carcará — Browser Networking & TLS Parity Analyzer",
		Width:           1440,
		Height:          900,
		URL:             "/",
		DevToolsEnabled: true,
	})

	if err := wailsApp.Run(); err != nil {
		log.Fatalf("wails run error: %v", err)
	}
}

func defaultDataPath(rel string) string {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return filepath.Join(".", ".carcara", rel)
	}
	return filepath.Join(cfgDir, "carcara", rel)
}
