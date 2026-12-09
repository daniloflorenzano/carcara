# Carcará — Browser Networking & TLS Parity Analyzer

> **Language:** **English** | [Português (Brasil)](README.pt-BR.md)

**Carcará** is a desktop and CLI research tool for *Browser Networking* that acts as a **passive MITM observer proxy** and protocol parity analyzer. It intercepts traffic from browsers or custom HTTP clients, extracts raw TLS `ClientHello` wire bytes and initial HTTP/2 frames *before* any termination or modification, and evaluates how closely the client behaves compared to a reference browser (*baseline*) such as Google Chrome.

---

## Table of Contents

1. [Requirements and Building](#1-requirements-and-building)
2. [Execution Modes and CLI Flags](#2-execution-modes-and-cli-flags)
3. [Connecting a Browser or Client to the Proxy](#3-connecting-a-browser-or-client-to-the-proxy)
4. [Desktop UI Manual (Wireshark-Style)](#4-desktop-ui-manual-wireshark-style)
5. [Display Filter Syntax](#5-display-filter-syntax)
6. [Parity Engine and Baseline Profiles](#6-parity-engine-and-baseline-profiles)
7. [Static Report Export](#7-static-report-export)
8. [Embedded MCP Server (AI Integration)](#8-embedded-mcp-server-ai-integration)
9. [Troubleshooting](#9-troubleshooting)

---

## 1. Requirements and Building

### Prebuilt Binaries (v1.0.0)

Prebuilt binaries for **Linux** (`amd64`, `arm64`), **macOS** (`arm64`, `amd64`), and **Windows** (`amd64`) are available on the `v1.0.0` releases page:

* [GitHub Releases (`daniloflorenzano/carcara`)](https://github.com/daniloflorenzano/carcara/releases)

### Build Dependencies (Linux)

* **Go** 1.23+ (tested with Go 1.26)
* **Node.js** and **npm** (to build the UI in `frontend/`)
* System libraries for the Wails v3 desktop window (GTK3 / WebKit2GTK):
  * `gtk+-3.0`
  * `webkit2gtk-4.1`
  * `libsoup-3.0`

> The final binary embeds the frontend (`frontend/dist`) and uses pure-Go SQLite (`modernc.org/sqlite`), requiring no `libpcap`, Python, or external runtimes at runtime.

### Building from Source

```bash
# 1. Build the TypeScript + React frontend
cd frontend
npm install
npm run build
cd ..

# 2. Build the single binary (using the GTK3 / WebKit2GTK-4.1 backend)
go build -tags gtk3 -o carcara .
```

### Cross-Compilation (macOS and Windows)

Carcará supports pure-Go cross-compilation for macOS (via Wails v3 `purego`) and Windows (via WebView2):

```bash
# macOS (Apple Silicon / Intel)
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -tags purego -o carcara .
GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -tags purego -o carcara .

# Windows (64-bit)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o carcara.exe .
```

### Running Automated Tests

```bash
go test -tags gtk3 -v -race ./...
```

---

## 2. Execution Modes and CLI Flags

The `./carcara` binary operates in three main modes:

| Mode | Command | Description |
| :--- | :--- | :--- |
| **Desktop GUI (default)** | `./carcara` | Launches the Wails v3 desktop interface and starts the embedded HTTP MCP server. |
| **Headless (CLI)** | `./carcara --headless` | Starts the MITM proxy and HTTP MCP server without opening a GUI window. Prints the proxy address, CA path, and SPKI hash to `stdout`. |
| **MCP Stdio** | `./carcara --mcp` | Runs only the MCP server over `stdin`/`stdout` (JSON-RPC) for direct integration with AI agents and IDEs. |

### Available Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--listen` | `127.0.0.1:8080` | `host:port` address where the HTTP/HTTPS (`CONNECT`) proxy listens. |
| `--upstream-mode` | `standard` | Upstream connection mode: `standard`, `utls_mirror`, or `passthrough`. |
| `--upstream-proxy` | `""` | Optional upstream proxy to chain outbound traffic (`http://`, `https://`, `socks5://`, `socks5h://`). |
| `--mcp-http` | `127.0.0.1:8081` | Address of the embedded Streamable HTTP MCP server (`/mcp`). Pass `""` to disable. |
| `--baselines` | `baselines` | Directory containing reference baseline profiles (`*.json`). |
| `--db` | `~/.config/carcara/carcara.db` | Path to the SQLite database (WAL mode) for session persistence. |
| `--ca-dir` | `~/.config/carcara/ca` | Directory where the root CA (`ca.crt` and `ca.key`) is generated and stored. |
| `--headless` | `false` | Runs proxy + MCP HTTP without a graphical window. |
| `--mcp` | `false` | Runs the MCP server in `stdio` mode. |
| `--version` | `false` | Prints the Carcará version (`v1.0.0`) and exits. |

---

## 3. Connecting a Browser or Client to the Proxy

On first run, Carcará automatically generates an ECDSA P-256 root Certificate Authority (CA) in `--ca-dir` (`ca.crt` and `ca.key`) and computes its Base64 SHA-256 **SPKI Hash**.

### Option A — Google Chrome / Chromium (Recommended, no system CA install required)

You can launch an isolated Chrome instance pointing to the proxy and temporarily trusting the local CA via SPKI hash. In the desktop UI, click **Copy Chrome Cmd** in the toolbar (or **Export → Copy Chrome Proxy Command** in the menu bar) to copy the ready-to-run command, or run it in your terminal (replacing `<SPKI_HASH>` with the value shown in the UI footer or `--headless` output):

```bash
google-chrome-stable \
  --proxy-server=http://127.0.0.1:8080 \
  --ignore-certificate-errors-spki-list=<SPKI_HASH> \
  --user-data-dir=/tmp/chrome-parity-test
```

### Option B — `curl` or Custom HTTP Clients

To compare a command-line client or your own HTTP library against a browser baseline:

```bash
# Using the local CA certificate
curl --proxy http://127.0.0.1:8080 \
     --cacert ~/.config/carcara/ca/ca.crt \
     https://www.google.com/

# Or via environment variables
HTTPS_PROXY=http://127.0.0.1:8080 SSL_CERT_FILE=~/.config/carcara/ca/ca.crt ./my-client
```

### Upstream Connection Modes

* **`standard`**: Carcará terminates client TLS using `crypto/tls` and opens a fresh standard Go TLS connection to the target server.
* **`utls_mirror`**: Carcará mirrors the captured client `ClientHello` on the upstream leg using `refraction-networking/utls` (falling back to `HelloChrome_Auto`). Ideal when testing CDN/WAF-protected sites to avoid blocks or altered responses.
* **`passthrough`**: Captures and dissects the raw incoming `ClientHello` and forwards raw TCP bytes without terminating TLS. Useful when you only want to inspect the TLS handshake without decrypting HTTP/2 traffic.

---

## 4. Desktop UI Manual (Wireshark-Style)

The interface is organized into a **top menu bar & toolbar**, a **display filter bar**, and **3 resizable horizontal panes** (drag the splitters between panes to adjust heights).

### Toolbar

* **Start Capture / Stop Capture**: Starts or stops the MITM proxy listener on the address entered in **Proxy** (`127.0.0.1:8080` by default). The address input is locked while capture is active.
* **Clear**: Deletes all sessions stored in SQLite and resets the in-memory resumption tracker.
* **Upstream**: Live-switches between `Standard TLS`, `uTLS Mirror`, and `Passthrough`.
* **Up Proxy**: Optional field to chain outbound connections through an upstream proxy (`http://`, `https://`, `socks5://`, or `socks5h://`, supporting `user:pass@host:port`). Use the **On / Off** toggle button (or press `Enter` in the field) to enable or disable it live while preserving the entered URL.
* **Baseline**: Selects the target reference profile (e.g., `Google Chrome 158 (Linux)`) or `(None — Raw Only)`. Switching baselines automatically re-evaluates stored sessions.
* **Export (`MD` / `JSON` / `HTML`)**: Exports the selected session — or all sessions matching the current filter if none is selected.
* **Copy Chrome Cmd**: Copies the ready-to-run Chrome command with `--proxy-server` and `--ignore-certificate-errors-spki-list` to the clipboard.
* **MCP Indicator**: Shows the status and address of the embedded HTTP MCP server (`MCP 127.0.0.1:8081`).

### Pane 1 — Session / Connection List

High-performance virtualized table (on-demand SQLite pagination). Supports keyboard navigation with **`↑`** and **`↓`** arrow keys after clicking the list, as well as resizable columns.

Displayed columns:
* **No.**: Sequential captured session number.
* **Time**: Capture UTC timestamp (`HH:MM:SS.mmm`).
* **Delta (RTT)**: TLS handshake duration in milliseconds.
* **Source**: Client source IP and port.
* **Destination (SNI)**: SNI hostname extracted from `ClientHello` (or `CONNECT` target).
* **Protocol**: TLS version and negotiated ALPN protocol (e.g., `TLS 1.3 / H2`).
* **Parity Score**: Color-coded conformance badge (`>= 95%` green, `70–94%` yellow, `< 70%` red).
* **PQC**: Indicates whether the client advertised a post-quantum hybrid group (e.g., `X25519MLKEM768`) or `No PQC`.
* **1-RTT PSK**: Indicates whether the connection was a *Full Handshake* (`Full`) or a TLS 1.3 ticket resumption (`1-RTT PSK`).
* **Info**: Summary of the handshake and first observed HTTP method/path (e.g., `ClientHello (1-RTT PSK) → GET /robots.txt`).

### Pane 2 — Inspection Tree & Parity Diff

Displays an expandable hierarchical dissection of the selected session across four main branches:

1. **Frame / TCP Metadata**: Addresses, upstream mode, ALPN, inspection overhead in microseconds (`µs`), and accumulated resumption history (`PSK / total`) for the same SNI.
2. **TLS ClientHello Analysis**: `JA4`, `JA4_r`, maximum TLS version, **GREASE** status, **PQC** status (`supported_groups` and `key_share`), **1-RTT PSK / 0-RTT**, `ALPS`, `ECH`, *Cipher Suites* list, and all **TLS Extensions** in exact captured wire order.
   * Fields diverging from the active baseline are highlighted in red (`CRITICAL`) or yellow (`WARNING`).
   * **Sync with Pane 3**: Clicking any field or extension automatically selects and scrolls to the corresponding bytes in the hex dump.
3. **HTTP/2 Settings & Headers**: Displays the *Akamai HTTP/2 Fingerprint*, `SETTINGS` frame parameters and order, `WINDOW_UPDATE`, `HEADERS` priority and coalescing, pseudo-header order (`:method, :authority, :scheme, :path`), wire-order headers with HPACK encoding details, initial route, and `User-Agent`.
4. **Parity Audit Verdict**: Lists all detected divergences (`CRITICAL`, `WARNING`, `INFO`) with **Expected vs. Actual** comparison.
* **Save Session as Baseline** button: Converts the selected session directly into a new `.json` file inside `baselines/`.

### Pane 3 — Raw Wire Viewer

* **Hex / ASCII Dump**: Shows the exact raw bytes of `ClientHello` in 16-byte rows (`offset | hex | ASCII`). Clicking any byte in the dump highlights the corresponding field/extension.
* **Raw JSON**: Displays the complete structured session payload for quick inspection or copying.

---

## 5. Display Filter Syntax

The filter bar validates syntax in real time (green border when valid, red when invalid) and compiles expressions into parameterized SQLite queries.

### Supported Operators

* Comparison: `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`
* Logical: `&&` (or `and`), `||` (or `or`), `!` (or `not`), parentheses `(...)`
* Free-text quick search: typing a bare term (e.g., `google.com`) searches across `sni`, `destination`, `ja4`, `protocol`, and `info`.

### Available Fields

| Field | Aliases | Type | Example |
| :--- | :--- | :--- | :--- |
| `sni` | `host` | string | `sni == "www.google.com"` |
| `destination` | `dst` | string | `dst contains ":443"` |
| `source` | `src` | string | `src contains "127.0.0.1"` |
| `protocol` | `proto` | string | `protocol contains "H2"` |
| `parity.score` | `score` | integer | `parity.score < 90` |
| `tls.pqc` | `pqc` | boolean | `tls.pqc == false` |
| `tls.pqc_keyshare` | — | boolean | `tls.pqc_keyshare == true` |
| `tls.psk` | `psk`, `tls.resumed` | boolean | `tls.psk == true` |
| `tls.early_data` | — | boolean | `tls.early_data == true` |
| `tls.grease` | — | boolean | `tls.grease == false` |
| `tls.ja4` | `ja4` | string | `tls.ja4 contains "t13d"` |
| `http2.akamai` | `akamai` | string | `http2.akamai contains "15663105"` |
| `http.method` | `method` | string | `http.method == "POST"` |
| `http.path` | — | string | `http.path contains "/api"` |
| `http.ua` | `user_agent` | string | `http.ua contains "Chrome/158"` |
| `alpn` | — | string | `alpn == "h2"` |
| `upstream` | — | string | `upstream == "utls_mirror"` |
| `no` / `id` | — | integer | `no >= 10` |
| `handshake_ms` | — | float | `handshake_ms > 2.0` |

### Combined Filter Examples

```text
sni == "www.google.com" && parity.score < 90
tls.pqc == false || tls.grease == false
protocol contains "H2" && !(tls.psk == true)
```

---

## 6. Parity Engine and Baseline Profiles

The repository includes empirically calibrated Google Chrome 158 profiles:

* [baselines/chrome_158_linux.json](baselines/chrome_158_linux.json) — Google Chrome 158 (Linux)
* [baselines/chrome_windows_158.json](baselines/chrome_windows_158.json) — Google Chrome 158 (Windows)

### Score Criteria (0 to 100%)

* **TLS Version**: Checks whether the client supports TLS 1.3 (`0x0304`) when required by the baseline (`CRITICAL` if lower).
* **GREASE (RFC 8701)**: Verifies GREASE values in cipher suites, extensions, groups, or supported versions (`WARNING` if missing).
* **Post-Quantum Cryptography (PQC)**: Verifies hybrid groups (e.g., `X25519MLKEM768`) in `supported_groups` (`CRITICAL` if missing) and actual public key share transmission in `key_share` (`WARNING` if missing or out of order).
* **Cipher Suites & Extensions**: Checks cipher suite set and modern TLS extensions (`compress_certificate`, `encrypted_client_hello`, `application_settings`/`application_settings_new`, `psk_key_exchange_modes`, etc.).
  * *Note*: Modern browsers randomize TLS extension order per connection; the engine reports extension order differences as `INFO` only (no score penalty) while enforcing that `pre_shared_key` remains the last extension per RFC 8446.
* **ALPN, JA4 & Akamai HTTP/2**: Checks `h2` support, `JA4` template compatibility (allowing the expected delta on 1-RTT PSK resumptions), and `SETTINGS`, `WINDOW_UPDATE`, and `:method,:authority,:scheme,:path` pseudo-header ordering.
* **1-RTT PSK Resumption**: If a client opens multiple connections to the same SNI without reusing session tickets (`NewSessionTicket`), logs a `WARNING`.

### Adding New Baselines

Place additional `.json` files in `baselines/` (or use **Save Session as Baseline** in the UI / the `export_session_as_baseline` MCP tool). No recompilation is required.

---

## 7. Static Report Export

Reports can be exported directly from the menu bar or toolbar (`MD`, `JSON`, `HTML`):

* If a session is selected in Pane 1, the report covers that session.
* If no session is selected, all sessions matching the current filter (up to 500) are exported.
* In addition to the browser download, a copy is automatically saved to `~/.config/carcara/reports/carcara-parity-report-<timestamp>.<ext>`.

---

## 8. Embedded MCP Server (AI Integration)

Carcará exposes a **Model Context Protocol (MCP)** server so AI assistants can inspect captures stored in SQLite.

### Transports

* **Streamable HTTP / SSE** (enabled by default alongside the GUI and in `--headless` mode):
  `http://127.0.0.1:8081/mcp`
* **Stdio** (for local MCP clients such as IDEs and CLIs):
  ```json
  {
    "mcpServers": {
      "carcara": {
        "command": "/path/to/carcara",
        "args": ["--mcp", "--baselines", "/path/to/baselines"]
      }
    }
  }
  ```

### Available MCP Tools

* `list_sessions(limit, host_filter, max_parity_score)` — Lists captured sessions with parity score summaries.
* `get_session_parity_diff(session_id, baseline_name)` — Returns a field-by-field comparison against the specified baseline.
* `inspect_raw_handshake(session_id)` — Returns the decoded `ClientHello` (extensions, GREASE, PQC, `key_share`, H2 frames) and raw hex bytes.
* `analyze_host_resumption(sni)` — Analyzes all historical connections for a domain to verify 1-RTT PSK, 0-RTT support, and average handshake latency.
* `list_baselines()` — Lists profiles loaded from `baselines/`.
* `export_session_as_baseline(session_id, baseline_name, display_name)` — Converts a clean capture into a normalized baseline JSON file in `baselines/`.

### Available MCP Resources

* `parity://sessions/latest/report` (`text/markdown`) — Markdown parity report for the latest captured session.
* `parity://baselines/{name}` (`application/json`) — Full JSON schema of a specific baseline profile.

---

## 9. Troubleshooting

* **Build error `Package webkitgtk-6.0 was not found`**:
  Build explicitly with the `-tags gtk3` flag: `go build -tags gtk3 -o carcara .`.
* **Browser shows a certificate error over HTTPS**:
  Ensure Chrome was launched with `--ignore-certificate-errors-spki-list=<SPKI_HASH>` (use **Copy Chrome Cmd**) or that the client trusts `ca.crt` in `~/.config/carcara/ca/ca.crt`.
* **Port `8080` or `8081` already in use**:
  Change ports via the toolbar **Proxy** field or via `--listen 127.0.0.1:9080 --mcp-http 127.0.0.1:9081`.
* **No HTTP/2 frames appear in Pane 2**:
  Check that upstream mode is not set to `passthrough` (which does not decrypt the HTTP layer) and that the client negotiated `h2` via ALPN instead of `http/1.1` only.
