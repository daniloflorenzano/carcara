# Carcará — Browser Networking & TLS Parity Analyzer

> **Idioma:** [English](README.md) | **Português (Brasil)**

O **Carcará** é uma aplicação desktop e CLI de pesquisa em *Browser Networking* que atua como um **proxy MITM observador** (passivo) e analisador de conformidade de protocolos. Ele intercepta o tráfego de navegadores ou clientes HTTP customizados, extrai os bytes brutos do `ClientHello` TLS e dos frames iniciais HTTP/2 *antes* de qualquer terminação ou modificação, e avalia o quão próximo o cliente se comporta em relação a um navegador de referência (*baseline*), como o Google Chrome.

---

## Sumário

1. [Requisitos e Compilação](#1-requisitos-e-compilação)
2. [Modos de Execução e Flags CLI](#2-modos-de-execução-e-flags-cli)
3. [Conectando um Navegador ou Cliente ao Proxy](#3-conectando-um-navegador-ou-cliente-ao-proxy)
4. [Manual da Interface Desktop (Estilo Wireshark)](#4-manual-da-interface-desktop-estilo-wireshark)
5. [Sintaxe dos Filtros de Exibição (*Display Filters*)](#5-sintaxe-dos-filtros-de-exibição-display-filters)
6. [Motor de Paridade e Perfis *Baseline*](#6-motor-de-paridade-e-perfis-baseline)
7. [Exportação de Relatórios Estáticos](#7-exportação-de-relatórios-estáticos)
8. [Servidor MCP Embarcado (Integração com IA)](#8-servidor-mcp-embarcado-integração-com-ia)
9. [Solução de Problemas](#9-solução-de-problemas)

---

## 1. Requisitos e Compilação

### Binários Pré-compilados (v1.0.0)

Binários prontos para **Linux** (`amd64`, `arm64`), **macOS** (`arm64`, `amd64`) e **Windows** (`amd64`) estão disponíveis na página de releases da versão `v1.0.0`:

* [Releases no GitHub (`daniloflorenzano/carcara`)](https://github.com/daniloflorenzano/carcara/releases)

### Dependências de Build (Linux)

* **Go** 1.23+ (testado com Go 1.26)
* **Node.js** e **npm** (para compilar a interface em `frontend/`)
* Bibliotecas de sistema para a janela desktop Wails v3 (GTK3 / WebKit2GTK):
  * `gtk+-3.0`
  * `webkit2gtk-4.1`
  * `libsoup-3.0`

> O binário final embarca o frontend (`frontend/dist`) e utiliza SQLite Pure Go (`modernc.org/sqlite`), não exigindo `libpcap`, Python ou runtimes externos em tempo de execução.

### Compilando do Zero

```bash
# 1. Compilar o frontend TypeScript + React
cd frontend
npm install
npm run build
cd ..

# 2. Compilar o binário único (utilizando backend GTK3 / WebKit2GTK-4.1)
go build -tags gtk3 -o carcara .
```

### Cross-Compilação (macOS e Windows)

O Carcará suporta compilação pura em Go para macOS (via Wails v3 `purego`) e Windows (via WebView2):

```bash
# macOS (Apple Silicon / Intel)
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -tags purego -o carcara .
GOOS=darwin GOARCH=amd64 CGO_ENABLED=0 go build -tags purego -o carcara .

# Windows (64-bit)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o carcara.exe .
```

### Executando os Testes Automatizados

```bash
go test -tags gtk3 -v -race ./...
```

---

## 2. Modos de Execução e Flags CLI

O binário `./carcara` opera em três modos principais:

| Modo | Comando | Descrição |
| :--- | :--- | :--- |
| **Desktop GUI (padrão)** | `./carcara` | Abre a interface desktop Wails v3 e inicia o servidor MCP HTTP embarcado. |
| **Headless (CLI)** | `./carcara --headless` | Inicia o proxy MITM e o servidor MCP HTTP sem abrir janela gráfica. Imprime o endereço do proxy, caminho da CA e hash SPKI no `stdout`. |
| **MCP Stdio** | `./carcara --mcp` | Executa apenas o servidor MCP sobre `stdin`/`stdout` (JSON-RPC) para integração direta com agentes e IDEs. |

### Flags Disponíveis

| Flag | Padrão | Descrição |
| :--- | :--- | :--- |
| `--listen` | `127.0.0.1:8080` | Endereço `host:porta` onde o proxy HTTP/HTTPS (`CONNECT`) escuta. |
| `--upstream-mode` | `standard` | Modo de conexão *upstream*: `standard`, `utls_mirror` ou `passthrough`. |
| `--upstream-proxy` | `""` | Proxy *upstream* opcional para encadear o tráfego de saída (`http://`, `https://`, `socks5://`, `socks5h://`). |
| `--mcp-http` | `127.0.0.1:8081` | Endereço do servidor MCP Streamable HTTP (`/mcp`). Passe `""` para desativar. |
| `--baselines` | `baselines` | Diretório onde ficam os perfis de referência (`*.json`). |
| `--db` | `~/.config/carcara/carcara.db` | Caminho do banco SQLite (modo WAL) para persistência das sessões. |
| `--ca-dir` | `~/.config/carcara/ca` | Diretório onde a CA raiz (`ca.crt` e `ca.key`) é gerada e armazenada. |
| `--headless` | `false` | Executa proxy + MCP HTTP sem interface gráfica. |
| `--mcp` | `false` | Executa o servidor MCP em modo `stdio`. |
| `--version` | `false` | Exibe a versão do Carcará (`v1.0.0`) e encerra. |

---

## 3. Conectando um Navegador ou Cliente ao Proxy

Na primeira execução, o Carcará gera automaticamente uma Autoridade Certificadora (CA) raiz ECDSA P-256 em `--ca-dir` (`ca.crt` e `ca.key`) e calcula seu **SPKI Hash** (SHA-256 em Base64).

### Opção A — Google Chrome / Chromium (Recomendado, sem instalar CA no sistema)

Você pode iniciar uma instância isolada do Chrome apontando para o proxy e confiando temporariamente na CA local via SPKI hash. Na interface gráfica, clique em **Copy Chrome Proxy Cmd** na barra superior para copiar o comando pronto, ou execute no terminal (substituindo `<SPKI_HASH>` pelo valor exibido no rodapé da UI ou na saída do `--headless`):

```bash
google-chrome-stable \
  --proxy-server=http://127.0.0.1:8080 \
  --ignore-certificate-errors-spki-list=<SPKI_HASH> \
  --user-data-dir=/tmp/chrome-parity-test
```

### Opção B — `curl` ou Clientes HTTP Customizados

Para comparar um cliente de linha de comando ou sua própria biblioteca HTTP contra o baseline de navegador:

```bash
# Usando o certificado da CA local
curl --proxy http://127.0.0.1:8080 \
     --cacert ~/.config/carcara/ca/ca.crt \
     https://www.google.com/

# Ou via variáveis de ambiente
HTTPS_PROXY=http://127.0.0.1:8080 SSL_CERT_FILE=~/.config/carcara/ca/ca.crt ./meu-cliente
```

### Modos de Conexão *Upstream*

* **`standard`**: O Carcará termina o TLS do cliente usando `crypto/tls` e abre uma nova conexão TLS padrão Go para o servidor de destino.
* **`utls_mirror`**: O Carcará espelha o `ClientHello` capturado do cliente na perna *upstream* usando `refraction-networking/utls` (com fallback para `HelloChrome_Auto`). Ideal ao testar sites protegidos por CDN/WAF para evitar bloqueios ou respostas distorcidas.
* **`passthrough`**: Captura e disseca o `ClientHello` bruto na entrada e repassa os bytes TCP sem terminar o TLS. Útil quando você quer inspecionar apenas o handshake TLS sem descriptografar o tráfego HTTP/2.

---

## 4. Manual da Interface Desktop (Estilo Wireshark)

A interface é organizada em **barra superior**, **barra de filtro** e **3 painéis horizontais redimensionáveis** (arraste os divisores entre os painéis para ajustar as alturas).

### Barra Superior (*Toolbar*)

* **Start Capture / Stop Capture**: Inicia ou para o listener do proxy MITM no endereço informado no campo **Proxy** (`127.0.0.1:8080` por padrão). O campo de endereço fica bloqueado enquanto a captura está ativa.
* **Clear**: Apaga todas as sessões armazenadas no SQLite e zera o rastreador de retomada em memória.
* **Upstream**: Alterna ao vivo entre `Standard TLS`, `uTLS Mirror` e `Passthrough`.
* **Up Proxy**: Campo opcional para encadear as conexões de saída através de um proxy *upstream* (`http://`, `https://`, `socks5://` ou `socks5h://`, com suporte a `usuario:senha@host:porta`). Use o botão toggle **On / Off** (ou pressione `Enter` no campo) para ativar ou desativar ao vivo mantendo a URL digitada.
* **Baseline**: Seleciona o perfil de referência alvo (ex.: `Google Chrome 158 (Linux)`) ou `(None — Raw Only)`. Ao trocar o baseline, as sessões armazenadas são reavaliadas automaticamente.
* **Export (`MD` / `JSON` / `HTML`)**: Exporta a sessão selecionada — ou todas as sessões correspondentes ao filtro atual, se nenhuma estiver selecionada.
* **Copy Chrome Proxy Cmd**: Copia para a área de transferência o comando pronto do Chrome com `--proxy-server` e `--ignore-certificate-errors-spki-list`.
* **Indicador MCP**: Mostra o status e o endereço do servidor MCP HTTP embarcado (`MCP 127.0.0.1:8081`).

### Painel 1 — Lista de Conexões / Sessões

Tabela virtualizada de alta performance (paginada sob demanda no SQLite). Suporta navegação via teclado com as setas **`↑`** e **`↓`** após clicar na lista.

Colunas exibidas:
* **No.**: Número sequencial da sessão capturada.
* **Time**: Horário UTC da captura (`HH:MM:SS.mmm`).
* **Delta (RTT)**: Duração do handshake TLS em milissegundos.
* **Source**: IP e porta de origem do cliente.
* **Destination (SNI)**: Hostname SNI extraído do `ClientHello` (ou destino do `CONNECT`).
* **Protocol**: Versão TLS e protocolo ALPN negociado (ex.: `TLS 1.3 / H2`).
* **Parity Score**: Badge colorido de conformidade (`>= 95%` verde, `70–94%` amarelo, `< 70%` vermelho).
* **PQC**: Indica se o cliente anunciou grupo híbrido pós-quântico (ex.: `X25519MLKEM768`) ou `No PQC`.
* **1-RTT PSK**: Indica se a conexão foi um *Full Handshake* (`Full`) ou uma retomada TLS 1.3 via ticket (`1-RTT PSK`).
* **Info**: Resumo do handshake e do primeiro método/caminho HTTP observado (ex.: `ClientHello (1-RTT PSK) → GET /robots.txt`).

### Painel 2 — Árvore de Inspeção e Diff de Paridade

Exibe a dissecção hierárquica expansível da sessão selecionada em quatro ramos principais:

1. **Frame / TCP Metadata**: Endereços, modo upstream, ALPN, overhead de inspeção em microssegundos (`µs`) e histórico acumulado de retomadas (`PSK / total`) para o mesmo SNI.
2. **TLS ClientHello Analysis**: `JA4`, `JA4_r`, versão TLS máxima, status **GREASE**, status **PQC** (`supported_groups` e `key_share`), **1-RTT PSK / 0-RTT**, `ALPS`, `ECH`, lista de *Cipher Suites* e todas as **TLS Extensions** na ordem exata capturada.
   * Campos que divergem do baseline selecionado aparecem destacados em vermelho (`CRITICAL`) ou amarelo (`WARNING`).
   * **Sincronização com o Painel 3**: Clicar em qualquer campo ou extensão seleciona e rola automaticamente para os bytes correspondentes no dump hexadecimal.
3. **HTTP/2 Settings & Headers**: Exibe o *Akamai HTTP/2 Fingerprint*, parâmetros e ordem do frame `SETTINGS`, `WINDOW_UPDATE`, ordem dos pseudo-headers (`:method, :authority, :scheme, :path`), rota inicial e `User-Agent`.
4. **Parity Audit Verdict**: Lista todas as divergências encontradas (`CRITICAL`, `WARNING`, `INFO`) com comparação **Expected vs. Actual**.
* Botão **Save Session as Baseline**: Converte a sessão selecionada diretamente em um novo arquivo `.json` dentro de `baselines/`.

### Painel 3 — Visualizador Bruto (*Raw Wire Viewer*)

* **Hex / ASCII Dump**: Exibe os bytes brutos exatos do `ClientHello` em linhas de 16 bytes (`offset | hex | ASCII`). Ao clicar em qualquer byte no dump, o Carcará identifica e destaca o campo/extensão correspondente.
* **Raw JSON**: Exibe o payload estruturado completo da sessão (útil para inspeção rápida ou cópia).

---

## 5. Sintaxe dos Filtros de Exibição (*Display Filters*)

A barra de filtro valida a sintaxe em tempo real (borda verde quando válida, vermelha quando inválida) e traduz a expressão para consultas SQL parametrizadas no SQLite.

### Operadores Suportados

* Comparação: `==`, `!=`, `<`, `<=`, `>`, `>=`, `contains`
* Lógicos: `&&` (ou `and`), `||` (ou `or`), `!` (ou `not`), parênteses `(...)`
* Busca rápida livre: digitar apenas um termo (ex.: `google.com`) busca em `sni`, `destination`, `ja4`, `protocol` e `info`.

### Campos Disponíveis

| Campo | Aliases | Tipo | Exemplo |
| :--- | :--- | :--- | :--- |
| `sni` | `host` | texto | `sni == "www.google.com"` |
| `destination` | `dst` | texto | `dst contains ":443"` |
| `source` | `src` | texto | `src contains "127.0.0.1"` |
| `protocol` | `proto` | texto | `protocol contains "H2"` |
| `parity.score` | `score` | inteiro | `parity.score < 90` |
| `tls.pqc` | `pqc` | booleano | `tls.pqc == false` |
| `tls.pqc_keyshare` | — | booleano | `tls.pqc_keyshare == true` |
| `tls.psk` | `psk`, `tls.resumed` | booleano | `tls.psk == true` |
| `tls.early_data` | — | booleano | `tls.early_data == true` |
| `tls.grease` | — | booleano | `tls.grease == false` |
| `tls.ja4` | `ja4` | texto | `tls.ja4 contains "t13d"` |
| `http2.akamai` | `akamai` | texto | `http2.akamai contains "15663105"` |
| `http.method` | `method` | texto | `http.method == "POST"` |
| `http.path` | — | texto | `http.path contains "/api"` |
| `http.ua` | `user_agent` | texto | `http.ua contains "Chrome/158"` |
| `alpn` | — | texto | `alpn == "h2"` |
| `upstream` | — | texto | `upstream == "utls_mirror"` |
| `no` / `id` | — | inteiro | `no >= 10` |
| `handshake_ms` | — | decimal | `handshake_ms > 2.0` |

### Exemplos de Filtros Combinados

```text
sni == "www.google.com" && parity.score < 90
tls.pqc == false || tls.grease == false
protocol contains "H2" && !(tls.psk == true)
```

---

## 6. Motor de Paridade e Perfis *Baseline*

O projeto inclui perfis calibrados empiricamente a partir do Google Chrome 158:

* [baselines/chrome_158_linux.json](baselines/chrome_158_linux.json) — Google Chrome 158 (Linux)
* [baselines/chrome_windows_158.json](baselines/chrome_windows_158.json) — Google Chrome 158 (Windows)

### Critérios Avaliados no Score (0 a 100%)

* **Versão TLS**: Verifica se o cliente suporta TLS 1.3 (`0x0304`) quando exigido pelo baseline (`CRITICAL` se inferior).
* **GREASE (RFC 8701)**: Verifica a presença de valores GREASE em cipher suites, extensões, grupos ou versões (`WARNING` se ausente).
* **Criptografia Pós-Quântica (PQC)**: Verifica a presença de grupos híbridos (ex.: `X25519MLKEM768`) em `supported_groups` (`CRITICAL` se ausente) e o envio efetivo da chave pública em `key_share` (`WARNING` se ausente ou fora de ordem).
* **Cipher Suites & Extensões**: Verifica conjunto de cipher suites e extensões modernas (`compress_certificate`, `encrypted_client_hello`, `application_settings`/`application_settings_new`, `psk_key_exchange_modes`, etc.).
  * *Nota*: Navegadores modernos permutam aleatoriamente a ordem das extensões TLS a cada conexão; o motor reporta variação de ordem apenas como `INFO` (sem penalidade) e valida que `pre_shared_key` seja a última extensão conforme a RFC 8446.
* **ALPN, JA4 & Akamai HTTP/2**: Verifica suporte a `h2`, compatibilidade do template `JA4` (aceitando o delta esperado em retomadas 1-RTT PSK) e correspondência de `SETTINGS`, `WINDOW_UPDATE` e ordem dos pseudo-headers `:method,:authority,:scheme,:path`.
* **Retomada 1-RTT PSK**: Se o cliente abre múltiplas conexões para o mesmo SNI sem reutilizar tickets de sessão (`NewSessionTicket`), registra alerta (`WARNING`).

### Adicionando Novos Baselines

Basta colocar novos arquivos `.json` na pasta `baselines/` (ou usar o botão **Save Session as Baseline** na UI / a tool MCP `export_session_as_baseline`). Não é necessário recompilar a aplicação.

---

## 7. Exportação de Relatórios Estáticos

Os relatórios podem ser exportados diretamente pela barra superior (`MD`, `JSON`, `HTML`):

* Se uma sessão estiver selecionada no Painel 1, o relatório detalha essa sessão.
* Se nenhuma sessão estiver selecionada, exporta todas as sessões visíveis no filtro atual (até 500 sessões).
* Além do download na interface, uma cópia é salva automaticamente em `~/.config/carcara/reports/carcara-parity-report-<timestamp>.<ext>`.

---

## 8. Servidor MCP Embarcado (Integração com IA)

O Carcará expõe um servidor **Model Context Protocol (MCP)** para que assistentes de IA inspecionem capturas armazenadas no SQLite.

### Transportes

* **Streamable HTTP / SSE** (ativo por padrão junto com a GUI e no `--headless`):
  `http://127.0.0.1:8081/mcp`
* **Stdio** (para clientes MCP locais como IDEs e CLIs):
  ```json
  {
    "mcpServers": {
      "carcara": {
        "command": "/caminho/para/carcara",
        "args": ["--mcp", "--baselines", "/caminho/para/baselines"]
      }
    }
  }
  ```

### Tools MCP Disponíveis

* `list_sessions(limit, host_filter, max_parity_score)` — Lista sessões capturadas com resumo de paridade.
* `get_session_parity_diff(session_id, baseline_name)` — Retorna comparação campo a campo contra o baseline informado.
* `inspect_raw_handshake(session_id)` — Retorna o `ClientHello` decodificado (extensões, GREASE, PQC, `key_share`, frames H2) e o hex bruto.
* `analyze_host_resumption(sni)` — Analisa todas as conexões históricas de um domínio para verificar suporte real a 1-RTT PSK, 0-RTT e latência média.
* `list_baselines()` — Lista os perfis carregados de `baselines/`.
* `export_session_as_baseline(session_id, baseline_name, display_name)` — Converte uma captura limpa em arquivo JSON normalizado dentro de `baselines/`.

### Resources MCP Disponíveis

* `parity://sessions/latest/report` (`text/markdown`) — Relatório Markdown da última sessão capturada.
* `parity://baselines/{name}` (`application/json`) — Esquema JSON completo de um baseline específico.

---

## 9. Solução de Problemas

* **Erro de build `Package webkitgtk-6.0 was not found`**:
  Compile explicitamente com a tag `-tags gtk3`: `go build -tags gtk3 -o carcara .`.
* **Navegador exibe erro de certificado ao acessar HTTPS**:
  Certifique-se de que o Chrome foi iniciado com `--ignore-certificate-errors-spki-list=<SPKI_HASH>` (use o botão **Copy Chrome Proxy Cmd**) ou que o cliente confia no arquivo `ca.crt` em `~/.config/carcara/ca/ca.crt`.
* **Porta `8080` ou `8081` já em uso**:
  Altere as portas via barra superior (campo **Proxy**) ou pelas flags `--listen 127.0.0.1:9080 --mcp-http 127.0.0.1:9081`.
* **Nenhum frame HTTP/2 aparece no Painel 2**:
  Verifique se o modo *upstream* não está em `passthrough` (que não descriptografa a camada HTTP) ou se o cliente negociou apenas `http/1.1` no ALPN.
