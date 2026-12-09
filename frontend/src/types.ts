export interface AppStatus {
  version?: string;
  proxy_running: boolean;
  listen_addr: string;
  upstream_mode: string;
  upstream_proxy: string;
  ca_dir: string;
  ca_cert_path: string;
  ca_spki_hash: string;
  mcp_http_addr: string;
  mcp_http_running: boolean;
  active_baseline: string;
  total_sessions: number;
  chrome_launch_cmd: string;
  docs_url: string;
}

export type ThemePreference = "system" | "light" | "dark";

export interface BaselineSummary {
  name: string;
  display_name: string;
  captured_at: string;
  browser_version?: string;
  ja4_template: string;
  akamai_h2_fingerprint: string;
  pqc_required: boolean;
  supports_1rtt_psk: boolean;
}

export interface FilterValidation {
  valid: boolean;
  error?: string;
}

export interface SessionSummary {
  id: number;
  session_number: number;
  captured_at: string;
  source_addr: string;
  destination: string;
  sni: string;
  protocol: string;
  upstream_mode: string;
  handshake_ms: number;
  inspect_overhead_us: number;
  ja4: string;
  akamai_h2_fingerprint: string;
  pqc_supported: boolean;
  pqc_key_share_sent: boolean;
  pqc_primary_group: string;
  psk_resumed: boolean;
  early_data: boolean;
  grease_present: boolean;
  alpn: string;
  method: string;
  path: string;
  user_agent: string;
  info: string;
  parity_score: number;
  parity_baseline: string;
}

export interface SessionPage {
  items: SessionSummary[];
  total_count: number;
  offset: number;
  limit: number;
}

export interface FieldSpan {
  path: string;
  label: string;
  offset: number;
  length: number;
}

export interface CipherSuiteInfo {
  id: number;
  hex: string;
  name: string;
  is_grease: boolean;
}

export interface ExtensionInfo {
  id: number;
  hex: string;
  name: string;
  is_grease: boolean;
  data_length: number;
  span_offset: number;
  span_length: number;
  summary?: string;
}

export interface NamedGroupInfo {
  id: number;
  hex: string;
  name: string;
  is_grease: boolean;
  is_pqc: boolean;
  key_length?: number;
}

export interface SignatureAlgInfo {
  id: number;
  hex: string;
  name: string;
  is_grease: boolean;
}

export interface PQCInfo {
  supported: boolean;
  key_share_sent: boolean;
  primary_group?: string;
  supported_groups: string[];
  key_share_groups: string[];
}

export interface ClientHelloInfo {
  raw_length: number;
  record_version: number;
  record_version_hex: string;
  client_version: number;
  client_version_hex: string;
  max_version: number;
  max_version_hex: string;
  max_version_name: string;
  session_id_length: number;
  sni: string;
  sni_type: string;
  cipher_suites: CipherSuiteInfo[];
  compression_methods: number[];
  extensions: ExtensionInfo[];
  supported_groups: NamedGroupInfo[];
  key_share_groups: NamedGroupInfo[];
  signature_algorithms: SignatureAlgInfo[];
  supported_versions: number[];
  supported_versions_hex: string[];
  alpn: string[];
  cert_compression_algs: string[];
  psk_key_exchange_modes: number[];
  psk_present: boolean;
  psk_identities_count: number;
  early_data_present: boolean;
  session_ticket_present: boolean;
  session_ticket_len: number;
  alps_present: boolean;
  alps_codepoint?: string;
  ech_present: boolean;
  grease_present: boolean;
  grease_count: number;
  pqc: PQCInfo;
  spans: FieldSpan[];
  fragmented_record_count: number;
}

export interface H2Setting {
  id: number;
  name: string;
  value: number;
}

export interface HeaderPair {
  name: string;
  value: string;
  hpack_repr?: string;
  hpack_index?: number;
  hpack_table?: string;
  name_huffman?: boolean;
  value_huffman?: boolean;
  wire_byte_len?: number;
}

export interface H2HeaderPriority {
  stream_id: number;
  exclusive: boolean;
  depends_on: number;
  weight: number;
}

export interface H2FrameEvent {
  type: string;
  type_id?: number;
  flags?: number;
  stream_id?: number;
  length: number;
  read_index: number;
  end_read_index?: number;
}

export interface H2ReadChunk {
  index: number;
  byte_len: number;
  frames?: string[];
}

export interface H2InitialInfo {
  preface_seen: boolean;
  settings: H2Setting[];
  window_update_increment: number;
  priorities?: string[];
  headers_stream_id?: number;
  headers_flags?: number;
  header_priority?: H2HeaderPriority | null;
  frame_sequence?: H2FrameEvent[];
  read_chunks?: H2ReadChunk[];
  initial_read_count?: number;
  frames_coalesced?: boolean;
  pseudo_header_order: string[];
  wire_headers?: HeaderPair[];
  hpack_table_size_updates?: number[];
  hpack_raw_len?: number;
  headers?: Record<string, string>;
  method?: string;
  authority?: string;
  scheme?: string;
  path?: string;
  user_agent?: string;
  akamai_fingerprint: string;
}

export interface SNIResumptionStats {
  sni: string;
  total_connections: number;
  full_handshakes: number;
  resumed_psk_count: number;
  zero_rtt_count: number;
  supports_1rtt_psk: boolean;
  supports_0rtt: boolean;
  avg_full_handshake_ms: number;
  avg_resumed_ms: number;
  last_seen: string;
}

export interface StoredSession extends SessionSummary {
  ja4_r: string;
  tls_info: ClientHelloInfo | null;
  h2_info?: H2InitialInfo | null;
  resumption_stats: SNIResumptionStats;
}

export type Severity = "CRITICAL" | "WARNING" | "INFO";

export interface ParityDiff {
  category: string;
  field: string;
  severity: Severity;
  expected: string;
  actual: string;
  message: string;
  span_path?: string;
}

export interface ParityResult {
  baseline_name: string;
  baseline_display_name: string;
  score: number;
  critical_count: number;
  warning_count: number;
  info_count: number;
  diffs: ParityDiff[];
}

export interface SessionDetail {
  session: StoredSession;
  parity: ParityResult;
  raw_client_hello_hex: string;
  raw_length: number;
}

export interface ExportResult {
  filename: string;
  format: string;
  content: string;
  saved_path: string;
}

export interface HighlightRange {
  offset: number;
  length: number;
  label: string;
}

export interface ThemePalette {
  source: "omarchy" | "system";
  name?: string;
  mode: "light" | "dark";
  is_light: boolean;
  accent?: string;
  accent_foreground?: string;
  background?: string;
  foreground?: string;
  selection?: string;
  muted?: string;
  colors?: Record<string, string>;
}
