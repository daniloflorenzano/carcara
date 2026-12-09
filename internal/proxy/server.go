package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/daniloflorenzano/carcara/internal/inspector"
)

// CapturedSession represents one observed client connection captured by the proxy.
type CapturedSession struct {
	SessionNumber     int64                       `json:"session_number"`
	CapturedAt        time.Time                   `json:"captured_at"`
	SourceAddr        string                      `json:"source_addr"`
	Destination       string                      `json:"destination"`
	SNI               string                      `json:"sni"`
	Protocol          string                      `json:"protocol"`
	UpstreamMode      string                      `json:"upstream_mode"`
	HandshakeMs       float64                     `json:"handshake_ms"`
	InspectOverheadUs int64                       `json:"inspect_overhead_us"`
	JA4               string                      `json:"ja4"`
	JA4r              string                      `json:"ja4_r"`
	AkamaiH2          string                      `json:"akamai_h2_fingerprint"`
	PQCSupported      bool                        `json:"pqc_supported"`
	PQCKeyShareSent   bool                        `json:"pqc_key_share_sent"`
	PQCPrimaryGroup   string                      `json:"pqc_primary_group"`
	PSKResumed        bool                        `json:"psk_resumed"`
	EarlyData         bool                        `json:"early_data"`
	GREASEPresent     bool                        `json:"grease_present"`
	ALPN              string                      `json:"alpn"`
	Method            string                      `json:"method"`
	Path              string                      `json:"path"`
	UserAgent         string                      `json:"user_agent"`
	Info              string                      `json:"info"`
	RawClientHello    []byte                      `json:"raw_client_hello"`
	TLSInfo           *inspector.ClientHelloInfo  `json:"tls_info"`
	H2Info            *inspector.H2InitialInfo    `json:"h2_info,omitempty"`
	ResumptionStats   inspector.SNIResumptionStats `json:"resumption_stats"`
}

// H2Update carries late-arriving HTTP/2 frame & request metadata for a session.
type H2Update struct {
	SessionNumber int64
	H2Info        inspector.H2InitialInfo
	AkamaiH2      string
	Method        string
	Path          string
	UserAgent     string
	Info          string
}

// ServerOptions configures the MITM observer proxy.
type ServerOptions struct {
	ListenAddr    string
	UpstreamMode  UpstreamMode
	UpstreamProxy string
	CA            *CAManager
	Tracker       *inspector.RTTTracker
	OnSession     func(CapturedSession)
	OnH2Update    func(H2Update)
	OnError       func(error)
}

// Server implements a passive/observer HTTP/HTTPS MITM proxy.
type Server struct {
	opts           ServerOptions
	listener       net.Listener
	mu             sync.RWMutex
	running        bool
	upstreamMode   UpstreamMode
	upstreamProxy  *url.URL
	plainTransport *http.Transport
	seq            atomic.Int64

	// Shared TLS session ticket key across all terminated connections so Chrome
	// receives valid TLS 1.3 NewSessionTickets and can perform 1-RTT PSK resumption.
	ticketKey [32]byte

	connsMu     sync.Mutex
	activeConns map[net.Conn]struct{}
	wg          sync.WaitGroup
}

// NewServer constructs a proxy server instance.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.CA == nil {
		return nil, errors.New("CA manager is required")
	}
	if opts.ListenAddr == "" {
		opts.ListenAddr = "127.0.0.1:8080"
	}
	if opts.UpstreamMode == "" {
		opts.UpstreamMode = UpstreamStandard
	}
	if opts.Tracker == nil {
		opts.Tracker = inspector.NewRTTTracker()
	}

	parsedProxy, err := ParseUpstreamProxy(opts.UpstreamProxy)
	if err != nil {
		return nil, err
	}

	s := &Server{
		opts:           opts,
		upstreamMode:   opts.UpstreamMode,
		upstreamProxy:  parsedProxy,
		plainTransport: NewPlainHTTPTransport(parsedProxy),
		activeConns:    make(map[net.Conn]struct{}),
	}
	if _, err := rand.Read(s.ticketKey[:]); err != nil {
		return nil, fmt.Errorf("init session ticket key: %w", err)
	}
	return s, nil
}

// Start opens the TCP listener and begins accepting connections asynchronously.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running {
		return nil
	}
	ln, err := net.Listen("tcp", s.opts.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.opts.ListenAddr, err)
	}
	s.listener = ln
	s.running = true

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

// Stop closes the listener and active connections.
func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.listener
	s.listener = nil
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.CloseActiveClientConns()
	s.wg.Wait()
	return err
}

// CloseActiveClientConns drops active client sockets (useful during calibration to force
// a client browser to initiate a new TLS handshake with its stored PSK ticket).
func (s *Server) CloseActiveClientConns() {
	s.connsMu.Lock()
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.connsMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// Addr returns the bound listener address, or configured address if stopped.
func (s *Server) Addr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.listener != nil {
		return s.listener.Addr().String()
	}
	return s.opts.ListenAddr
}

// IsRunning reports whether the proxy listener is currently active.
func (s *Server) IsRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.running
}

// SetUpstreamMode dynamically switches the upstream mode for subsequent connections.
func (s *Server) SetUpstreamMode(mode UpstreamMode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstreamMode = mode
}

// UpstreamMode returns the currently active upstream mode.
func (s *Server) UpstreamMode() UpstreamMode {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.upstreamMode
}

// SetUpstreamProxy parses and switches the optional upstream proxy URL live.
func (s *Server) SetUpstreamProxy(raw string) error {
	parsed, err := ParseUpstreamProxy(raw)
	if err != nil {
		return err
	}
	newTR := NewPlainHTTPTransport(parsed)

	s.mu.Lock()
	oldTR := s.plainTransport
	s.upstreamProxy = parsed
	s.plainTransport = newTR
	s.mu.Unlock()

	if oldTR != nil {
		oldTR.CloseIdleConnections()
	}
	return nil
}

// UpstreamProxy returns the configured upstream proxy URL string (empty if direct).
func (s *Server) UpstreamProxy() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.upstreamProxy == nil {
		return ""
	}
	return s.upstreamProxy.String()
}

func (s *Server) upstreamProxySnapshot() (*url.URL, *http.Transport) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.upstreamProxy, s.plainTransport
}

// SetSessionSeq sets the starting sequence counter (e.g., loaded from SQLite MAX(session_number)).
func (s *Server) SetSessionSeq(n int64) {
	s.seq.Store(n)
}

func (s *Server) trackConn(c net.Conn) {
	s.connsMu.Lock()
	s.activeConns[c] = struct{}{}
	s.connsMu.Unlock()
}

func (s *Server) untrackConn(c net.Conn) {
	s.connsMu.Lock()
	delete(s.activeConns, c)
	s.connsMu.Unlock()
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleClient(c)
		}(conn)
	}
}

func (s *Server) handleClient(clientConn net.Conn) {
	s.trackConn(clientConn)
	defer func() {
		s.untrackConn(clientConn)
		_ = clientConn.Close()
	}()

	br := bufio.NewReader(clientConn)
	req, wireHeaders, brNext, err := readHTTP1RequestWithWireHeaders(br)
	if err != nil {
		return
	}

	if req.Method == http.MethodConnect {
		s.handleConnect(clientConn, brNext, req)
		return
	}
	s.handlePlainHTTP(clientConn, req, wireHeaders)
}

func (s *Server) handleConnect(clientConn net.Conn, br *bufio.Reader, req *http.Request) {
	target := req.Host
	if !strings.Contains(target, ":") {
		target += ":443"
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Preserve any bytes already buffered in bufio.Reader before switching to raw conn.
	var baseConn net.Conn = clientConn
	if buffered := br.Buffered(); buffered > 0 {
		pre := make([]byte, buffered)
		_, _ = io.ReadFull(br, pre)
		baseConn = &prefixConn{Conn: clientConn, prefix: pre}
	}

	peekConn := NewPeekConn(baseConn)

	// Measure raw peek + parse overhead (RNF01 < 2ms target).
	rawHello, err := peekConn.PeekClientHello()
	if err != nil {
		// Fallback to raw TCP passthrough if non-TLS traffic was tunneled via CONNECT.
		s.passthroughTunnel(peekConn, target)
		return
	}

	parseStart := time.Now()
	tlsInfo, parseErr := inspector.ParseClientHello(rawHello)
	var ja4Res inspector.JA4Result
	if parseErr == nil {
		ja4Res = inspector.ComputeJA4(tlsInfo)
	}
	inspectUs := time.Since(parseStart).Microseconds()

	sni := target
	if h, _, err := net.SplitHostPort(target); err == nil {
		sni = h
	}
	if tlsInfo != nil && tlsInfo.SNI != "" {
		sni = tlsInfo.SNI
	}

	mode := s.UpstreamMode()
	seqNum := s.seq.Add(1)

	if mode == UpstreamPassthrough {
		resStats, _ := s.opts.Tracker.RecordObservation(sni, tlsInfo != nil && tlsInfo.PSKPresent, tlsInfo != nil && tlsInfo.EarlyDataPresent, 0)
		s.emitSession(CapturedSession{
			SessionNumber:     seqNum,
			CapturedAt:        time.Now().UTC(),
			SourceAddr:        clientConn.RemoteAddr().String(),
			Destination:       target,
			SNI:               sni,
			Protocol:          buildProtocolLabel(tlsInfo, ""),
			UpstreamMode:      string(mode),
			HandshakeMs:       0,
			InspectOverheadUs: inspectUs,
			JA4:               ja4Res.JA4,
			JA4r:              ja4Res.JA4r,
			PQCSupported:      tlsInfo != nil && tlsInfo.PQC.Supported,
			PQCKeyShareSent:   tlsInfo != nil && tlsInfo.PQC.KeyShareSent,
			PQCPrimaryGroup:   pqcPrimary(tlsInfo),
			PSKResumed:        tlsInfo != nil && tlsInfo.PSKPresent,
			EarlyData:         tlsInfo != nil && tlsInfo.EarlyDataPresent,
			GREASEPresent:     tlsInfo != nil && tlsInfo.GREASEPresent,
			ALPN:              firstALPN(tlsInfo),
			Info:              buildInfoSummary(tlsInfo, "", "", ""),
			RawClientHello:    rawHello,
			TLSInfo:           tlsInfo,
			ResumptionStats:   resStats,
		})
		s.passthroughTunnel(peekConn, target)
		return
	}

	// Terminate TLS locally using shared session ticket keys so 1-RTT PSK works cleanly.
	nextProtos := []string{"h2", "http/1.1"}
	if tlsInfo != nil && len(tlsInfo.ALPN) > 0 {
		nextProtos = tlsInfo.ALPN
	}

	tlsCfg := &tls.Config{
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             nextProtos,
		SessionTicketsDisabled: false,
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return s.opts.CA.GetCertificate(chi, sni)
		},
	}
	tlsCfg.SetSessionTicketKeys([][32]byte{s.ticketKey})

	hsStart := time.Now()
	tlsClient := tls.Server(peekConn, tlsCfg)
	if err := tlsClient.Handshake(); err != nil {
		if s.opts.OnError != nil {
			s.opts.OnError(fmt.Errorf("tls handshake %s: %w", sni, err))
		}
		return
	}
	hsMs := float64(time.Since(hsStart).Microseconds()) / 1000.0
	defer func() { _ = tlsClient.Close() }()

	connState := tlsClient.ConnectionState()
	negProto := connState.NegotiatedProtocol
	pskResumed := connState.DidResume || (tlsInfo != nil && tlsInfo.PSKPresent)
	earlyData := tlsInfo != nil && tlsInfo.EarlyDataPresent

	resStats, _ := s.opts.Tracker.RecordObservation(sni, pskResumed, earlyData, hsMs)

	alpnList := []string{"h2", "http/1.1"}
	if tlsInfo != nil && len(tlsInfo.ALPN) > 0 {
		alpnList = tlsInfo.ALPN
	}
	upProxy, _ := s.upstreamProxySnapshot()
	upstreamRT, cleanupRT := NewUpstreamRoundTripper(mode, target, sni, rawHello, alpnList, upProxy)
	defer cleanupRT()

	s.emitSession(CapturedSession{
		SessionNumber:     seqNum,
		CapturedAt:        time.Now().UTC(),
		SourceAddr:        clientConn.RemoteAddr().String(),
		Destination:       target,
		SNI:               sni,
		Protocol:          buildProtocolLabel(tlsInfo, negProto),
		UpstreamMode:      string(mode),
		HandshakeMs:       hsMs,
		InspectOverheadUs: inspectUs,
		JA4:               ja4Res.JA4,
		JA4r:              ja4Res.JA4r,
		PQCSupported:      tlsInfo != nil && tlsInfo.PQC.Supported,
		PQCKeyShareSent:   tlsInfo != nil && tlsInfo.PQC.KeyShareSent,
		PQCPrimaryGroup:   pqcPrimary(tlsInfo),
		PSKResumed:        pskResumed,
		EarlyData:         earlyData,
		GREASEPresent:     tlsInfo != nil && tlsInfo.GREASEPresent,
		ALPN:              negProto,
		Info:              buildInfoSummary(tlsInfo, negProto, "", ""),
		RawClientHello:    rawHello,
		TLSInfo:           tlsInfo,
		ResumptionStats:   resStats,
	})

	proxyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.forwardHTTPRequest(w, r, target, upstreamRT)
	})

	if negProto == "h2" {
		sniffConn := inspector.NewH2SniffConn(tlsClient, func(h2Info inspector.H2InitialInfo) {
			if s.opts.OnH2Update != nil {
				s.opts.OnH2Update(H2Update{
					SessionNumber: seqNum,
					H2Info:        h2Info,
					AkamaiH2:      h2Info.AkamaiFingerprint,
					Method:        h2Info.Method,
					Path:          h2Info.Path,
					UserAgent:     h2Info.UserAgent,
					Info:          buildInfoSummary(tlsInfo, "h2", h2Info.Method, h2Info.Path),
				})
			}
		})
		h2Srv := &http2.Server{}
		h2Srv.ServeConn(sniffConn, &http2.ServeConnOpts{
			Handler: proxyHandler,
		})
		return
	}

	// HTTP/1.1 inside TLS tunnel
	s.serveHTTP1Conn(tlsClient, target, upstreamRT, seqNum, tlsInfo, negProto)
}

func (s *Server) serveHTTP1Conn(conn net.Conn, target string, rt http.RoundTripper, seqNum int64, tlsInfo *inspector.ClientHelloInfo, negProto string) {
	br := bufio.NewReader(conn)
	first := true
	for {
		var req *http.Request
		var wireHeaders []inspector.HeaderPair
		var err error
		if first {
			req, wireHeaders, br, err = readHTTP1RequestWithWireHeaders(br)
		} else {
			req, err = http.ReadRequest(br)
		}
		if err != nil {
			return
		}
		if first {
			first = false
			if s.opts.OnH2Update != nil {
				s.opts.OnH2Update(H2Update{
					SessionNumber: seqNum,
					H2Info: inspector.H2InitialInfo{
						WireHeaders: wireHeaders,
						Method:      req.Method,
						Path:        req.URL.RequestURI(),
						UserAgent:   req.UserAgent(),
					},
					Method:    req.Method,
					Path:      req.URL.RequestURI(),
					UserAgent: req.UserAgent(),
					Info:      buildInfoSummary(tlsInfo, negProto, req.Method, req.URL.RequestURI()),
				})
			}
		}
		rw := newBufferedResponseWriter(conn, req)
		s.forwardHTTPRequest(rw, req, target, rt)
		_ = req.Body.Close()
		if err := rw.Flush(); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

func (s *Server) handlePlainHTTP(clientConn net.Conn, req *http.Request, wireHeaders []inspector.HeaderPair) {
	defer func() { _ = req.Body.Close() }()
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	var h2Ptr *inspector.H2InitialInfo
	if len(wireHeaders) > 0 {
		h2Ptr = &inspector.H2InitialInfo{
			WireHeaders: wireHeaders,
			Method:      req.Method,
			Path:        req.URL.RequestURI(),
			UserAgent:   req.UserAgent(),
		}
	}
	seqNum := s.seq.Add(1)
	s.emitSession(CapturedSession{
		SessionNumber: seqNum,
		CapturedAt:    time.Now().UTC(),
		SourceAddr:    clientConn.RemoteAddr().String(),
		Destination:   target,
		SNI:           target,
		Protocol:      "HTTP/1.1",
		UpstreamMode:  string(s.UpstreamMode()),
		Method:        req.Method,
		Path:          req.URL.RequestURI(),
		UserAgent:     req.UserAgent(),
		Info:          fmt.Sprintf("HTTP/1.1 %s %s", req.Method, req.URL.RequestURI()),
		H2Info:        h2Ptr,
	})

	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = target
	}
	_, plainTR := s.upstreamProxySnapshot()
	resp, err := plainTR.RoundTrip(outReq)
	if err != nil {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	_ = resp.Write(clientConn)
}

func (s *Server) forwardHTTPRequest(w http.ResponseWriter, r *http.Request, target string, rt http.RoundTripper) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "https"
	if outReq.URL.Host == "" {
		if r.Host != "" {
			outReq.URL.Host = r.Host
		} else {
			outReq.URL.Host = target
		}
	}
	// Preserve original headers verbatim without adding/rewriting proxy headers.
	outReq.Header = r.Header.Clone()

	resp, err := rt.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	dstHdr := w.Header()
	for k, vals := range resp.Header {
		if isHopByHopHeader(k) {
			continue
		}
		for _, v := range vals {
			dstHdr.Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) passthroughTunnel(clientConn net.Conn, target string) {
	upProxy, _ := s.upstreamProxySnapshot()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	upConn, err := dialUpstreamTCP(ctx, "tcp", target, upProxy)
	cancel()
	if err != nil {
		return
	}
	defer func() { _ = upConn.Close() }()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
	}()
	wg.Wait()
}

func (s *Server) emitSession(sess CapturedSession) {
	if s.opts.OnSession != nil {
		s.opts.OnSession(sess)
	}
}

func buildProtocolLabel(ch *inspector.ClientHelloInfo, alpn string) string {
	tlsVer := "TLS"
	if ch != nil && ch.MaxVersionName != "" {
		tlsVer = ch.MaxVersionName
	}
	switch alpn {
	case "h2":
		return tlsVer + " / H2"
	case "http/1.1":
		return tlsVer + " / H1.1"
	default:
		return tlsVer
	}
}

func buildInfoSummary(ch *inspector.ClientHelloInfo, alpn, method, path string) string {
	handshakeKind := "ClientHello (Full)"
	if ch != nil && ch.PSKPresent {
		handshakeKind = "ClientHello (1-RTT PSK)"
	}
	if method != "" {
		return fmt.Sprintf("%s → %s %s", handshakeKind, method, path)
	}
	if alpn != "" {
		return fmt.Sprintf("%s [ALPN:%s]", handshakeKind, alpn)
	}
	return handshakeKind
}

func pqcPrimary(ch *inspector.ClientHelloInfo) string {
	if ch == nil {
		return ""
	}
	return ch.PQC.PrimaryGroup
}

func firstALPN(ch *inspector.ClientHelloInfo) string {
	if ch == nil || len(ch.ALPN) == 0 {
		return ""
	}
	return ch.ALPN[0]
}

func isHopByHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func readHTTP1RequestWithWireHeaders(br *bufio.Reader) (*http.Request, []inspector.HeaderPair, *bufio.Reader, error) {
	const maxHeaderBytes = 1 << 20
	var rawHdr bytes.Buffer
	for rawHdr.Len() < maxHeaderBytes {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			rawHdr.Write(line)
			if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
				break
			}
		}
		if err != nil {
			if rawHdr.Len() == 0 {
				return nil, nil, br, err
			}
			break
		}
	}
	wireHeaders := inspector.ParseHTTP1WireHeaders(rawHdr.Bytes())
	combined := bufio.NewReader(io.MultiReader(bytes.NewReader(rawHdr.Bytes()), br))
	req, err := http.ReadRequest(combined)
	if err != nil {
		return nil, wireHeaders, combined, err
	}
	return req, wireHeaders, combined, nil
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

type bufferedResponseWriter struct {
	conn   net.Conn
	req    *http.Request
	header http.Header
	status int
	body   []byte
}

func newBufferedResponseWriter(conn net.Conn, req *http.Request) *bufferedResponseWriter {
	return &bufferedResponseWriter{
		conn:   conn,
		req:    req,
		header: make(http.Header),
		status: http.StatusOK,
	}
}

func (w *bufferedResponseWriter) Header() http.Header { return w.header }
func (w *bufferedResponseWriter) WriteHeader(code int) { w.status = code }
func (w *bufferedResponseWriter) Write(p []byte) (int, error) {
	w.body = append(w.body, p...)
	return len(p), nil
}

func (w *bufferedResponseWriter) Flush() error {
	resp := &http.Response{
		StatusCode:    w.status,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        w.header,
		Body:          io.NopCloser(strings.NewReader(string(w.body))),
		ContentLength: int64(len(w.body)),
		Request:       w.req,
	}
	return resp.Write(w.conn)
}
