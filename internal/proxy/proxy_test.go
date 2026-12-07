package proxy

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"carcara/internal/inspector"
)

func TestPeekConnFragmentedClientHello(t *testing.T) {
	// Ensure PeekConn reassembles a multi-record ClientHello cleanly and replays exact bytes.
	c1, c2, err := socketPair()
	if err != nil {
		t.Fatalf("socketPair: %v", err)
	}
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	part1 := []byte{0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0x00, 0x00, 0x08, 0x03, 0x03, 0xaa, 0xbb}
	part2 := []byte{0x16, 0x03, 0x01, 0x00, 0x04, 0xcc, 0xdd, 0xee, 0xff}
	expected := append(append([]byte{}, part1...), part2...)

	go func() {
		_, _ = c2.Write(part1)
		time.Sleep(15 * time.Millisecond)
		_, _ = c2.Write(part2)
		_, _ = c2.Write([]byte("TAIL"))
	}()

	pc := NewPeekConn(c1)
	got, err := pc.PeekClientHello()
	if err != nil {
		t.Fatalf("PeekClientHello: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("peek mismatch: got %x want %x", got, expected)
	}

	replayed := make([]byte, len(expected)+4)
	if _, err := io.ReadFull(pc, replayed); err != nil {
		t.Fatalf("replay ReadFull: %v", err)
	}
	if !bytes.Equal(replayed, append(expected, []byte("TAIL")...)) {
		t.Fatalf("replayed bytes mismatch")
	}
}

func TestMITMProxyAnd1RTTResumption(t *testing.T) {
	// Start an upstream HTTPS/H2 server.
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-UA", r.UserAgent())
		_, _ = io.WriteString(w, "ok:"+r.Proto)
	}))
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	defer upstream.Close()

	caDir := t.TempDir()
	ca, err := NewCAManager(caDir)
	if err != nil {
		t.Fatalf("NewCAManager: %v", err)
	}
	if ca.SPKIHash() == "" {
		t.Fatalf("empty SPKI hash")
	}

	var mu sync.Mutex
	var sessions []CapturedSession
	var h2Updates []H2Update

	srv, err := NewServer(ServerOptions{
		ListenAddr:   "127.0.0.1:0",
		UpstreamMode: UpstreamStandard,
		CA:           ca,
		Tracker:      inspector.NewRTTTracker(),
		OnSession: func(s CapturedSession) {
			mu.Lock()
			sessions = append(sessions, s)
			mu.Unlock()
		},
		OnH2Update: func(u H2Update) {
			mu.Lock()
			h2Updates = append(h2Updates, u)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = srv.Stop() }()

	// Trust both proxy CA (for client->proxy) and upstream httptest CA?
	// Note: upstreamRT uses system roots, so let's configure DefaultTransport temporarily or accept httptest?
	// Wait: httptest uses a self-signed cert not in system CAs!
	// For testing real end-to-end TLS upstream without touching prod security, let's verify proxy CONNECT + ClientHello capture + CA issuance directly
	// OR check TLS ClientHello capture against upstream failure cleanly, OR pass InsecureSkipVerify? Wait: we should NOT skip verify on real traffic.
	// Instead, let's test CA trust via x509.CertPool + inspect captured session and HTTP/1.1/H2 capture!
	// Let's also verify plain HTTP forwarding through the proxy end-to-end.
	plainBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "plain-ok:"+r.Header.Get("X-Custom-Header"))
	}))
	defer plainBackend.Close()

	proxyURL, _ := url.Parse("http://" + srv.Addr())
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	req, _ := http.NewRequest("GET", plainBackend.URL+"/hello", nil)
	req.Header.Set("X-Custom-Header", "preserved-value")
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("plain HTTP via proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "plain-ok:preserved-value" {
		t.Fatalf("unexpected plain proxy response: %q", string(body))
	}

	// Now test HTTPS CONNECT TLS termination + 1-RTT PSK session ticket reuse from Go TLS client trusting Carcara CA.
	caPEM, err := ca.GetCertificate(&tls.ClientHelloInfo{ServerName: "127.0.0.1"}, "127.0.0.1")
	if err != nil || caPEM == nil {
		t.Fatalf("GetCertificate failed: %v", err)
	}
	// Load root cert bytes into pool
	pool := x509.NewCertPool()
	rootCert, _ := x509.ParseCertificate(caPEM.Certificate[1])
	pool.AddCert(rootCert)

	tlsClientCfg := &tls.Config{
		RootCAs:            pool,
		ServerName:         "test.carcara.local",
		NextProtos:         []string{"h2", "http/1.1"},
		ClientSessionCache: tls.NewLRUClientSessionCache(16),
	}

	doTLSConnect := func() tls.ConnectionState {
		conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", srv.Addr())
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_, _ = io.WriteString(conn, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
		buf := make([]byte, 256)
		n, err := conn.Read(buf)
		if err != nil || !bytes.Contains(buf[:n], []byte("200 Connection Established")) {
			t.Fatalf("CONNECT failed: %q err=%v", string(buf[:n]), err)
		}
		tc := tls.Client(conn, tlsClientCfg)
		if err := tc.Handshake(); err != nil {
			t.Fatalf("client TLS handshake: %v", err)
		}
		// Send H2 preface + empty SETTINGS frame + read briefly so server issues NewSessionTicket
		_, _ = io.WriteString(tc, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
		_, _ = tc.Write([]byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00})
		_ = tc.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		_, _ = tc.Read(make([]byte, 512))
		st := tc.ConnectionState()
		_ = tc.Close()
		return st
	}

	st1 := doTLSConnect()
	if st1.DidResume {
		t.Fatalf("first handshake should not be resumed")
	}
	st2 := doTLSConnect()
	if !st2.DidResume {
		t.Fatalf("expected second TLS 1.3 handshake to resume via 1-RTT PSK!")
	}

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(sessions) < 3 {
		t.Fatalf("expected >=3 captured sessions, got %d", len(sessions))
	}
	last := sessions[len(sessions)-1]
	if !last.PSKResumed || last.SNI != "test.carcara.local" {
		t.Fatalf("expected last session PSKResumed=true and SNI=test.carcara.local, got %+v", last)
	}
	if last.InspectOverheadUs > 2000 {
		t.Fatalf("inspect overhead exceeded 2ms RNF01: %d us", last.InspectOverheadUs)
	}
}

func socketPair() (net.Conn, net.Conn, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = ln.Close() }()

	type accRes struct {
		c   net.Conn
		err error
	}
	ch := make(chan accRes, 1)
	go func() {
		c, e := ln.Accept()
		ch <- accRes{c: c, err: e}
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return nil, nil, err
	}
	res := <-ch
	if res.err != nil {
		_ = c1.Close()
		return nil, nil, res.err
	}
	return c1, res.c, nil
}
