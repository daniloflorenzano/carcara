package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
	netproxy "golang.org/x/net/proxy"
)

// UpstreamMode defines how Carcara connects to the destination origin server.
type UpstreamMode string

const (
	UpstreamStandard    UpstreamMode = "standard"
	UpstreamUTLSMirror  UpstreamMode = "utls_mirror"
	UpstreamPassthrough UpstreamMode = "passthrough"
)

// ParseUpstreamMode normalizes an upstream mode string.
func ParseUpstreamMode(s string) (UpstreamMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "standard":
		return UpstreamStandard, nil
	case "utls_mirror", "utls", "mirror":
		return UpstreamUTLSMirror, nil
	case "passthrough":
		return UpstreamPassthrough, nil
	default:
		return "", fmt.Errorf("unsupported upstream mode %q (expected standard, utls_mirror, passthrough)", s)
	}
}

// ParseUpstreamProxy validates and parses an optional upstream proxy URL.
// Empty input returns (nil, nil) meaning direct connection.
// Bare host:port values default to the http:// scheme.
func ParseUpstreamProxy(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream proxy URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q (expected http, https, socks5, socks5h)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream proxy URL %q missing host", raw)
	}
	u.Scheme = scheme
	return u, nil
}

// dialUpstreamTCP establishes a raw TCP connection to targetAddr either directly
// or tunneled through upstreamProxy (http, https, socks5, socks5h).
func dialUpstreamTCP(ctx context.Context, network, targetAddr string, upstreamProxy *url.URL) (net.Conn, error) {
	baseDialer := &net.Dialer{Timeout: 15 * time.Second}
	if upstreamProxy == nil {
		return baseDialer.DialContext(ctx, network, targetAddr)
	}

	switch upstreamProxy.Scheme {
	case "socks5", "socks5h":
		dialer, err := netproxy.FromURL(upstreamProxy, baseDialer)
		if err != nil {
			return nil, fmt.Errorf("configure socks5 upstream proxy: %w", err)
		}
		if ctxDialer, ok := dialer.(netproxy.ContextDialer); ok {
			return ctxDialer.DialContext(ctx, network, targetAddr)
		}
		return dialer.Dial(network, targetAddr)

	case "http", "https":
		proxyAddr := upstreamProxy.Host
		if !strings.Contains(proxyAddr, ":") {
			if upstreamProxy.Scheme == "https" {
				proxyAddr += ":443"
			} else {
				proxyAddr += ":80"
			}
		}
		conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
		if err != nil {
			return nil, fmt.Errorf("dial upstream proxy %s: %w", proxyAddr, err)
		}
		if upstreamProxy.Scheme == "https" {
			tConn := tls.Client(conn, &tls.Config{ServerName: upstreamProxy.Hostname()})
			if err := tConn.HandshakeContext(ctx); err != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("tls handshake with upstream proxy %s: %w", proxyAddr, err)
			}
			conn = tConn
		}

		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: targetAddr},
			Host:   targetAddr,
			Header: make(http.Header),
		}
		if upstreamProxy.User != nil {
			creds := upstreamProxy.User.String()
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
		}
		if err := req.Write(conn); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("write CONNECT to upstream proxy: %w", err)
		}

		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read CONNECT response from upstream proxy: %w", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("upstream proxy CONNECT %s failed: %s", targetAddr, resp.Status)
		}
		if buffered := br.Buffered(); buffered > 0 {
			pre := make([]byte, buffered)
			_, _ = io.ReadFull(br, pre)
			return &prefixConn{Conn: conn, prefix: pre}, nil
		}
		return conn, nil

	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", upstreamProxy.Scheme)
	}
}

// NewPlainHTTPTransport returns an http.Transport routed through upstreamProxy when non-nil.
func NewPlainHTTPTransport(upstreamProxy *url.URL) *http.Transport {
	if upstreamProxy == nil {
		return &http.Transport{
			MaxIdleConns:    16,
			IdleConnTimeout: 30 * time.Second,
		}
	}
	if upstreamProxy.Scheme == "socks5" || upstreamProxy.Scheme == "socks5h" {
		return &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialUpstreamTCP(ctx, network, addr, upstreamProxy)
			},
			MaxIdleConns:    16,
			IdleConnTimeout: 30 * time.Second,
		}
	}
	return &http.Transport{
		Proxy:           http.ProxyURL(upstreamProxy),
		MaxIdleConns:    16,
		IdleConnTimeout: 30 * time.Second,
	}
}

// NewUpstreamRoundTripper builds an HTTP RoundTripper for a target connection using either
// standard crypto/tls or uTLS ClientHello mirroring (preserving ALPN h2 vs http/1.1),
// optionally tunneling through an upstream proxy.
func NewUpstreamRoundTripper(mode UpstreamMode, targetAddr, sni string, rawClientHello []byte, alpn []string, upstreamProxy *url.URL) (http.RoundTripper, func()) {
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, string, error) {
		if addr == "" {
			addr = targetAddr
		}
		rawConn, err := dialUpstreamTCP(ctx, network, addr, upstreamProxy)
		if err != nil {
			return nil, "", err
		}

		if mode == UpstreamUTLSMirror {
			uConn, err := dialUTLS(rawConn, sni, rawClientHello, alpn)
			if err != nil {
				_ = rawConn.Close()
				return nil, "", err
			}
			return uConn, uConn.ConnectionState().NegotiatedProtocol, nil
		}

		nextProtos := alpn
		if len(nextProtos) == 0 {
			nextProtos = []string{"h2", "http/1.1"}
		}
		cfg := &tls.Config{
			ServerName: sni,
			NextProtos: nextProtos,
		}
		tConn := tls.Client(rawConn, cfg)
		if err := tConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, "", err
		}
		return tConn, tConn.ConnectionState().NegotiatedProtocol, nil
	}

	h2Transport := &http2.Transport{
		AllowHTTP: false,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			c, neg, err := dialTLS(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if neg != "h2" {
				_ = c.Close()
				return nil, fmt.Errorf("upstream negotiated %q instead of h2", neg)
			}
			return c, nil
		},
	}

	h1Transport := &http.Transport{
		ForceAttemptHTTP2: false,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, _, err := dialTLS(ctx, network, addr)
			return c, err
		},
		MaxIdleConns:    4,
		IdleConnTimeout: 30 * time.Second,
	}

	rt := &alpnAdaptiveTransport{
		dialTLS:     dialTLS,
		h2Transport: h2Transport,
		h1Transport: h1Transport,
		preferH2:    containsProto(alpn, "h2"),
	}
	cleanup := func() {
		h2Transport.CloseIdleConnections()
		h1Transport.CloseIdleConnections()
	}
	return rt, cleanup
}

type alpnAdaptiveTransport struct {
	dialTLS     func(ctx context.Context, network, addr string) (net.Conn, string, error)
	h2Transport *http2.Transport
	h1Transport *http.Transport
	preferH2    bool
}

func (t *alpnAdaptiveTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.preferH2 {
		resp, err := t.h2Transport.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		if req.Body != nil && req.GetBody == nil {
			return nil, err
		}
	}
	return t.h1Transport.RoundTrip(req)
}

func dialUTLS(rawConn net.Conn, sni string, rawClientHello []byte, alpn []string) (*utls.UConn, error) {
	cfg := &utls.Config{
		ServerName: sni,
		NextProtos: alpn,
	}

	var spec *utls.ClientHelloSpec
	if len(rawClientHello) > 9 {
		normalized := normalizeSingleRecordHello(rawClientHello)
		fp := &utls.Fingerprinter{
			AllowBluntMimicry: true,
			RealPSKResumption: false,
		}
		if parsedSpec, err := fp.FingerprintClientHello(normalized); err == nil {
			spec = parsedSpec
		}
	}

	if spec != nil {
		uConn := utls.UClient(rawConn, cfg, utls.HelloCustom)
		if err := uConn.ApplyPreset(spec); err == nil {
			if err := uConn.Handshake(); err == nil {
				return uConn, nil
			}
		}
		return nil, errors.New("utls mirrored handshake failed")
	}

	uConn := utls.UClient(rawConn, cfg, utls.HelloChrome_Auto)
	if err := uConn.Handshake(); err != nil {
		return nil, err
	}
	return uConn, nil
}

// normalizeSingleRecordHello collapses multi-record ClientHello fragments into a single
// TLS record wrapper so utls.Fingerprinter can parse large PQC ClientHellos cleanly.
func normalizeSingleRecordHello(raw []byte) []byte {
	if len(raw) < 9 {
		return raw
	}
	pos := 0
	var hs []byte
	for pos+5 <= len(raw) {
		if raw[pos] != 0x16 {
			break
		}
		recLen := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		if pos+5+recLen > len(raw) {
			break
		}
		hs = append(hs, raw[pos+5:pos+5+recLen]...)
		pos += 5 + recLen
	}
	if len(hs) == 0 {
		return raw
	}
	out := make([]byte, 5+len(hs))
	out[0] = 0x16
	out[1] = raw[1]
	out[2] = raw[2]
	binary.BigEndian.PutUint16(out[3:5], uint16(len(hs)))
	copy(out[5:], hs)
	return out
}

func containsProto(list []string, target string) bool {
	for _, p := range list {
		if p == target {
			return true
		}
	}
	return false
}
