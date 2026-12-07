package inspector

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2/hpack"
)

func buildTestExt(id uint16, body []byte) []byte {
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(body)))
	copy(out[4:], body)
	return out
}

func buildSyntheticClientHello(withPSK bool) []byte {
	var exts bytes.Buffer

	// GREASE extension 0x0a0a
	exts.Write(buildTestExt(0x0a0a, nil))

	// SNI (0x0000): example.com
	sniHost := []byte("example.com")
	sniBody := make([]byte, 5+len(sniHost))
	binary.BigEndian.PutUint16(sniBody[0:2], uint16(3+len(sniHost)))
	sniBody[2] = 0x00
	binary.BigEndian.PutUint16(sniBody[3:5], uint16(len(sniHost)))
	copy(sniBody[5:], sniHost)
	exts.Write(buildTestExt(0x0000, sniBody))

	// supported_groups (0x000a): GREASE 0x2a2a, X25519MLKEM768 (0x11ec), X25519 (0x001d), secp256r1 (0x0017)
	grpBody := make([]byte, 2+8)
	binary.BigEndian.PutUint16(grpBody[0:2], 8)
	binary.BigEndian.PutUint16(grpBody[2:4], 0x2a2a)
	binary.BigEndian.PutUint16(grpBody[4:6], 0x11ec)
	binary.BigEndian.PutUint16(grpBody[6:8], 0x001d)
	binary.BigEndian.PutUint16(grpBody[8:10], 0x0017)
	exts.Write(buildTestExt(0x000a, grpBody))

	// ALPN (0x0010): h2, http/1.1
	alpnBody := []byte{0x00, 0x0c, 0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1'}
	exts.Write(buildTestExt(0x0010, alpnBody))

	// signature_algorithms (0x000d): ecdsa_secp256r1_sha256 (0x0403), rsa_pss_rsae_sha256 (0x0804)
	sigBody := []byte{0x00, 0x04, 0x04, 0x03, 0x08, 0x04}
	exts.Write(buildTestExt(0x000d, sigBody))

	// compress_certificate (0x001b): brotli (2)
	exts.Write(buildTestExt(0x001b, []byte{0x02, 0x00, 0x02}))

	// supported_versions (0x002b): GREASE 0x3a3a, TLS 1.3 (0x0304), TLS 1.2 (0x0303)
	exts.Write(buildTestExt(0x002b, []byte{0x06, 0x3a, 0x3a, 0x03, 0x04, 0x03, 0x03}))

	// key_share (0x0033): GREASE 0x2a2a(1B), X25519MLKEM768(1216B), X25519(32B)
	var ksBuf bytes.Buffer
	ksEntries := []struct {
		grp uint16
		ln  int
	}{
		{0x2a2a, 1},
		{0x11ec, 1216},
		{0x001d, 32},
	}
	var ksBody bytes.Buffer
	for _, e := range ksEntries {
		var h [4]byte
		binary.BigEndian.PutUint16(h[0:2], e.grp)
		binary.BigEndian.PutUint16(h[2:4], uint16(e.ln))
		ksBody.Write(h[:])
		ksBody.Write(make([]byte, e.ln))
	}
	var ksLen [2]byte
	binary.BigEndian.PutUint16(ksLen[:], uint16(ksBody.Len()))
	ksBuf.Write(ksLen[:])
	ksBuf.Write(ksBody.Bytes())
	exts.Write(buildTestExt(0x0033, ksBuf.Bytes()))

	// ALPS new (0x44cd) and ECH (0xfe0d)
	exts.Write(buildTestExt(0x44cd, []byte{0x00, 0x03, 0x02, 'h', '2'}))
	exts.Write(buildTestExt(0xfe0d, []byte{0x00, 0x01, 0x02, 0x03}))

	if withPSK {
		// pre_shared_key (0x0029)
		exts.Write(buildTestExt(0x0029, []byte{0x00, 0x08, 0x00, 0x02, 0xaa, 0xbb, 0x00, 0x00, 0x00, 0x01}))
	}

	var hsBody bytes.Buffer
	hsBody.Write([]byte{0x03, 0x03}) // client_version TLS 1.2
	hsBody.Write(make([]byte, 32))   // random
	hsBody.WriteByte(32)             // session_id len
	hsBody.Write(make([]byte, 32))   // session_id

	// Cipher suites: GREASE (0x1a1a), 0x1301, 0x1302, 0x1303
	hsBody.Write([]byte{0x00, 0x08, 0x1a, 0x1a, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03})
	// Compression methods: null
	hsBody.Write([]byte{0x01, 0x00})

	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(exts.Len()))
	hsBody.Write(extLen[:])
	hsBody.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	hl := hsBody.Len()
	hs.WriteByte(byte(hl >> 16))
	hs.WriteByte(byte(hl >> 8))
	hs.WriteByte(byte(hl))
	hs.Write(hsBody.Bytes())

	var rec bytes.Buffer
	rec.Write([]byte{0x16, 0x03, 0x01})
	var rl [2]byte
	binary.BigEndian.PutUint16(rl[:], uint16(hs.Len()))
	rec.Write(rl[:])
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

func TestParseClientHelloAndJA4(t *testing.T) {
	raw := buildSyntheticClientHello(false)
	ch, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if ch.SNI != "example.com" || ch.SNIType != "d" {
		t.Fatalf("unexpected SNI: %q (%s)", ch.SNI, ch.SNIType)
	}
	if ch.MaxVersion != 0x0304 || ch.MaxVersionName != "TLS 1.3" {
		t.Fatalf("expected TLS 1.3 max version, got 0x%04x (%s)", ch.MaxVersion, ch.MaxVersionName)
	}
	if !ch.GREASEPresent || ch.GREASECount < 4 {
		t.Fatalf("expected GREASE detection, got present=%v count=%d", ch.GREASEPresent, ch.GREASECount)
	}
	if !ch.PQC.Supported || !ch.PQC.KeyShareSent || ch.PQC.PrimaryGroup != "X25519MLKEM768" {
		t.Fatalf("unexpected PQC info: %+v", ch.PQC)
	}
	if !ch.ALPSPresent || ch.ALPSCodepoint != "0x44cd" {
		t.Fatalf("expected ALPS 0x44cd, got present=%v code=%s", ch.ALPSPresent, ch.ALPSCodepoint)
	}
	if !ch.ECHPresent {
		t.Fatalf("expected ECHPresent=true")
	}
	if len(ch.CertCompressionAlgs) != 1 || ch.CertCompressionAlgs[0] != "brotli" {
		t.Fatalf("expected brotli cert compression, got %v", ch.CertCompressionAlgs)
	}

	// Verify FieldSpans point inside raw bytes and match extension headers.
	foundSNISpan := false
	for _, sp := range ch.Spans {
		if sp.Offset < 0 || sp.Offset+sp.Length > len(raw) {
			t.Fatalf("span out of bounds: %+v", sp)
		}
		if sp.Path == "tls.ext.server_name" {
			foundSNISpan = true
			if binary.BigEndian.Uint16(raw[sp.Offset:sp.Offset+2]) != 0x0000 {
				t.Fatalf("SNI span offset mismatch")
			}
		}
	}
	if !foundSNISpan {
		t.Fatalf("missing tls.ext.server_name span")
	}

	ja4 := ComputeJA4(ch)
	// part_a: t 13 d 03 09 h2 (10 non-GREASE extensions minus none in count -> 9 non-GREASE extensions total)
	if ja4.JA4 == "" || ja4.JA4[:7] != "t13d030" {
		t.Fatalf("unexpected JA4 prefix: %s (JA4_r: %s)", ja4.JA4, ja4.JA4r)
	}
	if !bytes.Contains([]byte(ja4.JA4r), []byte("1301,1302,1303")) {
		t.Fatalf("expected sorted cipher suites in JA4_r, got %s", ja4.JA4r)
	}

	// Also test PSK detection
	rawPSK := buildSyntheticClientHello(true)
	chPSK, err := ParseClientHello(rawPSK)
	if err != nil {
		t.Fatalf("ParseClientHello(PSK) failed: %v", err)
	}
	if !chPSK.PSKPresent || chPSK.PSKIdentitiesCount != 1 {
		t.Fatalf("expected PSKPresent=true with 1 identity, got %+v", chPSK)
	}
}

func TestParseUTLSChromeClientHello(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	captured := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 8192)
		_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c2.Read(buf)
		captured <- buf[:n]
	}()

	u := utls.UClient(c1, &utls.Config{ServerName: "chrome.test"}, utls.HelloChrome_Auto)
	_ = u.BuildHandshakeState()
	_, _ = c1.Write(func() []byte {
		hs := u.HandshakeState.Hello.Raw
		rec := make([]byte, 5+len(hs))
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x01
		binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
		copy(rec[5:], hs)
		return rec
	}())

	raw := <-captured
	ch, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("ParseClientHello(uTLS Chrome) failed: %v", err)
	}
	if ch.SNI != "chrome.test" || ch.MaxVersion != 0x0304 || !ch.GREASEPresent {
		t.Fatalf("unexpected uTLS Chrome parsed hello: sni=%s ver=0x%04x grease=%v", ch.SNI, ch.MaxVersion, ch.GREASEPresent)
	}
}

func TestH2SniffConnAndAkamaiFingerprint(t *testing.T) {
	var wire bytes.Buffer
	wire.WriteString(h2Preface)

	// SETTINGS frame (id 1=65536, 2=0, 4=6291456, 6=262144)
	settingsPayload := make([]byte, 24)
	binary.BigEndian.PutUint16(settingsPayload[0:2], 1)
	binary.BigEndian.PutUint32(settingsPayload[2:6], 65536)
	binary.BigEndian.PutUint16(settingsPayload[6:8], 2)
	binary.BigEndian.PutUint32(settingsPayload[8:12], 0)
	binary.BigEndian.PutUint16(settingsPayload[12:14], 4)
	binary.BigEndian.PutUint32(settingsPayload[14:18], 6291456)
	binary.BigEndian.PutUint16(settingsPayload[18:20], 6)
	binary.BigEndian.PutUint32(settingsPayload[20:24], 262144)
	wire.Write([]byte{0x00, 0x00, 24, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00})
	wire.Write(settingsPayload)

	// WINDOW_UPDATE frame (15663105)
	var wu [4]byte
	binary.BigEndian.PutUint32(wu[:], 15663105)
	wire.Write([]byte{0x00, 0x00, 4, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00})
	wire.Write(wu[:])

	// HEADERS frame (:method, :authority, :scheme, :path, sec-ch-ua, user-agent, accept)
	var hpBuf bytes.Buffer
	enc := hpack.NewEncoder(&hpBuf)
	_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "example.com"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/test"})
	_ = enc.WriteField(hpack.HeaderField{Name: "sec-ch-ua", Value: `"Chromium";v="158"`})
	_ = enc.WriteField(hpack.HeaderField{Name: "user-agent", Value: "Chrome/158.0"})
	_ = enc.WriteField(hpack.HeaderField{Name: "accept", Value: "*/*"})

	hLen := hpBuf.Len()
	wire.Write([]byte{byte(hLen >> 16), byte(hLen >> 8), byte(hLen), 0x01, 0x04, 0x00, 0x00, 0x00, 0x01})
	wire.Write(hpBuf.Bytes())

	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()

	done := make(chan H2InitialInfo, 1)
	sniff := NewH2SniffConn(c1, func(info H2InitialInfo) {
		done <- info
	})

	go func() {
		_, _ = c2.Write(wire.Bytes())
	}()

	readBuf := make([]byte, 4096)
	var totalRead int
	for totalRead < wire.Len() {
		n, err := sniff.Read(readBuf[totalRead:])
		if err != nil {
			t.Fatalf("sniff read failed: %v", err)
		}
		totalRead += n
	}

	if !bytes.Equal(readBuf[:totalRead], wire.Bytes()) {
		t.Fatalf("H2SniffConn modified wire bytes")
	}

	select {
	case info := <-done:
		want := "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
		if info.AkamaiFingerprint != want {
			t.Fatalf("Akamai FP mismatch: got %q want %q", info.AkamaiFingerprint, want)
		}
		if info.Method != "GET" || info.Path != "/test" || info.UserAgent != "Chrome/158.0" {
			t.Fatalf("unexpected header metadata: %+v", info)
		}
		wantOrder := []string{":method", ":authority", ":scheme", ":path", "sec-ch-ua", "user-agent", "accept"}
		if len(info.WireHeaders) != len(wantOrder) {
			t.Fatalf("expected %d WireHeaders, got %d: %+v", len(wantOrder), len(info.WireHeaders), info.WireHeaders)
		}
		for i, name := range wantOrder {
			if info.WireHeaders[i].Name != name {
				t.Fatalf("WireHeaders[%d].Name = %q, want %q", i, info.WireHeaders[i].Name, name)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for H2SniffConn callback")
	}
}

func TestParseHTTP1WireHeaders(t *testing.T) {
	raw := []byte("GET /hello HTTP/1.1\r\nHost: example.com\r\nX-Custom-Z: 1\r\nUser-Agent: TestClient/1.0\r\nAccept: */*\r\n\r\n")
	got := ParseHTTP1WireHeaders(raw)
	want := []HeaderPair{
		{Name: "Host", Value: "example.com"},
		{Name: "X-Custom-Z", Value: "1"},
		{Name: "User-Agent", Value: "TestClient/1.0"},
		{Name: "Accept", Value: "*/*"},
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d headers, got %d: %+v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("header[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
}
