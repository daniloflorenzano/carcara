package inspector

import (
	"bytes"
	"encoding/binary"
	"io"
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
		if info.HeaderPriority != nil {
			t.Fatalf("expected nil HeaderPriority when PRIORITY flag unset, got %+v", info.HeaderPriority)
		}
		if info.HeadersFlags != 0x04 {
			t.Fatalf("HeadersFlags = 0x%02x, want 0x04", info.HeadersFlags)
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

func appendHPACKTestString(dst []byte, s string, huffman bool) []byte {
	if !huffman {
		// Assume len(s) < 127 for test literals
		dst = append(dst, byte(len(s)))
		return append(dst, s...)
	}
	huff := hpack.AppendHuffmanString(nil, s)
	dst = append(dst, 0x80|byte(len(huff)))
	return append(dst, huff...)
}

func TestHPACKWireEncodingInspection(t *testing.T) {
	var hpBuf bytes.Buffer
	// 1. Dynamic Table Size Update: 4096 (0x3f, 0xe1, 0x1f)
	hpBuf.Write([]byte{0x3f, 0xe1, 0x1f})
	// 2. Indexed static: :method = GET (index 2 -> 0x82)
	hpBuf.WriteByte(0x82)
	// 3. Literal incremental, static name index 1 (:authority), raw value "example.com"
	hpBuf.WriteByte(0x41)
	hpBuf.Write(appendHPACKTestString(nil, "example.com", false))
	// 4. Literal incremental, literal Huffman name "x-custom-huff", Huffman value "hello-world"
	litHuff := []byte{0x40}
	litHuff = appendHPACKTestString(litHuff, "x-custom-huff", true)
	litHuff = appendHPACKTestString(litHuff, "hello-world", true)
	hpBuf.Write(litHuff)
	// 5. Indexed dynamic: index 62 -> "x-custom-huff": "hello-world" (0x80 | 62 = 0xbe)
	hpBuf.WriteByte(0xbe)
	// 6. Literal never indexed, static name index 32 (cookie), raw value "a=1"
	neverIdx := []byte{0x1f, 0x11}
	neverIdx = appendHPACKTestString(neverIdx, "a=1", false)
	hpBuf.Write(neverIdx)
	// 7. Literal without indexing, literal raw name "x-raw", Huffman value "test-val"
	noIdx := []byte{0x00}
	noIdx = appendHPACKTestString(noIdx, "x-raw", false)
	noIdx = appendHPACKTestString(noIdx, "test-val", true)
	hpBuf.Write(noIdx)

	var wire bytes.Buffer
	wire.WriteString(h2Preface)
	wire.Write([]byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}) // empty SETTINGS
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

	buf := make([]byte, 4096)
	for total := 0; total < wire.Len(); {
		n, err := sniff.Read(buf[total:])
		if err != nil {
			t.Fatalf("read failed: %v", err)
		}
		total += n
	}

	var info H2InitialInfo
	select {
	case info = <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for H2SniffConn")
	}

	if info.HPACKRawLen != hpBuf.Len() {
		t.Fatalf("HPACKRawLen = %d, want %d", info.HPACKRawLen, hpBuf.Len())
	}
	if len(info.HPACKTableSizeUpdates) != 1 || info.HPACKTableSizeUpdates[0] != 4096 {
		t.Fatalf("HPACKTableSizeUpdates = %v, want [4096]", info.HPACKTableSizeUpdates)
	}
	if len(info.WireHeaders) != 6 {
		t.Fatalf("expected 6 headers, got %d: %+v", len(info.WireHeaders), info.WireHeaders)
	}

	assertBoolPtr := func(t *testing.T, label string, got *bool, wantNil bool, wantVal bool) {
		t.Helper()
		if wantNil {
			if got != nil {
				t.Fatalf("%s: got %v, want nil", label, *got)
			}
			return
		}
		if got == nil || *got != wantVal {
			t.Fatalf("%s: got %v, want %v", label, got, wantVal)
		}
	}

	// [0] :method: GET (indexed #2 static, 1B)
	h0 := info.WireHeaders[0]
	if h0.Name != ":method" || h0.Value != "GET" || h0.HPACKRepr != "indexed" || h0.HPACKIndex != 2 || h0.HPACKTable != "static" || h0.WireByteLen != 1 {
		t.Fatalf("header[0] mismatch: %+v", h0)
	}
	assertBoolPtr(t, "h0.NameHuffman", h0.NameHuffman, true, false)
	assertBoolPtr(t, "h0.ValueHuffman", h0.ValueHuffman, true, false)

	// [1] :authority: example.com (literal_incremental #1 static, val raw, 13B)
	h1 := info.WireHeaders[1]
	if h1.Name != ":authority" || h1.Value != "example.com" || h1.HPACKRepr != "literal_incremental" || h1.HPACKIndex != 1 || h1.HPACKTable != "static" || h1.WireByteLen != 13 {
		t.Fatalf("header[1] mismatch: %+v", h1)
	}
	assertBoolPtr(t, "h1.NameHuffman", h1.NameHuffman, true, false)
	assertBoolPtr(t, "h1.ValueHuffman", h1.ValueHuffman, false, false)

	// [2] x-custom-huff: hello-world (literal_incremental literal name huff, val huff)
	h2 := info.WireHeaders[2]
	if h2.Name != "x-custom-huff" || h2.Value != "hello-world" || h2.HPACKRepr != "literal_incremental" || h2.HPACKIndex != 0 || h2.HPACKTable != "" || h2.WireByteLen != len(litHuff) {
		t.Fatalf("header[2] mismatch: %+v", h2)
	}
	assertBoolPtr(t, "h2.NameHuffman", h2.NameHuffman, false, true)
	assertBoolPtr(t, "h2.ValueHuffman", h2.ValueHuffman, false, true)

	// [3] x-custom-huff: hello-world (indexed #62 dynamic, 1B)
	h3 := info.WireHeaders[3]
	if h3.Name != "x-custom-huff" || h3.Value != "hello-world" || h3.HPACKRepr != "indexed" || h3.HPACKIndex != 62 || h3.HPACKTable != "dynamic" || h3.WireByteLen != 1 {
		t.Fatalf("header[3] mismatch: %+v", h3)
	}
	assertBoolPtr(t, "h3.NameHuffman", h3.NameHuffman, true, false)
	assertBoolPtr(t, "h3.ValueHuffman", h3.ValueHuffman, true, false)

	// [4] cookie: a=1 (literal_never_indexed #32 static, val raw)
	h4 := info.WireHeaders[4]
	if h4.Name != "cookie" || h4.Value != "a=1" || h4.HPACKRepr != "literal_never_indexed" || h4.HPACKIndex != 32 || h4.HPACKTable != "static" || h4.WireByteLen != len(neverIdx) {
		t.Fatalf("header[4] mismatch: %+v", h4)
	}
	assertBoolPtr(t, "h4.NameHuffman", h4.NameHuffman, true, false)
	assertBoolPtr(t, "h4.ValueHuffman", h4.ValueHuffman, false, false)

	// [5] x-raw: test-val (literal_without_indexing literal name raw, val huff)
	h5 := info.WireHeaders[5]
	if h5.Name != "x-raw" || h5.Value != "test-val" || h5.HPACKRepr != "literal_without_indexing" || h5.HPACKIndex != 0 || h5.HPACKTable != "" || h5.WireByteLen != len(noIdx) {
		t.Fatalf("header[5] mismatch: %+v", h5)
	}
	assertBoolPtr(t, "h5.NameHuffman", h5.NameHuffman, false, false)
	assertBoolPtr(t, "h5.ValueHuffman", h5.ValueHuffman, false, true)
}

func TestH2HeadersEmbeddedPriority(t *testing.T) {
	runCase := func(t *testing.T, flags uint8, streamID uint32, padLen int, excl bool, dep uint32, weight int) H2InitialInfo {
		t.Helper()
		var hpBuf bytes.Buffer
		enc := hpack.NewEncoder(&hpBuf)
		_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "example.com"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
		_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/"})

		var payload bytes.Buffer
		if flags&0x08 != 0 {
			payload.WriteByte(byte(padLen))
		}
		if flags&0x20 != 0 {
			var prio [5]byte
			d := dep & 0x7fffffff
			if excl {
				d |= 0x80000000
			}
			binary.BigEndian.PutUint32(prio[0:4], d)
			prio[4] = byte(weight - 1)
			payload.Write(prio[:])
		}
		payload.Write(hpBuf.Bytes())
		if flags&0x08 != 0 && padLen > 0 {
			payload.Write(make([]byte, padLen))
		}

		var wire bytes.Buffer
		wire.WriteString(h2Preface)
		wire.Write([]byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}) // SETTINGS

		pLen := payload.Len()
		var fh [9]byte
		fh[0] = byte(pLen >> 16)
		fh[1] = byte(pLen >> 8)
		fh[2] = byte(pLen)
		fh[3] = 0x01 // HEADERS
		fh[4] = flags
		binary.BigEndian.PutUint32(fh[5:9], streamID)
		wire.Write(fh[:])
		wire.Write(payload.Bytes())

		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		done := make(chan H2InitialInfo, 1)
		sniff := NewH2SniffConn(c1, func(info H2InitialInfo) {
			done <- info
		})

		go func() {
			_, _ = c2.Write(wire.Bytes())
		}()

		buf := make([]byte, 4096)
		for total := 0; total < wire.Len(); {
			n, err := sniff.Read(buf[total:])
			if err != nil {
				t.Fatalf("read failed: %v", err)
			}
			total += n
		}

		select {
		case info := <-done:
			return info
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for H2SniffConn")
			return H2InitialInfo{}
		}
	}

	t.Run("priority_exclusive_chrome_style", func(t *testing.T) {
		info := runCase(t, 0x25, 1, 0, true, 0, 256)
		if info.HeadersStreamID != 1 || info.HeadersFlags != 0x25 {
			t.Fatalf("unexpected headers stream/flags: stream=%d flags=0x%02x", info.HeadersStreamID, info.HeadersFlags)
		}
		if info.HeaderPriority == nil {
			t.Fatalf("expected HeaderPriority to be populated")
		}
		if info.HeaderPriority.StreamID != 1 || !info.HeaderPriority.Exclusive || info.HeaderPriority.DependsOn != 0 || info.HeaderPriority.Weight != 256 {
			t.Fatalf("unexpected HeaderPriority: %+v", *info.HeaderPriority)
		}
		if info.AkamaiFingerprint != "|00|0|m,a,s,p" {
			t.Fatalf("AkamaiFingerprint = %q, want %q", info.AkamaiFingerprint, "|00|0|m,a,s,p")
		}
		if info.Method != "GET" || info.Path != "/" {
			t.Fatalf("headers failed to decode: method=%q path=%q", info.Method, info.Path)
		}
	})

	t.Run("padded_and_priority", func(t *testing.T) {
		info := runCase(t, 0x2c, 3, 2, false, 1, 220)
		if info.HeadersStreamID != 3 || info.HeadersFlags != 0x2c {
			t.Fatalf("unexpected headers stream/flags: stream=%d flags=0x%02x", info.HeadersStreamID, info.HeadersFlags)
		}
		if info.HeaderPriority == nil {
			t.Fatalf("expected HeaderPriority to be populated")
		}
		if info.HeaderPriority.StreamID != 3 || info.HeaderPriority.Exclusive || info.HeaderPriority.DependsOn != 1 || info.HeaderPriority.Weight != 220 {
			t.Fatalf("unexpected HeaderPriority: %+v", *info.HeaderPriority)
		}
		if info.Method != "GET" || info.Authority != "example.com" || len(info.WireHeaders) != 4 {
			t.Fatalf("padded HPACK decode mismatch: %+v", info.WireHeaders)
		}
	})
}

func buildMinimalH2HeadersFrame(streamID uint32) []byte {
	var hpBuf bytes.Buffer
	enc := hpack.NewEncoder(&hpBuf)
	_ = enc.WriteField(hpack.HeaderField{Name: ":method", Value: "GET"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: "example.com"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":scheme", Value: "https"})
	_ = enc.WriteField(hpack.HeaderField{Name: ":path", Value: "/"})

	hLen := hpBuf.Len()
	out := make([]byte, 9+hLen)
	out[0] = byte(hLen >> 16)
	out[1] = byte(hLen >> 8)
	out[2] = byte(hLen)
	out[3] = 0x01 // HEADERS
	out[4] = 0x04 // END_HEADERS
	binary.BigEndian.PutUint32(out[5:9], streamID)
	copy(out[9:], hpBuf.Bytes())
	return out
}

func TestH2FrameSequenceAndCoalescing(t *testing.T) {
	settingsFrame := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
	settingsAckFrame := []byte{0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00}
	wuFrame := []byte{0x00, 0x00, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xef, 0x00, 0x01}
	headersFrame := buildMinimalH2HeadersFrame(1)

	t.Run("coalesced_single_write_with_24B_preface_read", func(t *testing.T) {
		var wire bytes.Buffer
		wire.WriteString(h2Preface)
		wire.Write(settingsFrame)
		wire.Write(wuFrame)
		wire.Write(headersFrame)

		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		done := make(chan H2InitialInfo, 1)
		sniff := NewH2SniffConn(c1, func(info H2InitialInfo) {
			done <- info
		})

		go func() {
			_, _ = c2.Write(wire.Bytes())
		}()

		// Simulate http2.Server reading 24-byte preface first, then 9-byte header, then remainder.
		got := make([]byte, wire.Len())
		if _, err := io.ReadFull(sniff, got[:24]); err != nil {
			t.Fatalf("read preface failed: %v", err)
		}
		if _, err := io.ReadFull(sniff, got[24:33]); err != nil {
			t.Fatalf("read 9B failed: %v", err)
		}
		if _, err := io.ReadFull(sniff, got[33:]); err != nil {
			t.Fatalf("read remainder failed: %v", err)
		}
		if !bytes.Equal(got, wire.Bytes()) {
			t.Fatalf("wire bytes mismatch after buffered preface read")
		}

		var info H2InitialInfo
		select {
		case info = <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for H2SniffConn")
		}

		if info.InitialReadCount != 1 || !info.FramesCoalesced {
			t.Fatalf("expected InitialReadCount=1 and FramesCoalesced=true, got count=%d coalesced=%v", info.InitialReadCount, info.FramesCoalesced)
		}
		if len(info.FrameSequence) != 4 {
			t.Fatalf("expected 4 FrameSequence items, got %d: %+v", len(info.FrameSequence), info.FrameSequence)
		}
		wantTypes := []string{"PREFACE", "SETTINGS", "WINDOW_UPDATE", "HEADERS"}
		for i, wt := range wantTypes {
			if info.FrameSequence[i].Type != wt || info.FrameSequence[i].ReadIndex != 1 {
				t.Fatalf("FrameSequence[%d] = %+v, want type=%s read_index=1", i, info.FrameSequence[i], wt)
			}
		}
		if len(info.ReadChunks) != 1 || len(info.ReadChunks[0].Frames) != 4 {
			t.Fatalf("unexpected ReadChunks: %+v", info.ReadChunks)
		}
	})

	t.Run("split_multiple_writes", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		done := make(chan H2InitialInfo, 1)
		sniff := NewH2SniffConn(c1, func(info H2InitialInfo) {
			done <- info
		})

		chunk1 := append([]byte(h2Preface), settingsFrame...)
		chunk2 := append(append([]byte(nil), wuFrame...), settingsAckFrame...)
		chunk3 := headersFrame
		totalLen := len(chunk1) + len(chunk2) + len(chunk3)

		go func() {
			_, _ = c2.Write(chunk1)
			_, _ = c2.Write(chunk2)
			_, _ = c2.Write(chunk3)
		}()

		got := make([]byte, totalLen)
		if _, err := io.ReadFull(sniff, got); err != nil {
			t.Fatalf("read failed: %v", err)
		}

		var info H2InitialInfo
		select {
		case info = <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for H2SniffConn")
		}

		if info.InitialReadCount != 3 || info.FramesCoalesced {
			t.Fatalf("expected InitialReadCount=3 and FramesCoalesced=false, got count=%d coalesced=%v", info.InitialReadCount, info.FramesCoalesced)
		}
		if len(info.FrameSequence) != 5 {
			t.Fatalf("expected 5 FrameSequence items, got %d: %+v", len(info.FrameSequence), info.FrameSequence)
		}
		wantReads := []int{1, 1, 2, 2, 3}
		wantTypes := []string{"PREFACE", "SETTINGS", "WINDOW_UPDATE", "SETTINGS", "HEADERS"}
		for i := range wantTypes {
			if info.FrameSequence[i].Type != wantTypes[i] || info.FrameSequence[i].ReadIndex != wantReads[i] {
				t.Fatalf("FrameSequence[%d] = %+v, want type=%s read_index=%d", i, info.FrameSequence[i], wantTypes[i], wantReads[i])
			}
		}
		if len(info.ReadChunks) != 3 {
			t.Fatalf("expected 3 ReadChunks, got %d", len(info.ReadChunks))
		}
		if len(info.ReadChunks[1].Frames) != 2 || info.ReadChunks[1].Frames[1] != "SETTINGS(ACK)" {
			t.Fatalf("expected chunk 2 to have SETTINGS(ACK), got %+v", info.ReadChunks[1])
		}
	})

	t.Run("frame_spanning_two_writes", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		done := make(chan H2InitialInfo, 1)
		sniff := NewH2SniffConn(c1, func(info H2InitialInfo) {
			done <- info
		})

		splitAt := len(headersFrame) / 2
		chunk1 := append(append([]byte(h2Preface), settingsFrame...), headersFrame[:splitAt]...)
		chunk2 := headersFrame[splitAt:]

		go func() {
			_, _ = c2.Write(chunk1)
			_, _ = c2.Write(chunk2)
		}()

		got := make([]byte, len(chunk1)+len(chunk2))
		if _, err := io.ReadFull(sniff, got); err != nil {
			t.Fatalf("read failed: %v", err)
		}

		var info H2InitialInfo
		select {
		case info = <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for H2SniffConn")
		}

		if info.InitialReadCount != 2 || info.FramesCoalesced {
			t.Fatalf("expected InitialReadCount=2 and FramesCoalesced=false, got count=%d coalesced=%v", info.InitialReadCount, info.FramesCoalesced)
		}
		last := info.FrameSequence[len(info.FrameSequence)-1]
		if last.Type != "HEADERS" || last.ReadIndex != 1 || last.EndReadIdx != 2 {
			t.Fatalf("expected HEADERS to span reads 1..2, got %+v", last)
		}
	})
}
