package inspector

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http2/hpack"
)

const h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

// H2Setting represents a single HTTP/2 SETTINGS parameter from the client's initial SETTINGS frame.
type H2Setting struct {
	ID    uint16 `json:"id"`
	Name  string `json:"name"`
	Value uint32 `json:"value"`
}

// HeaderPair represents a single HTTP header name/value pair in exact wire order.
type HeaderPair struct {
	Name         string `json:"name"`
	Value        string `json:"value"`
	HPACKRepr    string `json:"hpack_repr,omitempty"`
	HPACKIndex   uint64 `json:"hpack_index,omitempty"`
	HPACKTable   string `json:"hpack_table,omitempty"`
	NameHuffman  *bool  `json:"name_huffman,omitempty"`
	ValueHuffman *bool  `json:"value_huffman,omitempty"`
	WireByteLen  int    `json:"wire_byte_len,omitempty"`
}

// H2HeaderPriority captures the RFC 7540 §6.2 priority fields embedded inside a HEADERS frame
// when the PRIORITY (0x20) flag is set.
type H2HeaderPriority struct {
	StreamID  uint32 `json:"stream_id"`
	Exclusive bool   `json:"exclusive"`
	DependsOn uint32 `json:"depends_on"`
	Weight    int    `json:"weight"` // 1..256 (wire byte + 1)
}

// H2InitialInfo stores the dissected initial HTTP/2 client frames and Akamai fingerprint.
type H2InitialInfo struct {
	PrefaceSeen           bool              `json:"preface_seen"`
	Settings              []H2Setting       `json:"settings"`
	WindowUpdateIncrement uint32            `json:"window_update_increment"`
	Priorities            []string          `json:"priorities,omitempty"`
	HeadersStreamID       uint32            `json:"headers_stream_id,omitempty"`
	HeadersFlags          uint8             `json:"headers_flags,omitempty"`
	HeaderPriority        *H2HeaderPriority `json:"header_priority,omitempty"`
	PseudoHeaderOrder     []string          `json:"pseudo_header_order"`
	WireHeaders           []HeaderPair      `json:"wire_headers,omitempty"`
	HPACKTableSizeUpdates []uint64          `json:"hpack_table_size_updates,omitempty"`
	HPACKRawLen           int               `json:"hpack_raw_len,omitempty"`
	Headers               map[string]string `json:"headers,omitempty"`
	Method                string            `json:"method,omitempty"`
	Authority             string            `json:"authority,omitempty"`
	Scheme                string            `json:"scheme,omitempty"`
	Path                  string            `json:"path,omitempty"`
	UserAgent             string            `json:"user_agent,omitempty"`
	AkamaiFingerprint     string            `json:"akamai_fingerprint"`
}

// H2SniffConn wraps a decrypted TLS net.Conn to passively inspect the initial HTTP/2
// preface, SETTINGS, WINDOW_UPDATE, PRIORITY, and first HEADERS frame without blocking or altering reads.
type H2SniffConn struct {
	net.Conn

	mu          sync.Mutex
	buf         bytes.Buffer
	prefaceDone bool
	headerBuf   bytes.Buffer
	headerFlags uint8
	headerReady bool
	completed   bool
	info        H2InitialInfo
	onComplete  func(H2InitialInfo)
	emitted     bool
}

// NewH2SniffConn creates a transparent HTTP/2 frame inspector around an established TLS connection.
func NewH2SniffConn(conn net.Conn, onComplete func(H2InitialInfo)) *H2SniffConn {
	return &H2SniffConn{
		Conn:       conn,
		onComplete: onComplete,
		info: H2InitialInfo{
			Headers: make(map[string]string),
		},
	}
}

// Read forwards reads transparently from the underlying conn and feeds initial bytes to the passive H2 parser.
func (c *H2SniffConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.feed(p[:n])
	}
	return n, err
}

// ConnectionState forwards TLS connection state if the underlying net.Conn provides it.
func (c *H2SniffConn) ConnectionState() tls.ConnectionState {
	type tlsStater interface {
		ConnectionState() tls.ConnectionState
	}
	if s, ok := c.Conn.(tlsStater); ok {
		return s.ConnectionState()
	}
	return tls.ConnectionState{}
}

// Info returns a snapshot of the parsed HTTP/2 initial info.
func (c *H2SniffConn) Info() H2InitialInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.info
}

func (c *H2SniffConn) feed(data []byte) {
	c.mu.Lock()
	if c.completed {
		c.mu.Unlock()
		return
	}
	c.buf.Write(data)
	c.parseAvailableLocked()
	emit := c.completed && !c.emitted && c.onComplete != nil
	var snapshot H2InitialInfo
	if emit {
		c.emitted = true
		snapshot = c.info
	}
	c.mu.Unlock()

	if emit {
		c.onComplete(snapshot)
	}
}

func (c *H2SniffConn) parseAvailableLocked() {
	if !c.prefaceDone {
		if c.buf.Len() < len(h2Preface) {
			return
		}
		if string(c.buf.Bytes()[:len(h2Preface)]) != h2Preface {
			c.completed = true
			return
		}
		c.buf.Next(len(h2Preface))
		c.prefaceDone = true
		c.info.PrefaceSeen = true
	}

	for c.buf.Len() >= 9 {
		hdr := c.buf.Bytes()[:9]
		length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		frameType := hdr[3]
		flags := hdr[4]
		streamID := binary.BigEndian.Uint32(hdr[5:9]) & 0x7fffffff

		if c.buf.Len() < 9+length {
			return
		}
		c.buf.Next(9)
		payload := make([]byte, length)
		_, _ = c.buf.Read(payload)

		switch frameType {
		case 0x04: // SETTINGS
			if flags&0x01 == 0 && len(c.info.Settings) == 0 && length%6 == 0 {
				for i := 0; i < length; i += 6 {
					id := binary.BigEndian.Uint16(payload[i : i+2])
					val := binary.BigEndian.Uint32(payload[i+2 : i+6])
					c.info.Settings = append(c.info.Settings, H2Setting{
						ID:    id,
						Name:  H2SettingName(id),
						Value: val,
					})
				}
			}

		case 0x08: // WINDOW_UPDATE
			if streamID == 0 && length == 4 && c.info.WindowUpdateIncrement == 0 {
				c.info.WindowUpdateIncrement = binary.BigEndian.Uint32(payload) & 0x7fffffff
			}

		case 0x02: // PRIORITY
			if length == 5 {
				dep := binary.BigEndian.Uint32(payload[0:4])
				excl := 0
				if dep&0x80000000 != 0 {
					excl = 1
				}
				dep &= 0x7fffffff
				weight := int(payload[4]) + 1
				c.info.Priorities = append(c.info.Priorities, fmt.Sprintf("%d:%d:%d:%d", streamID, excl, dep, weight))
			}

		case 0x01: // HEADERS
			c.headerFlags = flags
			c.info.HeadersStreamID = streamID
			c.info.HeadersFlags = flags
			p := payload
			var padLen int
			if flags&0x08 != 0 && len(p) > 0 { // PADDED
				padLen = int(p[0])
				p = p[1:]
			}
			if flags&0x20 != 0 && len(p) >= 5 { // PRIORITY
				dep := binary.BigEndian.Uint32(p[0:4])
				c.info.HeaderPriority = &H2HeaderPriority{
					StreamID:  streamID,
					Exclusive: dep&0x80000000 != 0,
					DependsOn: dep & 0x7fffffff,
					Weight:    int(p[4]) + 1,
				}
				p = p[5:]
			}
			if padLen > 0 && padLen <= len(p) {
				p = p[:len(p)-padLen]
			}
			c.headerBuf.Write(p)
			if flags&0x04 != 0 { // END_HEADERS
				c.decodeHeadersLocked()
				c.headerReady = true
				c.finalizeFingerprintLocked()
				c.completed = true
				return
			}

		case 0x09: // CONTINUATION
			c.headerBuf.Write(payload)
			if flags&0x04 != 0 {
				c.decodeHeadersLocked()
				c.headerReady = true
				c.finalizeFingerprintLocked()
				c.completed = true
				return
			}
		}
	}
}

func (c *H2SniffConn) decodeHeadersLocked() {
	if c.headerBuf.Len() == 0 {
		return
	}
	rawHPACK := c.headerBuf.Bytes()
	c.info.HPACKRawLen = len(rawHPACK)
	dec := hpack.NewDecoder(65536, func(f hpack.HeaderField) {
		c.info.WireHeaders = append(c.info.WireHeaders, HeaderPair{
			Name:  f.Name,
			Value: f.Value,
		})
		if strings.HasPrefix(f.Name, ":") {
			c.info.PseudoHeaderOrder = append(c.info.PseudoHeaderOrder, f.Name)
			switch f.Name {
			case ":method":
				c.info.Method = f.Value
			case ":authority":
				c.info.Authority = f.Value
			case ":scheme":
				c.info.Scheme = f.Value
			case ":path":
				c.info.Path = f.Value
			}
		} else {
			if strings.EqualFold(f.Name, "user-agent") {
				c.info.UserAgent = f.Value
			}
			c.info.Headers[f.Name] = f.Value
		}
	})
	_, _ = dec.Write(rawHPACK)
	_ = dec.Close()

	entries, tableUpdates, err := parseHPACKWireEntries(rawHPACK)
	if len(tableUpdates) > 0 {
		c.info.HPACKTableSizeUpdates = tableUpdates
	}
	if err == nil && len(entries) == len(c.info.WireHeaders) {
		for i, ent := range entries {
			c.info.WireHeaders[i].HPACKRepr = ent.repr
			c.info.WireHeaders[i].HPACKIndex = ent.index
			c.info.WireHeaders[i].HPACKTable = ent.table
			c.info.WireHeaders[i].NameHuffman = ent.nameHuffman
			c.info.WireHeaders[i].ValueHuffman = ent.valueHuffman
			c.info.WireHeaders[i].WireByteLen = ent.byteLen
		}
	}
}

type hpackWireEntry struct {
	repr         string
	index        uint64
	table        string
	nameHuffman  *bool
	valueHuffman *bool
	byteLen      int
}

func boolPtr(b bool) *bool {
	v := b
	return &v
}

func hpackTableName(idx uint64) string {
	if idx == 0 {
		return ""
	}
	if idx <= 61 {
		return "static"
	}
	return "dynamic"
}

func readHPACKInt(b []byte, prefixBits uint8) (uint64, []byte, error) {
	if len(b) == 0 {
		return 0, nil, io.ErrUnexpectedEOF
	}
	mask := byte((1 << prefixBits) - 1)
	val := uint64(b[0] & mask)
	rest := b[1:]
	if val < uint64(mask) {
		return val, rest, nil
	}
	var shift uint
	for {
		if len(rest) == 0 {
			return 0, nil, io.ErrUnexpectedEOF
		}
		if shift > 56 {
			return 0, nil, errors.New("hpack integer overflow")
		}
		oct := rest[0]
		rest = rest[1:]
		val += uint64(oct&0x7f) << shift
		if oct&0x80 == 0 {
			return val, rest, nil
		}
		shift += 7
	}
}

func readHPACKStringMeta(b []byte) (huffman bool, rawLen int, rest []byte, err error) {
	if len(b) == 0 {
		return false, 0, nil, io.ErrUnexpectedEOF
	}
	huffman = b[0]&0x80 != 0
	length, next, err := readHPACKInt(b, 7)
	if err != nil {
		return false, 0, nil, err
	}
	if length > uint64(len(next)) {
		return false, 0, nil, io.ErrUnexpectedEOF
	}
	rawLen = int(length)
	return huffman, rawLen, next[rawLen:], nil
}

func parseLiteralHPACKEntry(cur []byte, prefixBits uint8, repr string) (hpackWireEntry, []byte, error) {
	startLen := len(cur)
	idx, next, err := readHPACKInt(cur, prefixBits)
	if err != nil {
		return hpackWireEntry{}, nil, err
	}
	var nameHuff *bool
	if idx == 0 {
		nh, _, afterName, err := readHPACKStringMeta(next)
		if err != nil {
			return hpackWireEntry{}, nil, err
		}
		nameHuff = boolPtr(nh)
		next = afterName
	}
	vh, _, afterVal, err := readHPACKStringMeta(next)
	if err != nil {
		return hpackWireEntry{}, nil, err
	}
	return hpackWireEntry{
		repr:         repr,
		index:        idx,
		table:        hpackTableName(idx),
		nameHuffman:  nameHuff,
		valueHuffman: boolPtr(vh),
		byteLen:      startLen - len(afterVal),
	}, afterVal, nil
}

func parseHPACKWireEntries(raw []byte) ([]hpackWireEntry, []uint64, error) {
	var entries []hpackWireEntry
	var tableUpdates []uint64
	cur := raw
	for len(cur) > 0 {
		startLen := len(cur)
		first := cur[0]
		switch {
		case first&0x80 != 0:
			// RFC 7541 §6.1: Indexed Header Field Representation
			idx, next, err := readHPACKInt(cur, 7)
			if err != nil {
				return entries, tableUpdates, err
			}
			if idx == 0 {
				return entries, tableUpdates, errors.New("invalid hpack indexed header index 0")
			}
			entries = append(entries, hpackWireEntry{
				repr:    "indexed",
				index:   idx,
				table:   hpackTableName(idx),
				byteLen: startLen - len(next),
			})
			cur = next

		case first&0xc0 == 0x40:
			// RFC 7541 §6.2.1: Literal Header Field with Incremental Indexing
			ent, next, err := parseLiteralHPACKEntry(cur, 6, "literal_incremental")
			if err != nil {
				return entries, tableUpdates, err
			}
			entries = append(entries, ent)
			cur = next

		case first&0xe0 == 0x20:
			// RFC 7541 §6.3: Dynamic Table Size Update
			sz, next, err := readHPACKInt(cur, 5)
			if err != nil {
				return entries, tableUpdates, err
			}
			tableUpdates = append(tableUpdates, sz)
			cur = next

		case first&0xf0 == 0x10:
			// RFC 7541 §6.2.3: Literal Header Field Never Indexed
			ent, next, err := parseLiteralHPACKEntry(cur, 4, "literal_never_indexed")
			if err != nil {
				return entries, tableUpdates, err
			}
			entries = append(entries, ent)
			cur = next

		default:
			// RFC 7541 §6.2.2: Literal Header Field without Indexing (0000xxxx)
			ent, next, err := parseLiteralHPACKEntry(cur, 4, "literal_without_indexing")
			if err != nil {
				return entries, tableUpdates, err
			}
			entries = append(entries, ent)
			cur = next
		}
	}
	return entries, tableUpdates, nil
}

// ParseHTTP1WireHeaders parses an HTTP/1.x request header block (including request line)
// into HeaderPair entries in exact wire order, preserving original header casing.
func ParseHTTP1WireHeaders(raw []byte) []HeaderPair {
	lines := strings.Split(string(raw), "\n")
	if len(lines) <= 1 {
		return nil
	}
	var pairs []HeaderPair
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		pairs = append(pairs, HeaderPair{
			Name:  strings.TrimSpace(line[:colon]),
			Value: strings.TrimSpace(line[colon+1:]),
		})
	}
	return pairs
}

func (c *H2SniffConn) finalizeFingerprintLocked() {
	c.info.AkamaiFingerprint = ComputeAkamaiH2Fingerprint(&c.info)
}

// ComputeAkamaiH2Fingerprint computes the canonical Akamai HTTP/2 fingerprint string:
// <settings_id:val;...>|<window_update>|<priority_or_0>|<pseudo_header_initials>
func ComputeAkamaiH2Fingerprint(info *H2InitialInfo) string {
	if info == nil || !info.PrefaceSeen {
		return ""
	}
	var settingsParts []string
	for _, s := range info.Settings {
		settingsParts = append(settingsParts, fmt.Sprintf("%d:%d", s.ID, s.Value))
	}
	settingsStr := strings.Join(settingsParts, ";")

	wuStr := "00"
	if info.WindowUpdateIncrement > 0 {
		wuStr = strconv.FormatUint(uint64(info.WindowUpdateIncrement), 10)
	}

	prioStr := "0"
	if len(info.Priorities) > 0 {
		prioStr = strings.Join(info.Priorities, ",")
	}

	var phParts []string
	for _, ph := range info.PseudoHeaderOrder {
		switch ph {
		case ":method":
			phParts = append(phParts, "m")
		case ":authority":
			phParts = append(phParts, "a")
		case ":scheme":
			phParts = append(phParts, "s")
		case ":path":
			phParts = append(phParts, "p")
		}
	}
	phStr := strings.Join(phParts, ",")

	return fmt.Sprintf("%s|%s|%s|%s", settingsStr, wuStr, prioStr, phStr)
}

// H2SettingName returns the RFC 7540/9113 HTTP/2 SETTINGS identifier name.
func H2SettingName(id uint16) string {
	switch id {
	case 1:
		return "HEADER_TABLE_SIZE"
	case 2:
		return "ENABLE_PUSH"
	case 3:
		return "MAX_CONCURRENT_STREAMS"
	case 4:
		return "INITIAL_WINDOW_SIZE"
	case 5:
		return "MAX_FRAME_SIZE"
	case 6:
		return "MAX_HEADER_LIST_SIZE"
	case 8:
		return "ENABLE_CONNECT_PROTOCOL"
	case 9:
		return "NO_RFC7540_PRIORITIES"
	default:
		return fmt.Sprintf("SETTING_0x%04x", id)
	}
}
