package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

const maxClientHelloRecordBytes = 64 * 1024

// PeekConn wraps a net.Conn so that raw ClientHello record bytes can be inspected
// before handing the exact unaltered wire bytes to crypto/tls or an upstream passthrough relay.
type PeekConn struct {
	net.Conn
	mu     sync.Mutex
	replay bytes.Reader
	active bool
}

// NewPeekConn wraps conn for non-destructive ClientHello peeking.
func NewPeekConn(conn net.Conn) *PeekConn {
	return &PeekConn{Conn: conn}
}

// PeekClientHello reads one or more TLS handshake (0x16) records until the full ClientHello
// handshake message is buffered, then arms the replay reader so subsequent Read() calls
// yield those exact raw wire bytes before reading further from the underlying socket.
func (c *PeekConn) PeekClientHello() ([]byte, error) {
	var rawBuf bytes.Buffer
	var hsBytesRead int
	targetHSLen := -1

	for {
		var hdr [5]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return nil, fmt.Errorf("read tls record header: %w", err)
		}
		rawBuf.Write(hdr[:])

		if hdr[0] != 0x16 {
			// Still arm replay so non-TLS bytes aren't lost if caller inspects/handles fallback.
			c.armReplay(rawBuf.Bytes())
			return nil, fmt.Errorf("not a TLS handshake record (content type 0x%02x)", hdr[0])
		}

		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || rawBuf.Len()+recLen > maxClientHelloRecordBytes {
			c.armReplay(rawBuf.Bytes())
			return nil, fmt.Errorf("invalid TLS record length %d", recLen)
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(c.Conn, payload); err != nil {
			rawBuf.Write(payload)
			c.armReplay(rawBuf.Bytes())
			return nil, fmt.Errorf("read tls record payload: %w", err)
		}
		rawBuf.Write(payload)

		if hsBytesRead == 0 {
			if len(payload) < 4 {
				c.armReplay(rawBuf.Bytes())
				return nil, errors.New("handshake fragment too short")
			}
			if payload[0] != 0x01 {
				c.armReplay(rawBuf.Bytes())
				return nil, fmt.Errorf("expected ClientHello (0x01), got 0x%02x", payload[0])
			}
			hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
			targetHSLen = 4 + hsLen
		}
		hsBytesRead += len(payload)

		if targetHSLen > 0 && hsBytesRead >= targetHSLen {
			break
		}
	}

	captured := append([]byte(nil), rawBuf.Bytes()...)
	c.armReplay(captured)
	return captured, nil
}

func (c *PeekConn) armReplay(data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.replay.Reset(data)
	c.active = len(data) > 0
}

// Read replays any peeked bytes first, then transparently reads from the underlying net.Conn.
func (c *PeekConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if c.active {
		n, err := c.replay.Read(p)
		if c.replay.Len() == 0 {
			c.active = false
		}
		c.mu.Unlock()
		if n > 0 {
			return n, nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		return c.Conn.Read(p)
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}
