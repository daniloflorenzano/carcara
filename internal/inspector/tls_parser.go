package inspector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// FieldSpan maps a parsed protocol field or extension to its byte range in RawBytes.
type FieldSpan struct {
	Path   string `json:"path"`
	Label  string `json:"label"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

// CipherSuiteInfo describes one parsed TLS cipher suite entry.
type CipherSuiteInfo struct {
	ID       uint16 `json:"id"`
	Hex      string `json:"hex"`
	Name     string `json:"name"`
	IsGREASE bool   `json:"is_grease"`
}

// ExtensionInfo describes one parsed TLS ClientHello extension.
type ExtensionInfo struct {
	ID         uint16 `json:"id"`
	Hex        string `json:"hex"`
	Name       string `json:"name"`
	IsGREASE   bool   `json:"is_grease"`
	DataLength int    `json:"data_length"`
	SpanOffset int    `json:"span_offset"`
	SpanLength int    `json:"span_length"`
	Summary    string `json:"summary,omitempty"`
}

// NamedGroupInfo describes a named group in supported_groups or key_share.
type NamedGroupInfo struct {
	ID        uint16 `json:"id"`
	Hex       string `json:"hex"`
	Name      string `json:"name"`
	IsGREASE  bool   `json:"is_grease"`
	IsPQC     bool   `json:"is_pqc"`
	KeyLength int    `json:"key_length,omitempty"`
}

// SignatureAlgInfo describes a signature algorithm entry.
type SignatureAlgInfo struct {
	ID       uint16 `json:"id"`
	Hex      string `json:"hex"`
	Name     string `json:"name"`
	IsGREASE bool   `json:"is_grease"`
}

// PQCInfo summarizes Post-Quantum Cryptography readiness in ClientHello.
type PQCInfo struct {
	Supported       bool     `json:"supported"`
	KeyShareSent    bool     `json:"key_share_sent"`
	PrimaryGroup    string   `json:"primary_group,omitempty"`
	SupportedGroups []string `json:"supported_groups"`
	KeyShareGroups  []string `json:"key_share_groups"`
}

// ClientHelloInfo contains all dissected fields of a raw TLS ClientHello.
type ClientHelloInfo struct {
	RawLength             int                `json:"raw_length"`
	RecordVersion         uint16             `json:"record_version"`
	RecordVersionHex      string             `json:"record_version_hex"`
	ClientVersion         uint16             `json:"client_version"`
	ClientVersionHex      string             `json:"client_version_hex"`
	MaxVersion            uint16             `json:"max_version"`
	MaxVersionHex         string             `json:"max_version_hex"`
	MaxVersionName        string             `json:"max_version_name"`
	SessionIDLength       int                `json:"session_id_length"`
	SNI                   string             `json:"sni"`
	SNIType               string             `json:"sni_type"` // "d" (domain) or "i" (ip/none)
	CipherSuites          []CipherSuiteInfo  `json:"cipher_suites"`
	CompressionMethods    []uint8            `json:"compression_methods"`
	Extensions            []ExtensionInfo    `json:"extensions"`
	SupportedGroups       []NamedGroupInfo   `json:"supported_groups"`
	KeyShareGroups        []NamedGroupInfo   `json:"key_share_groups"`
	SignatureAlgorithms   []SignatureAlgInfo `json:"signature_algorithms"`
	SupportedVersions     []uint16           `json:"supported_versions"`
	SupportedVersionsHex  []string           `json:"supported_versions_hex"`
	ALPN                  []string           `json:"alpn"`
	CertCompressionAlgs   []string           `json:"cert_compression_algs"`
	PSKKeyExchangeModes   []uint8            `json:"psk_key_exchange_modes"`
	PSKPresent            bool               `json:"psk_present"`
	PSKIdentitiesCount    int                `json:"psk_identities_count"`
	EarlyDataPresent      bool               `json:"early_data_present"`
	SessionTicketPresent  bool               `json:"session_ticket_present"`
	SessionTicketLen      int                `json:"session_ticket_len"`
	ALPSPresent           bool               `json:"alps_present"`
	ALPSCodepoint         string             `json:"alps_codepoint,omitempty"`
	ECHPresent            bool               `json:"ech_present"`
	GREASEPresent         bool               `json:"grease_present"`
	GREASECount           int                `json:"grease_count"`
	PQC                   PQCInfo            `json:"pqc"`
	Spans                 []FieldSpan        `json:"spans"`
	FragmentedRecordCount int                `json:"fragmented_record_count"`
}

// IsGREASE returns true if v conforms to RFC 8701 GREASE pattern (0x?a?a where high==low byte).
func IsGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

// IsPQCGroup returns true if the TLS NamedGroup ID represents a Post-Quantum / hybrid KEM group.
func IsPQCGroup(id uint16) bool {
	switch id {
	case 0x11ec, // X25519MLKEM768 (IANA)
		0x11eb, // SecP256r1MLKEM768
		0x11ed, // SecP384r1MLKEM1024
		0x6399, // X25519Kyber768Draft00
		0x639a, // X25519Kyber512Draft00
		0xfe30, // X25519Kyber768Draft00Old
		0xfe31, // P256Kyber768Draft00
		0x0200, // MLKEM512
		0x0201, // MLKEM768
		0x0202: // MLKEM1024
		return true
	default:
		return false
	}
}

// ParseClientHello parses a raw TLS ClientHello record sequence from wire bytes.
func ParseClientHello(raw []byte) (*ClientHelloInfo, error) {
	if len(raw) < 9 {
		return nil, errors.New("tls record too short")
	}

	// Reassemble one or more consecutive Handshake (0x16) records covering the first handshake message.
	var handshakeBuf []byte
	type recSlice struct {
		rawOffset int
		hsStart   int
		length    int
	}
	var slices []recSlice
	pos := 0
	recordCount := 0
	var firstRecordVersion uint16
	targetHandshakeLen := -1

	for pos+5 <= len(raw) {
		ct := raw[pos]
		if ct != 0x16 {
			if recordCount == 0 {
				return nil, fmt.Errorf("expected TLS Handshake record 0x16, got 0x%02x", ct)
			}
			break
		}
		recVer := binary.BigEndian.Uint16(raw[pos+1 : pos+3])
		recLen := int(binary.BigEndian.Uint16(raw[pos+3 : pos+5]))
		if pos+5+recLen > len(raw) {
			return nil, fmt.Errorf("truncated TLS record: need %d bytes, have %d", pos+5+recLen, len(raw))
		}
		if recordCount == 0 {
			firstRecordVersion = recVer
		}
		hsStart := len(handshakeBuf)
		payload := raw[pos+5 : pos+5+recLen]
		handshakeBuf = append(handshakeBuf, payload...)
		slices = append(slices, recSlice{
			rawOffset: pos + 5,
			hsStart:   hsStart,
			length:    recLen,
		})
		recordCount++
		pos += 5 + recLen

		if targetHandshakeLen < 0 && len(handshakeBuf) >= 4 {
			hsLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
			targetHandshakeLen = 4 + hsLen
		}
		if targetHandshakeLen > 0 && len(handshakeBuf) >= targetHandshakeLen {
			break
		}
	}

	if len(handshakeBuf) < 42 {
		return nil, errors.New("handshake payload too short for ClientHello")
	}
	if handshakeBuf[0] != 0x01 {
		return nil, fmt.Errorf("expected ClientHello (0x01), got 0x%02x", handshakeBuf[0])
	}

	hsLen := int(handshakeBuf[1])<<16 | int(handshakeBuf[2])<<8 | int(handshakeBuf[3])
	if 4+hsLen > len(handshakeBuf) {
		return nil, fmt.Errorf("truncated ClientHello handshake body: need %d, have %d", 4+hsLen, len(handshakeBuf))
	}
	hs := handshakeBuf[:4+hsLen]

	mapOffset := func(hsOff int) int {
		for _, s := range slices {
			if hsOff >= s.hsStart && hsOff < s.hsStart+s.length {
				return s.rawOffset + (hsOff - s.hsStart)
			}
		}
		return hsOff
	}

	info := &ClientHelloInfo{
		RawLength:             len(raw),
		RecordVersion:         firstRecordVersion,
		RecordVersionHex:      fmt.Sprintf("0x%04x", firstRecordVersion),
		FragmentedRecordCount: recordCount,
	}

	addSpan := func(path, label string, hsOff, length int) {
		if length <= 0 {
			return
		}
		info.Spans = append(info.Spans, FieldSpan{
			Path:   path,
			Label:  label,
			Offset: mapOffset(hsOff),
			Length: length,
		})
	}

	info.Spans = append(info.Spans,
		FieldSpan{Path: "tls.record_header", Label: "TLS Record Header", Offset: 0, Length: 5},
	)
	addSpan("tls.handshake_header", "ClientHello Handshake Header", 0, 4)

	cursor := 4
	info.ClientVersion = binary.BigEndian.Uint16(hs[cursor : cursor+2])
	info.ClientVersionHex = fmt.Sprintf("0x%04x", info.ClientVersion)
	addSpan("tls.client_version", fmt.Sprintf("Client Version (%s)", info.ClientVersionHex), cursor, 2)
	cursor += 2

	addSpan("tls.random", "Client Random (32 bytes)", cursor, 32)
	cursor += 32

	if cursor >= len(hs) {
		return nil, errors.New("unexpected end before session_id")
	}
	sessIDLen := int(hs[cursor])
	if cursor+1+sessIDLen > len(hs) {
		return nil, errors.New("truncated session_id")
	}
	info.SessionIDLength = sessIDLen
	addSpan("tls.session_id", fmt.Sprintf("Session ID (%d bytes)", sessIDLen), cursor, 1+sessIDLen)
	cursor += 1 + sessIDLen

	if cursor+2 > len(hs) {
		return nil, errors.New("truncated cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(hs[cursor : cursor+2]))
	if csLen%2 != 0 || cursor+2+csLen > len(hs) {
		return nil, errors.New("invalid cipher_suites length")
	}
	addSpan("tls.cipher_suites", fmt.Sprintf("Cipher Suites (%d suites)", csLen/2), cursor, 2+csLen)
	csStart := cursor + 2
	for i := 0; i < csLen; i += 2 {
		id := binary.BigEndian.Uint16(hs[csStart+i : csStart+i+2])
		grease := IsGREASE(id)
		if grease {
			info.GREASEPresent = true
			info.GREASECount++
		}
		name := CipherSuiteName(id)
		info.CipherSuites = append(info.CipherSuites, CipherSuiteInfo{
			ID:       id,
			Hex:      fmt.Sprintf("0x%04x", id),
			Name:     name,
			IsGREASE: grease,
		})
		addSpan(fmt.Sprintf("tls.cipher_suites.%d", i/2), fmt.Sprintf("Cipher Suite: %s (0x%04x)", name, id), csStart+i, 2)
	}
	cursor += 2 + csLen

	if cursor >= len(hs) {
		return nil, errors.New("truncated compression_methods length")
	}
	compLen := int(hs[cursor])
	if cursor+1+compLen > len(hs) {
		return nil, errors.New("truncated compression_methods")
	}
	addSpan("tls.compression_methods", fmt.Sprintf("Compression Methods (%d)", compLen), cursor, 1+compLen)
	for i := 0; i < compLen; i++ {
		info.CompressionMethods = append(info.CompressionMethods, hs[cursor+1+i])
	}
	cursor += 1 + compLen

	// Extensions are optional in legacy TLS, required for modern TLS 1.2/1.3.
	if cursor+2 <= len(hs) {
		extTotalLen := int(binary.BigEndian.Uint16(hs[cursor : cursor+2]))
		if cursor+2+extTotalLen > len(hs) {
			return nil, errors.New("truncated extensions block")
		}
		addSpan("tls.extensions", fmt.Sprintf("Extensions (%d bytes)", extTotalLen), cursor, 2+extTotalLen)
		extEnd := cursor + 2 + extTotalLen
		cursor += 2
		extIndex := 0

		for cursor+4 <= extEnd {
			extID := binary.BigEndian.Uint16(hs[cursor : cursor+2])
			extLen := int(binary.BigEndian.Uint16(hs[cursor+2 : cursor+4]))
			if cursor+4+extLen > extEnd {
				return nil, fmt.Errorf("truncated extension 0x%04x", extID)
			}
			extData := hs[cursor+4 : cursor+4+extLen]
			grease := IsGREASE(extID)
			if grease {
				info.GREASEPresent = true
				info.GREASECount++
			}
			extName := ExtensionName(extID)
			spanOff := mapOffset(cursor)
			spanLen := 4 + extLen

			extInfo := ExtensionInfo{
				ID:         extID,
				Hex:        fmt.Sprintf("0x%04x", extID),
				Name:       extName,
				IsGREASE:   grease,
				DataLength: extLen,
				SpanOffset: spanOff,
				SpanLength: spanLen,
			}

			extPath := fmt.Sprintf("tls.extensions.%d", extIndex)
			parseExtensionBody(extID, extData, info, &extInfo)
			addSpan(extPath, fmt.Sprintf("Extension: %s (0x%04x, %dB)", extName, extID, extLen), cursor, spanLen)
			addSpan("tls.ext."+extName, fmt.Sprintf("Extension: %s", extName), cursor, spanLen)

			info.Extensions = append(info.Extensions, extInfo)
			cursor += 4 + extLen
			extIndex++
		}
	}

	// Determine effective max TLS version
	info.MaxVersion = info.ClientVersion
	for _, v := range info.SupportedVersions {
		if !IsGREASE(v) && v > info.MaxVersion {
			info.MaxVersion = v
		}
	}
	info.MaxVersionHex = fmt.Sprintf("0x%04x", info.MaxVersion)
	info.MaxVersionName = TLSVersionName(info.MaxVersion)

	// Determine SNI Type
	if info.SNI == "" || net.ParseIP(info.SNI) != nil {
		info.SNIType = "i"
	} else {
		info.SNIType = "d"
	}

	// Build PQC summary
	for _, g := range info.SupportedGroups {
		if g.IsGREASE {
			info.PQC.SupportedGroups = append(info.PQC.SupportedGroups, "GREASE")
		} else {
			info.PQC.SupportedGroups = append(info.PQC.SupportedGroups, g.Name)
			if g.IsPQC {
				info.PQC.Supported = true
				if info.PQC.PrimaryGroup == "" {
					info.PQC.PrimaryGroup = g.Name
				}
			}
		}
	}
	for _, g := range info.KeyShareGroups {
		if g.IsGREASE {
			info.PQC.KeyShareGroups = append(info.PQC.KeyShareGroups, "GREASE")
		} else {
			info.PQC.KeyShareGroups = append(info.PQC.KeyShareGroups, g.Name)
			if g.IsPQC {
				info.PQC.KeyShareSent = true
				if info.PQC.PrimaryGroup == "" {
					info.PQC.PrimaryGroup = g.Name
				}
			}
		}
	}

	return info, nil
}

func parseExtensionBody(extID uint16, data []byte, info *ClientHelloInfo, ext *ExtensionInfo) {
	switch extID {
	case 0x0000: // server_name
		if len(data) >= 5 {
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			if 2+listLen <= len(data) {
				p := 2
				for p+3 <= 2+listLen {
					nameType := data[p]
					nameLen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
					if p+3+nameLen <= 2+listLen {
						if nameType == 0x00 {
							info.SNI = string(data[p+3 : p+3+nameLen])
							ext.Summary = info.SNI
							break
						}
					}
					p += 3 + nameLen
				}
			}
		}

	case 0x000a: // supported_groups
		if len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			if 2+listLen <= len(data) {
				var names []string
				for p := 2; p+2 <= 2+listLen; p += 2 {
					id := binary.BigEndian.Uint16(data[p : p+2])
					grease := IsGREASE(id)
					if grease {
						info.GREASEPresent = true
						info.GREASECount++
					}
					name := NamedGroupName(id)
					info.SupportedGroups = append(info.SupportedGroups, NamedGroupInfo{
						ID:       id,
						Hex:      fmt.Sprintf("0x%04x", id),
						Name:     name,
						IsGREASE: grease,
						IsPQC:    IsPQCGroup(id),
					})
					names = append(names, name)
				}
				ext.Summary = strings.Join(names, ", ")
			}
		}

	case 0x000d: // signature_algorithms
		if len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			if 2+listLen <= len(data) {
				for p := 2; p+2 <= 2+listLen; p += 2 {
					id := binary.BigEndian.Uint16(data[p : p+2])
					grease := IsGREASE(id)
					info.SignatureAlgorithms = append(info.SignatureAlgorithms, SignatureAlgInfo{
						ID:       id,
						Hex:      fmt.Sprintf("0x%04x", id),
						Name:     SignatureAlgName(id),
						IsGREASE: grease,
					})
				}
				ext.Summary = fmt.Sprintf("%d algorithms", len(info.SignatureAlgorithms))
			}
		}

	case 0x0010: // application_layer_protocol_negotiation
		if len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			if 2+listLen <= len(data) {
				p := 2
				for p < 2+listLen {
					protoLen := int(data[p])
					p++
					if p+protoLen <= 2+listLen {
						info.ALPN = append(info.ALPN, string(data[p:p+protoLen]))
					}
					p += protoLen
				}
				ext.Summary = strings.Join(info.ALPN, ", ")
			}
		}

	case 0x001b: // compress_certificate
		if len(data) >= 1 {
			listLen := int(data[0])
			if 1+listLen <= len(data) {
				for p := 1; p+2 <= 1+listLen; p += 2 {
					algID := binary.BigEndian.Uint16(data[p : p+2])
					info.CertCompressionAlgs = append(info.CertCompressionAlgs, CertCompressionName(algID))
				}
				ext.Summary = strings.Join(info.CertCompressionAlgs, ", ")
			}
		}

	case 0x0023: // session_ticket
		info.SessionTicketPresent = true
		info.SessionTicketLen = len(data)
		ext.Summary = fmt.Sprintf("%d bytes", len(data))

	case 0x0029: // pre_shared_key
		info.PSKPresent = true
		if len(data) >= 2 {
			idListLen := int(binary.BigEndian.Uint16(data[0:2]))
			if 2+idListLen <= len(data) {
				p := 2
				count := 0
				for p+2 <= 2+idListLen {
					idLen := int(binary.BigEndian.Uint16(data[p : p+2]))
					p += 2 + idLen + 4 // identity + obfuscated_ticket_age
					count++
				}
				info.PSKIdentitiesCount = count
			}
		}
		ext.Summary = fmt.Sprintf("%d identity(ies)", max(1, info.PSKIdentitiesCount))

	case 0x002a: // early_data
		info.EarlyDataPresent = true
		ext.Summary = "0-RTT enabled"

	case 0x002b: // supported_versions
		if len(data) >= 1 {
			listLen := int(data[0])
			if 1+listLen <= len(data) {
				var names []string
				for p := 1; p+2 <= 1+listLen; p += 2 {
					v := binary.BigEndian.Uint16(data[p : p+2])
					if IsGREASE(v) {
						info.GREASEPresent = true
						info.GREASECount++
						names = append(names, "GREASE")
					} else {
						names = append(names, TLSVersionName(v))
					}
					info.SupportedVersions = append(info.SupportedVersions, v)
					info.SupportedVersionsHex = append(info.SupportedVersionsHex, fmt.Sprintf("0x%04x", v))
				}
				ext.Summary = strings.Join(names, ", ")
			}
		}

	case 0x002d: // psk_key_exchange_modes
		if len(data) >= 1 {
			mLen := int(data[0])
			if 1+mLen <= len(data) {
				info.PSKKeyExchangeModes = append(info.PSKKeyExchangeModes, data[1:1+mLen]...)
				var modes []string
				for _, m := range info.PSKKeyExchangeModes {
					switch m {
					case 0:
						modes = append(modes, "psk_ke")
					case 1:
						modes = append(modes, "psk_dhe_ke")
					default:
						modes = append(modes, fmt.Sprintf("0x%02x", m))
					}
				}
				ext.Summary = strings.Join(modes, ", ")
			}
		}

	case 0x0033: // key_share
		if len(data) >= 2 {
			listLen := int(binary.BigEndian.Uint16(data[0:2]))
			if 2+listLen <= len(data) {
				var names []string
				p := 2
				for p+4 <= 2+listLen {
					grp := binary.BigEndian.Uint16(data[p : p+2])
					keyLen := int(binary.BigEndian.Uint16(data[p+2 : p+4]))
					grease := IsGREASE(grp)
					if grease {
						info.GREASEPresent = true
						info.GREASECount++
					}
					name := NamedGroupName(grp)
					info.KeyShareGroups = append(info.KeyShareGroups, NamedGroupInfo{
						ID:        grp,
						Hex:       fmt.Sprintf("0x%04x", grp),
						Name:      name,
						IsGREASE:  grease,
						IsPQC:     IsPQCGroup(grp),
						KeyLength: keyLen,
					})
					names = append(names, fmt.Sprintf("%s(%dB)", name, keyLen))
					p += 4 + keyLen
				}
				ext.Summary = strings.Join(names, ", ")
			}
		}

	case 0x4469, 0x44cd: // application_settings (ALPS) / application_settings_new
		info.ALPSPresent = true
		info.ALPSCodepoint = fmt.Sprintf("0x%04x", extID)
		ext.Summary = fmt.Sprintf("ALPS (%s)", info.ALPSCodepoint)

	case 0xfe0d: // encrypted_client_hello
		info.ECHPresent = true
		ext.Summary = fmt.Sprintf("ECH (%dB)", len(data))
	}
}

// TLSVersionName returns human-readable TLS version.
func TLSVersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	default:
		if IsGREASE(v) {
			return "GREASE"
		}
		return fmt.Sprintf("0x%04x", v)
	}
}

// CipherSuiteName returns IANA name for common TLS 1.2 / 1.3 cipher suites.
func CipherSuiteName(id uint16) string {
	if IsGREASE(id) {
		return "GREASE"
	}
	if name, ok := cipherSuiteNames[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", id)
}

// ExtensionName returns IANA / standard name for TLS ClientHello extensions.
func ExtensionName(id uint16) string {
	if IsGREASE(id) {
		return "GREASE"
	}
	if name, ok := extensionNames[id]; ok {
		return name
	}
	return fmt.Sprintf("ext_0x%04x", id)
}

// NamedGroupName returns human-readable group name.
func NamedGroupName(id uint16) string {
	if IsGREASE(id) {
		return "GREASE"
	}
	if name, ok := namedGroupNames[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", id)
}

// SignatureAlgName returns signature scheme name.
func SignatureAlgName(id uint16) string {
	if IsGREASE(id) {
		return "GREASE"
	}
	if name, ok := signatureAlgNames[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", id)
}

// CertCompressionName returns certificate compression algorithm name (RFC 8879).
func CertCompressionName(id uint16) string {
	switch id {
	case 1:
		return "zlib"
	case 2:
		return "brotli"
	case 3:
		return "zstd"
	default:
		return fmt.Sprintf("0x%04x", id)
	}
}

var cipherSuiteNames = map[uint16]string{
	0x1301: "TLS_AES_128_GCM_SHA256",
	0x1302: "TLS_AES_256_GCM_SHA384",
	0x1303: "TLS_CHACHA20_POLY1305_SHA256",
	0x1304: "TLS_AES_128_CCM_SHA256",
	0x1305: "TLS_AES_128_CCM_8_SHA256",
	0xc02b: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	0xc02c: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	0xc02f: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	0xc030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	0xcca8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
	0xcca9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
	0xc013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
	0xc014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	0xc009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
	0xc00a: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256",
	0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384",
	0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA",
	0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
	0x00ff: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
}

var extensionNames = map[uint16]string{
	0x0000: "server_name",
	0x0005: "status_request",
	0x000a: "supported_groups",
	0x000b: "ec_point_formats",
	0x000d: "signature_algorithms",
	0x0010: "application_layer_protocol_negotiation",
	0x0012: "signed_certificate_timestamp",
	0x0015: "padding",
	0x0016: "encrypt_then_mac",
	0x0017: "extended_master_secret",
	0x001b: "compress_certificate",
	0x001c: "record_size_limit",
	0x0022: "delegated_credentials",
	0x0023: "session_ticket",
	0x0029: "pre_shared_key",
	0x002a: "early_data",
	0x002b: "supported_versions",
	0x002c: "cookie",
	0x002d: "psk_key_exchange_modes",
	0x0031: "post_handshake_auth",
	0x0032: "signature_algorithms_cert",
	0x0033: "key_share",
	0x4469: "application_settings",
	0x44cd: "application_settings_new",
	0xfe0d: "encrypted_client_hello",
	0xff01: "renegotiation_info",
}

var namedGroupNames = map[uint16]string{
	0x0017: "secp256r1",
	0x0018: "secp384r1",
	0x0019: "secp521r1",
	0x001d: "X25519",
	0x001e: "X448",
	0x0100: "ffdhe2048",
	0x0101: "ffdhe3072",
	0x0102: "ffdhe4096",
	0x0200: "MLKEM512",
	0x0201: "MLKEM768",
	0x0202: "MLKEM1024",
	0x11eb: "SecP256r1MLKEM768",
	0x11ec: "X25519MLKEM768",
	0x11ed: "SecP384r1MLKEM1024",
	0x6399: "X25519Kyber768Draft00",
	0x639a: "X25519Kyber512Draft00",
	0xfe30: "X25519Kyber768Draft00Old",
	0xfe31: "P256Kyber768Draft00",
}

var signatureAlgNames = map[uint16]string{
	0x0403: "ecdsa_secp256r1_sha256",
	0x0503: "ecdsa_secp384r1_sha384",
	0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256",
	0x0805: "rsa_pss_rsae_sha384",
	0x0806: "rsa_pss_rsae_sha512",
	0x0807: "ed25519",
	0x0808: "ed448",
	0x0809: "rsa_pss_pss_sha256",
	0x080a: "rsa_pss_pss_sha384",
	0x080b: "rsa_pss_pss_sha512",
	0x0401: "rsa_pkcs1_sha256",
	0x0501: "rsa_pkcs1_sha384",
	0x0601: "rsa_pkcs1_sha512",
	0x0201: "rsa_pkcs1_sha1",
	0x0203: "ecdsa_sha1",
}
