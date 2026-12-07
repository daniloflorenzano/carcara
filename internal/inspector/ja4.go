package inspector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// JA4Result holds both the hashed JA4 fingerprint and the raw unhashed JA4_r string.
type JA4Result struct {
	JA4  string `json:"ja4"`
	JA4r string `json:"ja4_r"`
}

// ComputeJA4 calculates deterministic FoxIO JA4 and JA4_r fingerprints from a parsed ClientHello.
func ComputeJA4(ch *ClientHelloInfo) JA4Result {
	if ch == nil {
		return JA4Result{}
	}

	proto := "t" // TCP TLS

	verCode := ja4VersionCode(ch.MaxVersion)
	sniCode := ch.SNIType
	if sniCode == "" {
		sniCode = "i"
	}

	// Count non-GREASE cipher suites (capped at 99 per JA4 spec).
	var cipherHex []string
	for _, cs := range ch.CipherSuites {
		if !cs.IsGREASE {
			cipherHex = append(cipherHex, fmt.Sprintf("%04x", cs.ID))
		}
	}
	cipherCount := min(len(cipherHex), 99)

	// Count non-GREASE extensions (including SNI and ALPN) capped at 99;
	// part_c excludes SNI (0x0000) and ALPN (0x0010).
	extTotalNonGREASE := 0
	var extPartCHex []string
	for _, ext := range ch.Extensions {
		if ext.IsGREASE {
			continue
		}
		extTotalNonGREASE++
		if ext.ID != 0x0000 && ext.ID != 0x0010 {
			extPartCHex = append(extPartCHex, fmt.Sprintf("%04x", ext.ID))
		}
	}
	extCount := min(extTotalNonGREASE, 99)

	alpnCode := "00"
	if len(ch.ALPN) > 0 && len(ch.ALPN[0]) > 0 {
		first := ch.ALPN[0]
		c1 := first[0]
		c2 := first[len(first)-1]
		alpnCode = sanitizeALPNChar(c1) + sanitizeALPNChar(c2)
	}

	partA := fmt.Sprintf("%s%s%s%02d%02d%s", proto, verCode, sniCode, cipherCount, extCount, alpnCode)

	// Part B: sorted non-GREASE cipher suites
	sort.Strings(cipherHex)
	partBRaw := strings.Join(cipherHex, ",")
	partBHash := ja4Hash12(partBRaw)

	// Part C: sorted non-GREASE extensions (excluding 0000 & 0010) + "_" + original-order signature algorithms
	sort.Strings(extPartCHex)
	var sigHex []string
	for _, sa := range ch.SignatureAlgorithms {
		if !sa.IsGREASE {
			sigHex = append(sigHex, fmt.Sprintf("%04x", sa.ID))
		}
	}
	extPart := strings.Join(extPartCHex, ",")
	sigPart := strings.Join(sigHex, ",")
	partCRaw := extPart
	if sigPart != "" {
		partCRaw = extPart + "_" + sigPart
	}
	partCHash := ja4Hash12(partCRaw)

	return JA4Result{
		JA4:  fmt.Sprintf("%s_%s_%s", partA, partBHash, partCHash),
		JA4r: fmt.Sprintf("%s_%s_%s", partA, partBRaw, partCRaw),
	}
}

func ja4VersionCode(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	default:
		return "00"
	}
}

func ja4Hash12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func sanitizeALPNChar(b byte) string {
	if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
		return string(b)
	}
	h := hex.EncodeToString([]byte{b})
	return h[:1]
}
