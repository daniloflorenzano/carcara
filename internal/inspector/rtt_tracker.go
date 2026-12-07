package inspector

import (
	"sync"
	"time"
)

// SNIResumptionStats summarizes observed full and resumed handshakes for a given SNI host.
type SNIResumptionStats struct {
	SNI                string    `json:"sni"`
	TotalConnections   int       `json:"total_connections"`
	FullHandshakes     int       `json:"full_handshakes"`
	ResumedPSKCount    int       `json:"resumed_psk_count"`
	ZeroRTTCount       int       `json:"zero_rtt_count"`
	Supports1RTTPSK    bool      `json:"supports_1rtt_psk"`
	Supports0RTT       bool      `json:"supports_0rtt"`
	AvgFullHandshakeMs float64   `json:"avg_full_handshake_ms"`
	AvgResumedMs       float64   `json:"avg_resumed_ms"`
	LastSeen           time.Time `json:"last_seen"`
}

type hostAccum struct {
	total       int
	full        int
	resumedPSK  int
	zeroRTT     int
	fullSumMs   float64
	resumedSum  float64
	lastSeen    time.Time
}

// RTTTracker tracks per-SNI connection sequences to detect 1-RTT PSK and 0-RTT resumption behavior.
type RTTTracker struct {
	mu    sync.RWMutex
	hosts map[string]*hostAccum
}

// NewRTTTracker initializes a thread-safe per-SNI resumption and RTT tracker.
func NewRTTTracker() *RTTTracker {
	return &RTTTracker{
		hosts: make(map[string]*hostAccum),
	}
}

// RecordObservation updates SNI resumption and handshake latency statistics and returns the current snapshot
// along with whether this connection is a subsequent (post-initial) connection to the host.
func (t *RTTTracker) RecordObservation(sni string, pskResumed, earlyData bool, handshakeMs float64) (SNIResumptionStats, bool) {
	if sni == "" {
		sni = "(none)"
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	acc, exists := t.hosts[sni]
	if !exists {
		acc = &hostAccum{}
		t.hosts[sni] = acc
	}
	isSubsequent := acc.total > 0
	acc.total++
	acc.lastSeen = time.Now().UTC()

	if pskResumed {
		acc.resumedPSK++
		acc.resumedSum += handshakeMs
	} else {
		acc.full++
		acc.fullSumMs += handshakeMs
	}
	if earlyData {
		acc.zeroRTT++
	}

	return buildStats(sni, acc), isSubsequent
}

// Stats returns a snapshot for a single SNI.
func (t *RTTTracker) Stats(sni string) (SNIResumptionStats, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	acc, ok := t.hosts[sni]
	if !ok {
		return SNIResumptionStats{SNI: sni}, false
	}
	return buildStats(sni, acc), true
}

// Reset clears all in-memory tracking state.
func (t *RTTTracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.hosts = make(map[string]*hostAccum)
}

func buildStats(sni string, acc *hostAccum) SNIResumptionStats {
	var avgFull, avgResumed float64
	if acc.full > 0 {
		avgFull = acc.fullSumMs / float64(acc.full)
	}
	if acc.resumedPSK > 0 {
		avgResumed = acc.resumedSum / float64(acc.resumedPSK)
	}
	return SNIResumptionStats{
		SNI:                sni,
		TotalConnections:   acc.total,
		FullHandshakes:     acc.full,
		ResumedPSKCount:    acc.resumedPSK,
		ZeroRTTCount:       acc.zeroRTT,
		Supports1RTTPSK:    acc.resumedPSK > 0,
		Supports0RTT:       acc.zeroRTT > 0,
		AvgFullHandshakeMs: avgFull,
		AvgResumedMs:       avgResumed,
		LastSeen:           acc.lastSeen,
	}
}
