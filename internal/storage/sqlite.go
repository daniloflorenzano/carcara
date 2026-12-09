package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/daniloflorenzano/carcara/internal/inspector"
	"github.com/daniloflorenzano/carcara/internal/parity"
	"github.com/daniloflorenzano/carcara/internal/proxy"
)

// SessionSummary is the lightweight row projected to the UI session list and MCP list_sessions.
type SessionSummary struct {
	ID                int64   `json:"id"`
	SessionNumber     int64   `json:"session_number"`
	CapturedAt        string  `json:"captured_at"`
	SourceAddr        string  `json:"source_addr"`
	Destination       string  `json:"destination"`
	SNI               string  `json:"sni"`
	Protocol          string  `json:"protocol"`
	UpstreamMode      string  `json:"upstream_mode"`
	HandshakeMs       float64 `json:"handshake_ms"`
	InspectOverheadUs int64   `json:"inspect_overhead_us"`
	JA4               string  `json:"ja4"`
	AkamaiH2          string  `json:"akamai_h2_fingerprint"`
	PQCSupported      bool    `json:"pqc_supported"`
	PQCKeyShareSent   bool    `json:"pqc_key_share_sent"`
	PQCPrimaryGroup   string  `json:"pqc_primary_group"`
	PSKResumed        bool    `json:"psk_resumed"`
	EarlyData         bool    `json:"early_data"`
	GREASEPresent     bool    `json:"grease_present"`
	ALPN              string  `json:"alpn"`
	Method            string  `json:"method"`
	Path              string  `json:"path"`
	UserAgent         string  `json:"user_agent"`
	Info              string  `json:"info"`
	ParityScore       int     `json:"parity_score"`
	ParityBaseline    string  `json:"parity_baseline"`
}

// StoredSession holds the complete session record including raw ClientHello bytes and parsed JSON trees.
type StoredSession struct {
	SessionSummary
	JA4r            string                      `json:"ja4_r"`
	RawClientHello  []byte                      `json:"raw_client_hello"`
	TLSInfo         *inspector.ClientHelloInfo  `json:"tls_info"`
	H2Info          *inspector.H2InitialInfo    `json:"h2_info,omitempty"`
	ResumptionStats inspector.SNIResumptionStats `json:"resumption_stats"`
	Parity          parity.ParityResult         `json:"parity"`
}

// SessionPage returns paginated session summaries matching a display filter.
type SessionPage struct {
	Items      []SessionSummary `json:"items"`
	TotalCount int              `json:"total_count"`
	Offset     int              `json:"offset"`
	Limit      int              `json:"limit"`
}

type writeOp struct {
	kind    string // "insert", "h2", "flush"
	sess    *proxy.CapturedSession
	h2      *proxy.H2Update
	flushCh chan struct{}
}

// Store manages WAL-mode SQLite persistence with serialized async batch writes.
type Store struct {
	db             *sql.DB
	mu             sync.RWMutex
	activeBaseline *parity.Baseline

	writeCh chan writeOp
	doneCh  chan struct{}
	closed  bool
}

// OpenStore initializes SQLite at dbPath (WAL mode, Pure Go driver) and runs schema migrations.
func OpenStore(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create db dir: %w", err)
			}
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1) // Pure Go SQLite works best with single pooled writer + WAL

	if err := runMigrations(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{
		db:      db,
		writeCh: make(chan writeOp, 2048),
		doneCh:  make(chan struct{}),
	}
	go s.writerLoop()
	return s, nil
}

func runMigrations(db *sql.DB) error {
	const schema = `
	CREATE TABLE IF NOT EXISTS sessions (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		session_number INTEGER NOT NULL UNIQUE,
		captured_at TEXT NOT NULL,
		source_addr TEXT NOT NULL,
		destination TEXT NOT NULL,
		sni TEXT NOT NULL,
		protocol TEXT NOT NULL,
		upstream_mode TEXT NOT NULL,
		handshake_ms REAL NOT NULL,
		inspect_overhead_us INTEGER NOT NULL,
		ja4 TEXT NOT NULL,
		ja4_r TEXT NOT NULL,
		akamai_h2_fingerprint TEXT NOT NULL,
		pqc_supported INTEGER NOT NULL,
		pqc_key_share_sent INTEGER NOT NULL,
		pqc_primary_group TEXT NOT NULL,
		psk_resumed INTEGER NOT NULL,
		early_data INTEGER NOT NULL,
		grease_present INTEGER NOT NULL,
		alpn TEXT NOT NULL,
		method TEXT NOT NULL,
		path TEXT NOT NULL,
		user_agent TEXT NOT NULL,
		info TEXT NOT NULL,
		parity_score INTEGER NOT NULL,
		parity_baseline TEXT NOT NULL,
		parity_json TEXT NOT NULL,
		raw_client_hello BLOB,
		tls_info_json TEXT,
		h2_info_json TEXT,
		resumption_stats_json TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_sessions_sni ON sessions(sni);
	CREATE INDEX IF NOT EXISTS idx_sessions_score ON sessions(parity_score);
	CREATE INDEX IF NOT EXISTS idx_sessions_ja4 ON sessions(ja4);
	CREATE INDEX IF NOT EXISTS idx_sessions_pqc ON sessions(pqc_supported);
	CREATE INDEX IF NOT EXISTS idx_sessions_psk ON sessions(psk_resumed);
	CREATE INDEX IF NOT EXISTS idx_sessions_captured_at ON sessions(captured_at);
	`
	if _, err := db.Exec(schema); err != nil {
		return fmt.Errorf("sqlite schema migration: %w", err)
	}
	return nil
}

// SetActiveBaseline sets the baseline evaluated during ingestion and re-scores existing records.
func (s *Store) SetActiveBaseline(b *parity.Baseline) error {
	s.mu.Lock()
	s.activeBaseline = b
	s.mu.Unlock()
	if b == nil {
		return nil
	}
	return s.ReevaluateAll(b)
}

// ActiveBaseline returns the current scoring baseline.
func (s *Store) ActiveBaseline() *parity.Baseline {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeBaseline
}

// EnqueueSession queues a captured session for asynchronous batch insertion.
func (s *Store) EnqueueSession(sess proxy.CapturedSession) {
	copySess := sess
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return
	}
	s.writeCh <- writeOp{kind: "insert", sess: &copySess}
}

// EnqueueH2Update queues late HTTP/2 initial frame metadata for a captured session.
func (s *Store) EnqueueH2Update(u proxy.H2Update) {
	copyU := u
	s.mu.RLock()
	closed := s.closed
	s.mu.RUnlock()
	if closed {
		return
	}
	s.writeCh <- writeOp{kind: "h2", h2: &copyU}
}

// Flush blocks until all previously queued writes have been committed to SQLite.
func (s *Store) Flush(ctx context.Context) error {
	ch := make(chan struct{})
	s.writeCh <- writeOp{kind: "flush", flushCh: ch}
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close flushes pending writes and closes the SQLite connection.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	close(s.writeCh)
	<-s.doneCh
	return s.db.Close()
}

func (s *Store) writerLoop() {
	defer close(s.doneCh)
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	var batch []writeOp
	flushBatch := func() {
		if len(batch) == 0 {
			return
		}
		_ = s.commitBatch(batch)
		batch = batch[:0]
	}

	for {
		select {
		case op, ok := <-s.writeCh:
			if !ok {
				flushBatch()
				return
			}
			if op.kind == "flush" {
				flushBatch()
				close(op.flushCh)
				continue
			}
			batch = append(batch, op)
			if len(batch) >= 32 {
				flushBatch()
			}
		case <-ticker.C:
			flushBatch()
		}
	}
}

func (s *Store) commitBatch(ops []writeOp) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	baseline := s.ActiveBaseline()

	insertStmt, err := tx.Prepare(`
		INSERT INTO sessions (
			session_number, captured_at, source_addr, destination, sni, protocol,
			upstream_mode, handshake_ms, inspect_overhead_us, ja4, ja4_r, akamai_h2_fingerprint,
			pqc_supported, pqc_key_share_sent, pqc_primary_group, psk_resumed, early_data,
			grease_present, alpn, method, path, user_agent, info,
			parity_score, parity_baseline, parity_json,
			raw_client_hello, tls_info_json, h2_info_json, resumption_stats_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer func() { _ = insertStmt.Close() }()

	for _, op := range ops {
		switch op.kind {
		case "insert":
			sess := op.sess
			pRes := parity.Evaluate(sess, baseline)
			pJSON, _ := json.Marshal(pRes)
			tlsJSON, _ := json.Marshal(sess.TLSInfo)
			h2JSON, _ := json.Marshal(sess.H2Info)
			resJSON, _ := json.Marshal(sess.ResumptionStats)

			_, err := insertStmt.Exec(
				sess.SessionNumber,
				sess.CapturedAt.UTC().Format(time.RFC3339Nano),
				sess.SourceAddr,
				sess.Destination,
				sess.SNI,
				sess.Protocol,
				sess.UpstreamMode,
				sess.HandshakeMs,
				sess.InspectOverheadUs,
				sess.JA4,
				sess.JA4r,
				sess.AkamaiH2,
				boolToInt(sess.PQCSupported),
				boolToInt(sess.PQCKeyShareSent),
				sess.PQCPrimaryGroup,
				boolToInt(sess.PSKResumed),
				boolToInt(sess.EarlyData),
				boolToInt(sess.GREASEPresent),
				sess.ALPN,
				sess.Method,
				sess.Path,
				sess.UserAgent,
				sess.Info,
				pRes.Score,
				pRes.BaselineName,
				string(pJSON),
				sess.RawClientHello,
				string(tlsJSON),
				string(h2JSON),
				string(resJSON),
			)
			if err != nil {
				return err
			}

		case "h2":
			u := op.h2
			if err := s.applyH2UpdateTx(tx, u, baseline); err != nil {
				return err
			}
		}
	}

	return tx.Commit()
}

func (s *Store) applyH2UpdateTx(tx *sql.Tx, u *proxy.H2Update, baseline *parity.Baseline) error {
	var tlsJSON, resJSON, ja4, ja4r, alpn, sni string
	var pskResumed, earlyData, greasePresent, pqcSup, pqcKS int
	err := tx.QueryRow(`
		SELECT tls_info_json, resumption_stats_json, ja4, ja4_r, alpn, sni, psk_resumed, early_data, grease_present, pqc_supported, pqc_key_share_sent
		FROM sessions WHERE session_number = ?
	`, u.SessionNumber).Scan(&tlsJSON, &resJSON, &ja4, &ja4r, &alpn, &sni, &pskResumed, &earlyData, &greasePresent, &pqcSup, &pqcKS)
	if err != nil {
		return nil // session may have been cleared
	}

	var tlsInfo inspector.ClientHelloInfo
	if tlsJSON != "" && tlsJSON != "null" {
		_ = json.Unmarshal([]byte(tlsJSON), &tlsInfo)
	}
	var resStats inspector.SNIResumptionStats
	if resJSON != "" && resJSON != "null" {
		_ = json.Unmarshal([]byte(resJSON), &resStats)
	}

	h2Ptr := &u.H2Info
	if !u.H2Info.PrefaceSeen && len(u.H2Info.WireHeaders) == 0 {
		h2Ptr = nil
	}
	h2JSON, _ := json.Marshal(h2Ptr)

	tempSess := &proxy.CapturedSession{
		SessionNumber:   u.SessionNumber,
		SNI:             sni,
		JA4:             ja4,
		JA4r:            ja4r,
		AkamaiH2:        u.AkamaiH2,
		ALPN:            alpn,
		PSKResumed:      pskResumed == 1,
		EarlyData:       earlyData == 1,
		GREASEPresent:   greasePresent == 1,
		PQCSupported:    pqcSup == 1,
		PQCKeyShareSent: pqcKS == 1,
		TLSInfo:         &tlsInfo,
		H2Info:          h2Ptr,
		ResumptionStats: resStats,
	}
	pRes := parity.Evaluate(tempSess, baseline)
	pJSON, _ := json.Marshal(pRes)

	_, err = tx.Exec(`
		UPDATE sessions
		SET akamai_h2_fingerprint = ?, method = ?, path = ?, user_agent = ?, info = ?,
		    h2_info_json = ?, parity_score = ?, parity_baseline = ?, parity_json = ?
		WHERE session_number = ?
	`, u.AkamaiH2, u.Method, u.Path, u.UserAgent, u.Info, string(h2JSON), pRes.Score, pRes.BaselineName, string(pJSON), u.SessionNumber)
	return err
}

// ReevaluateAll updates stored parity_score and parity_json for all existing rows against b.
func (s *Store) ReevaluateAll(b *parity.Baseline) error {
	if b == nil {
		return nil
	}
	rows, err := s.db.Query(`
		SELECT id, session_number, sni, ja4, ja4_r, akamai_h2_fingerprint, alpn,
		       psk_resumed, early_data, grease_present, pqc_supported, pqc_key_share_sent,
		       tls_info_json, h2_info_json, resumption_stats_json
		FROM sessions
	`)
	if err != nil {
		return err
	}
	type pendingUpdate struct {
		id       int64
		score    int
		baseline string
		pJSON    string
	}
	var updates []pendingUpdate
	for rows.Next() {
		var (
			id                                                   int64
			sessNum                                              int64
			sni, ja4, ja4r, akamai, alpn                         string
			psk, early, grease, pqcSup, pqcKS                    int
			tlsJSON, h2JSON, resJSON                             sql.NullString
		)
		if err := rows.Scan(&id, &sessNum, &sni, &ja4, &ja4r, &akamai, &alpn, &psk, &early, &grease, &pqcSup, &pqcKS, &tlsJSON, &h2JSON, &resJSON); err != nil {
			_ = rows.Close()
			return err
		}
		sess := &proxy.CapturedSession{
			SessionNumber:   sessNum,
			SNI:             sni,
			JA4:             ja4,
			JA4r:            ja4r,
			AkamaiH2:        akamai,
			ALPN:            alpn,
			PSKResumed:      psk == 1,
			EarlyData:       early == 1,
			GREASEPresent:   grease == 1,
			PQCSupported:    pqcSup == 1,
			PQCKeyShareSent: pqcKS == 1,
		}
		if tlsJSON.Valid && tlsJSON.String != "" && tlsJSON.String != "null" {
			var t inspector.ClientHelloInfo
			if json.Unmarshal([]byte(tlsJSON.String), &t) == nil {
				sess.TLSInfo = &t
			}
		}
		if h2JSON.Valid && h2JSON.String != "" && h2JSON.String != "null" {
			var h inspector.H2InitialInfo
			if json.Unmarshal([]byte(h2JSON.String), &h) == nil {
				sess.H2Info = &h
			}
		}
		if resJSON.Valid && resJSON.String != "" && resJSON.String != "null" {
			var r inspector.SNIResumptionStats
			if json.Unmarshal([]byte(resJSON.String), &r) == nil {
				sess.ResumptionStats = r
			}
		}
		pRes := parity.Evaluate(sess, b)
		pj, _ := json.Marshal(pRes)
		updates = append(updates, pendingUpdate{
			id:       id,
			score:    pRes.Score,
			baseline: pRes.BaselineName,
			pJSON:    string(pj),
		})
	}
	_ = rows.Close()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`UPDATE sessions SET parity_score = ?, parity_baseline = ?, parity_json = ? WHERE id = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = stmt.Close() }()
	for _, u := range updates {
		if _, err := stmt.Exec(u.score, u.baseline, u.pJSON, u.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// MaxSessionNumber returns the highest session_number currently in SQLite (or 0 if empty).
func (s *Store) MaxSessionNumber() (int64, error) {
	var v sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(session_number) FROM sessions`).Scan(&v); err != nil {
		return 0, err
	}
	return v.Int64, nil
}

// ListSessions returns a paginated viewport slice of SessionSummary rows matching filterExpr (RNF02).
func (s *Store) ListSessions(offset, limit int, filterExpr string) (*SessionPage, error) {
	if offset < 0 {
		offset = 0
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}

	whereSQL, args, err := CompileFilter(filterExpr)
	if err != nil {
		return nil, err
	}

	var total int
	countQuery := "SELECT COUNT(*) FROM sessions WHERE " + whereSQL
	if err := s.db.QueryRow(countQuery, args...).Scan(&total); err != nil {
		return nil, err
	}

	query := `
		SELECT id, session_number, captured_at, source_addr, destination, sni, protocol,
		       upstream_mode, handshake_ms, inspect_overhead_us, ja4, akamai_h2_fingerprint,
		       pqc_supported, pqc_key_share_sent, pqc_primary_group, psk_resumed, early_data,
		       grease_present, alpn, method, path, user_agent, info, parity_score, parity_baseline
		FROM sessions
		WHERE ` + whereSQL + `
		ORDER BY session_number ASC
		LIMIT ? OFFSET ?
	`
	qArgs := append(append([]any{}, args...), limit, offset)
	rows, err := s.db.Query(query, qArgs...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]SessionSummary, 0)
	for rows.Next() {
		var item SessionSummary
		var pqcSup, pqcKS, psk, early, grease int
		if err := rows.Scan(
			&item.ID, &item.SessionNumber, &item.CapturedAt, &item.SourceAddr, &item.Destination,
			&item.SNI, &item.Protocol, &item.UpstreamMode, &item.HandshakeMs, &item.InspectOverheadUs,
			&item.JA4, &item.AkamaiH2, &pqcSup, &pqcKS, &item.PQCPrimaryGroup,
			&psk, &early, &grease, &item.ALPN, &item.Method, &item.Path, &item.UserAgent,
			&item.Info, &item.ParityScore, &item.ParityBaseline,
		); err != nil {
			return nil, err
		}
		item.PQCSupported = pqcSup == 1
		item.PQCKeyShareSent = pqcKS == 1
		item.PSKResumed = psk == 1
		item.EarlyData = early == 1
		item.GREASEPresent = grease == 1
		items = append(items, item)
	}

	return &SessionPage{
		Items:      items,
		TotalCount: total,
		Offset:     offset,
		Limit:      limit,
	}, nil
}

// GetSessionByID retrieves the full StoredSession by primary key id.
func (s *Store) GetSessionByID(id int64) (*StoredSession, error) {
	st, err := s.queryOneSession(`WHERE id = ? LIMIT 1`, id)
	if err == nil {
		return st, nil
	}
	return s.queryOneSession(`WHERE session_number = ? LIMIT 1`, id)
}

// GetSessionByNumber retrieves the full StoredSession by its capture sequence number.
func (s *Store) GetSessionByNumber(num int64) (*StoredSession, error) {
	return s.queryOneSession(`WHERE session_number = ? LIMIT 1`, num)
}

// GetLatestSession retrieves the most recently captured session.
func (s *Store) GetLatestSession() (*StoredSession, error) {
	return s.queryOneSession(`ORDER BY session_number DESC LIMIT 1`)
}

// GetSessionsBySNI returns all sessions matching an SNI host ordered chronologically.
func (s *Store) GetSessionsBySNI(sni string) ([]*StoredSession, error) {
	rows, err := s.db.Query(`
		SELECT id FROM sessions WHERE LOWER(sni) = LOWER(?) ORDER BY session_number ASC
	`, sni)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	_ = rows.Close()

	out := make([]*StoredSession, 0, len(ids))
	for _, id := range ids {
		st, err := s.GetSessionByID(id)
		if err == nil && st != nil {
			out = append(out, st)
		}
	}
	return out, nil
}

// ClearSessions removes all captured sessions from SQLite.
func (s *Store) ClearSessions() error {
	_ = s.Flush(context.Background())
	_, err := s.db.Exec(`DELETE FROM sessions`)
	return err
}

// ToCapturedSession converts a StoredSession back into a proxy.CapturedSession for parity evaluation/baseline export.
func (st *StoredSession) ToCapturedSession() *proxy.CapturedSession {
	t, _ := time.Parse(time.RFC3339Nano, st.CapturedAt)
	return &proxy.CapturedSession{
		SessionNumber:     st.SessionNumber,
		CapturedAt:        t,
		SourceAddr:        st.SourceAddr,
		Destination:       st.Destination,
		SNI:               st.SNI,
		Protocol:          st.Protocol,
		UpstreamMode:      st.UpstreamMode,
		HandshakeMs:       st.HandshakeMs,
		InspectOverheadUs: st.InspectOverheadUs,
		JA4:               st.JA4,
		JA4r:              st.JA4r,
		AkamaiH2:          st.AkamaiH2,
		PQCSupported:      st.PQCSupported,
		PQCKeyShareSent:   st.PQCKeyShareSent,
		PQCPrimaryGroup:   st.PQCPrimaryGroup,
		PSKResumed:        st.PSKResumed,
		EarlyData:         st.EarlyData,
		GREASEPresent:     st.GREASEPresent,
		ALPN:              st.ALPN,
		Method:            st.Method,
		Path:              st.Path,
		UserAgent:         st.UserAgent,
		Info:              st.Info,
		RawClientHello:    st.RawClientHello,
		TLSInfo:           st.TLSInfo,
		H2Info:            st.H2Info,
		ResumptionStats:   st.ResumptionStats,
	}
}

func (s *Store) queryOneSession(clause string, args ...any) (*StoredSession, error) {
	query := `
		SELECT id, session_number, captured_at, source_addr, destination, sni, protocol,
		       upstream_mode, handshake_ms, inspect_overhead_us, ja4, ja4_r, akamai_h2_fingerprint,
		       pqc_supported, pqc_key_share_sent, pqc_primary_group, psk_resumed, early_data,
		       grease_present, alpn, method, path, user_agent, info,
		       parity_score, parity_baseline, parity_json,
		       raw_client_hello, tls_info_json, h2_info_json, resumption_stats_json
		FROM sessions ` + clause

	var st StoredSession
	var pqcSup, pqcKS, psk, early, grease int
	var pJSON, tlsJSON, h2JSON, resJSON sql.NullString
	err := s.db.QueryRow(query, args...).Scan(
		&st.ID, &st.SessionNumber, &st.CapturedAt, &st.SourceAddr, &st.Destination,
		&st.SNI, &st.Protocol, &st.UpstreamMode, &st.HandshakeMs, &st.InspectOverheadUs,
		&st.JA4, &st.JA4r, &st.AkamaiH2,
		&pqcSup, &pqcKS, &st.PQCPrimaryGroup, &psk, &early, &grease,
		&st.ALPN, &st.Method, &st.Path, &st.UserAgent, &st.Info,
		&st.ParityScore, &st.ParityBaseline, &pJSON,
		&st.RawClientHello, &tlsJSON, &h2JSON, &resJSON,
	)
	if err != nil {
		return nil, err
	}
	st.PQCSupported = pqcSup == 1
	st.PQCKeyShareSent = pqcKS == 1
	st.PSKResumed = psk == 1
	st.EarlyData = early == 1
	st.GREASEPresent = grease == 1

	if pJSON.Valid && pJSON.String != "" {
		_ = json.Unmarshal([]byte(pJSON.String), &st.Parity)
	}
	if tlsJSON.Valid && tlsJSON.String != "" && tlsJSON.String != "null" {
		var t inspector.ClientHelloInfo
		if json.Unmarshal([]byte(tlsJSON.String), &t) == nil {
			st.TLSInfo = &t
		}
	}
	if h2JSON.Valid && h2JSON.String != "" && h2JSON.String != "null" {
		var h inspector.H2InitialInfo
		if json.Unmarshal([]byte(h2JSON.String), &h) == nil {
			st.H2Info = &h
		}
	}
	if resJSON.Valid && resJSON.String != "" && resJSON.String != "null" {
		var r inspector.SNIResumptionStats
		if json.Unmarshal([]byte(resJSON.String), &r) == nil {
			st.ResumptionStats = r
		}
	}
	return &st, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
