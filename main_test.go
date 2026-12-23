package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

func openTestCollector(t *testing.T) (*collector, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "trace.db")
	db, err := openWriteDB(dbPath)
	if err != nil {
		t.Fatalf("openWriteDB: %v", err)
	}
	col := &collector{apiURL: "http://127.0.0.1:9999", dbPath: dbPath, db: db}
	t.Cleanup(col.close)
	return col, dbPath
}

func decodeRows(t *testing.T, res queryResponse) []map[string]any {
	t.Helper()
	out := make([]map[string]any, len(res.Rows))
	for i, raw := range res.Rows {
		if err := json.Unmarshal(raw, &out[i]); err != nil {
			t.Fatalf("unmarshal row %d: %v", i, err)
		}
	}
	return out
}

func TestParseLog(t *testing.T) {
	cases := []struct {
		level, msg, wantType, wantSrc, wantHost, wantRule, wantProxy string
		wantPort                                                     int
	}{
		{"info", "[TCP] 10.0.0.10:53928 --> github.com:443 match RuleSet(gfw) using PROXY[node1]", "tcp", "10.0.0.10", "github.com", "RuleSet(gfw)", "PROXY[node1]", 443},
		{"info", "[UDP] [2001:db8::1]:51820 --> [2606:4700::1111]:443 match Match using 香港[Node 1]", "udp", "2001:db8::1", "2606:4700::1111", "Match", "香港[Node 1]", 443},
		{"warning", "[TCP] dial DIRECT (match RuleSet/private) 10.0.0.10:53813 --> host.local:443 error: i/o timeout", "error", "10.0.0.10", "host.local", "RuleSet/private", "DIRECT", 443},
		{"warning", "[UDP] dial PROXY[node1] 10.0.0.10:53813 --> example.com:443 error: i/o timeout", "error", "10.0.0.10", "example.com", "", "PROXY[node1]", 443},
		{"info", "unexpected raw line", "other", "", "", "", "", 0},
	}
	for _, tc := range cases {
		got := parseLog(1000, tc.level, tc.msg)
		if got.Raw != tc.msg || got.Type != tc.wantType || got.SrcIP != tc.wantSrc || got.Host != tc.wantHost ||
			got.Port != tc.wantPort || got.Rule != tc.wantRule || got.Proxy != tc.wantProxy {
			t.Fatalf("parseLog(%q) = %+v", tc.msg, got)
		}
	}
}

func TestUpsertConnectionsAndCleanup(t *testing.T) {
	col, dbPath := openTestCollector(t)
	now := time.Now().UTC().UnixMilli()
	old := time.Now().UTC().AddDate(0, 0, -40).UnixMilli()

	// First snapshot has DestIP only; second adds Host & grows cumulative bytes without double-counting.
	if err := col.upsertConnections([]connRow{
		{ID: "u1", StartedAt: now - 5000, LastSeen: now - 2000, SrcIP: "10.0.0.10", DestIP: "1.2.3.4", Rule: "RuleSet(gfw)", Proxy: "PROXY->node1", Upload: 100, Download: 500},
		{ID: "old-u", StartedAt: old, LastSeen: old, Host: "expired.example", Upload: 10, Download: 20},
	}); err != nil {
		t.Fatalf("upsert 1: %v", err)
	}
	if err := col.upsertConnections([]connRow{
		{ID: "u1", StartedAt: now - 5000, LastSeen: now, Host: "github.com", Upload: 250, Download: 1200},
	}); err != nil {
		t.Fatalf("upsert 2: %v", err)
	}
	if err := col.insertLogs([]logRow{
		{TS: old, Level: "info", Type: "tcp", Host: "expired.example", Raw: "old"},
		{TS: now, Level: "info", Type: "tcp", Host: "github.com", Raw: "fresh"},
	}); err != nil {
		t.Fatalf("insertLogs: %v", err)
	}

	col.cleanup(context.Background())

	res, err := executeReadOnlyQuery(context.Background(), dbPath, "SELECT id, host, dest_ip, upload, download FROM connections", maxQueryRespBytes)
	if err != nil {
		t.Fatalf("query connections: %v", err)
	}
	rows := decodeRows(t, res)
	if len(rows) != 1 || rows[0]["host"] != "github.com" || rows[0]["dest_ip"] != "1.2.3.4" || rows[0]["upload"] != float64(250) || rows[0]["download"] != float64(1200) {
		t.Fatalf("unexpected connections: %+v", rows)
	}
	logRes, _ := executeReadOnlyQuery(context.Background(), dbPath, "SELECT raw FROM logs", maxQueryRespBytes)
	if rows := decodeRows(t, logRes); len(rows) != 1 || rows[0]["raw"] != "fresh" {
		t.Fatalf("unexpected logs: %+v", rows)
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	col.cleanup(cctx)
}

func TestWriteTxCommitErrorAndCooldownIsolation(t *testing.T) {
	col, _ := openTestCollector(t)
	_ = sqlitex.ExecuteTransient(col.db, "PRAGMA foreign_keys = ON;", nil)
	if err := sqlitex.ExecuteScript(col.db, `
		CREATE TABLE fk_parent (id INTEGER PRIMARY KEY);
		CREATE TABLE fk_child (pid INTEGER REFERENCES fk_parent(id) DEFERRABLE INITIALLY DEFERRED);
	`, nil); err != nil {
		t.Fatalf("create fk tables: %v", err)
	}
	err := col.writeTx(&col.logsRetryAt, func(db *sqlite.Conn) error {
		return sqlitex.ExecuteTransient(db, "INSERT INTO fk_child(pid) VALUES (999);", nil)
	})
	if err == nil {
		t.Fatalf("expected deferred COMMIT error to propagate")
	}
	st := col.health()["storage"].(map[string]any)
	if st["last_error"] == nil || st["last_write_ms"].(int64) != 0 {
		t.Fatalf("expected storage error recorded and last_write_ms=0, got %+v", st)
	}

	// Logs stream is now in cooldown, returning errCoolingDown without blocking connections stream.
	if err := col.insertLogs([]logRow{{TS: 1, Level: "info", Type: "tcp", Raw: "x"}}); !errors.Is(err, errCoolingDown) {
		t.Fatalf("expected errCoolingDown for logs, got %v", err)
	}
	if err := col.upsertConnections([]connRow{{ID: "c-ok", StartedAt: 1, LastSeen: 1, Upload: 1, Download: 2}}); err != nil {
		t.Fatalf("expected connections stream unaffected by logs cooldown, got %v", err)
	}
	// Successful write advances last_write_ms without erasing historical last_error.
	st = col.health()["storage"].(map[string]any)
	if st["last_write_ms"].(int64) == 0 || st["last_error"] == nil {
		t.Fatalf("expected last_write_ms>0 and last_error preserved, got %+v", st)
	}
}

func TestReadOnlyQueryGuardsAndBudget(t *testing.T) {
	col, dbPath := openTestCollector(t)
	_ = col.insertLogs([]logRow{
		{TS: 1000, Level: "info", Type: "tcp", Host: "a.com", Raw: strings.Repeat("x", 80)},
		{TS: 2000, Level: "error", Type: "error", Host: "b.com", Raw: strings.Repeat("y", 80)},
	})

	for _, q := range []string{
		"SELECT id, host FROM logs ORDER BY id",
		"SELECT id FROM logs; -- trailing comment",
		"WITH x AS (SELECT host FROM logs) SELECT host FROM x",
		"SELECT name, sql FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
	} {
		if _, err := executeReadOnlyQuery(context.Background(), dbPath, q, maxQueryRespBytes); err != nil {
			t.Errorf("allowed query %q failed: %v", q, err)
		}
	}

	for _, q := range []string{
		"DELETE FROM logs",
		"INSERT INTO logs (ts, level, type, raw) VALUES (1,'info','other','x')",
		"UPDATE logs SET host='evil'",
		"DROP TABLE logs",
		"PRAGMA query_only=OFF",
		"ATTACH DATABASE ':memory:' AS aux",
		"SELECT 1; SELECT 2",
		"SELECT 1; ; SELECT 2",
		"SELECT 1 AS x; DELETE FROM logs",
		"-- comment only",
		"SELECT 1\x00SELECT 2",
		"SELECT host, host FROM logs",
		"SELECT 1e999 AS inf_val",
	} {
		if _, err := executeReadOnlyQuery(context.Background(), dbPath, q, maxQueryRespBytes); err == nil {
			t.Errorf("denied query %q succeeded", q)
		}
	}

	res, err := executeReadOnlyQuery(context.Background(), dbPath, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 600) SELECT x FROM c", maxQueryRespBytes)
	if err != nil || len(res.Rows) != maxQueryRows || !res.Truncated {
		t.Fatalf("row cap failed: err=%v rows=%d trunc=%v", err, len(res.Rows), res.Truncated)
	}
	small, err := executeReadOnlyQuery(context.Background(), dbPath, "SELECT raw FROM logs ORDER BY id", 180)
	if err != nil || len(small.Rows) != 1 || !small.Truncated {
		t.Fatalf("byte budget failed: err=%v rows=%d trunc=%v", err, len(small.Rows), small.Truncated)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := executeReadOnlyQuery(ctx, dbPath, "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r) SELECT COUNT(*) FROM r", maxQueryRespBytes); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
}

func TestHTTPStatusCodes(t *testing.T) {
	col, dbPath := openTestCollector(t)
	_ = col.insertLogs([]logRow{{TS: 1000, Level: "info", Type: "tcp", Host: "example.com", Raw: "ok"}})
	h := newHTTPHandler(dbPath, col)

	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}

	if rec := do("GET", "/health", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"version":"dev"`) {
		t.Fatalf("/health = %d %s", rec.Code, rec.Body.String())
	}
	if rec := do("POST", "/query", strings.Repeat("a", maxSQLBytes+10)); rec.Code != 413 {
		t.Fatalf("oversized = %d", rec.Code)
	}
	rec := do("POST", "/query", "SELECT host FROM logs")
	if rec.Code != 200 {
		t.Fatalf("valid query = %d: %s", rec.Code, rec.Body.String())
	}
	var out queryResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rows := decodeRows(t, out); len(rows) != 1 || rows[0]["host"] != "example.com" {
		t.Fatalf("unexpected rows: %+v", rows)
	}

	bad := newHTTPHandler(filepath.Join(t.TempDir(), "missing.db"), col)
	rec = httptest.NewRecorder()
	bad.ServeHTTP(rec, httptest.NewRequest("POST", "/query", strings.NewReader("SELECT 1")))
	if rec.Code != 500 {
		t.Fatalf("missing db = %d", rec.Code)
	}
}

func TestEndToEndWebSocketAndReconnect(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var logConns atomic.Int32

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		switch r.URL.Path {
		case "/logs":
			n := logConns.Add(1)
			_ = ws.WriteJSON(map[string]string{"level": "info", "message": "[TCP] 10.0.0.10:12345 --> example.com:443 match RuleSet(gfw) using PROXY[node1]"})
			if n == 1 {
				return
			}
		case "/connections":
			_ = ws.WriteJSON(map[string]any{"connections": []map[string]any{{
				"id": "conn-1", "upload": 111, "download": 222, "start": time.Now().UTC().Format(time.RFC3339Nano),
				"chains": []string{"node1", "PROXY"}, "rule": "RuleSet", "rulePayload": "gfw",
				"metadata": map[string]string{"sourceIP": "10.0.0.10", "host": "example.com"},
			}}})
		}
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer mock.Close()

	dbPath := filepath.Join(t.TempDir(), "trace.db")
	db, err := openWriteDB(dbPath)
	if err != nil {
		t.Fatalf("openWriteDB: %v", err)
	}
	col := &collector{apiURL: mock.URL, dbPath: dbPath, db: db}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { col.run(ctx); close(done) }()

	observed := false
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		r1, e1 := executeReadOnlyQuery(context.Background(), dbPath, "SELECT COUNT(*) AS n FROM logs WHERE type='tcp'", maxQueryRespBytes)
		r2, e2 := executeReadOnlyQuery(context.Background(), dbPath, "SELECT COUNT(*) AS n FROM connections WHERE id='conn-1'", maxQueryRespBytes)
		r3, e3 := executeReadOnlyQuery(context.Background(), dbPath, "SELECT COUNT(*) AS n FROM logs WHERE type='system' AND raw LIKE '%reconnected%'", maxQueryRespBytes)
		if e1 == nil && e2 == nil && e3 == nil &&
			decodeRows(t, r1)[0]["n"].(float64) >= 2 &&
			decodeRows(t, r2)[0]["n"].(float64) == 1 &&
			decodeRows(t, r3)[0]["n"].(float64) >= 1 {
			observed = true
			break
		}
	}
	cancel()
	<-done
	col.close()

	if !observed {
		t.Fatalf("did not observe reconnect + gap log + connection (logConns=%d)", logConns.Load())
	}
	res, err := executeReadOnlyQuery(context.Background(), dbPath, "SELECT proxy, download FROM connections WHERE id='conn-1'", maxQueryRespBytes)
	if err != nil {
		t.Fatalf("query conn-1: %v", err)
	}
	if rows := decodeRows(t, res); len(rows) != 1 || rows[0]["proxy"] != "PROXY->node1" || rows[0]["download"] != float64(222) {
		t.Fatalf("unexpected conn-1: %+v", rows)
	}
}

func TestConnectionMetadataFinalFlushAndConcurrentQuery(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if r.URL.Path == "/connections" {
			start := time.Now().UTC().Format(time.RFC3339Nano)
			frames := [][]map[string]any{
				{{"id": "c-meta", "upload": 10, "download": 100, "start": start, "chains": []string{"DIRECT"}, "rule": "Match", "metadata": map[string]string{"sourceIP": "10.0.0.10"}}},
				{{"id": "c-meta", "upload": 10, "download": 100, "start": start, "chains": []string{"DIRECT"}, "rule": "Match", "metadata": map[string]string{"sourceIP": "10.0.0.10", "host": "github.com"}}},
				{{"id": "c-meta", "upload": 10, "download": 500, "start": start, "chains": []string{"DIRECT"}, "rule": "Match", "metadata": map[string]string{"sourceIP": "10.0.0.10", "host": "github.com"}}},
				{}, // vanished -> triggers final flush with true last_seen & final bytes
			}
			for _, f := range frames {
				_ = ws.WriteJSON(map[string]any{"connections": f})
				time.Sleep(80 * time.Millisecond)
			}
		}
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer mock.Close()

	dbPath := filepath.Join(t.TempDir(), "trace.db")
	db, err := openWriteDB(dbPath)
	if err != nil {
		t.Fatalf("openWriteDB: %v", err)
	}
	col := &collector{apiURL: mock.URL, dbPath: dbPath, db: db}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { col.run(ctx); close(done) }()

	// Run a concurrent read query while collector is actively writing.
	qDone := make(chan error, 1)
	go func() {
		qctx, qcancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer qcancel()
		_, qerr := executeReadOnlyQuery(qctx, dbPath, "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM r WHERE x < 50000) SELECT COUNT(*) AS n FROM r", maxQueryRespBytes)
		qDone <- qerr
	}()

	var row map[string]any
	for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		res, qerr := executeReadOnlyQuery(context.Background(), dbPath, "SELECT host, download, started_at, last_seen FROM connections WHERE id='c-meta'", maxQueryRespBytes)
		if qerr == nil && len(res.Rows) == 1 {
			r := decodeRows(t, res)[0]
			if r["host"] == "github.com" && r["download"] == float64(500) {
				row = r
				break
			}
		}
	}
	cancel()
	<-done
	col.close()

	if qerr := <-qDone; qerr != nil {
		t.Fatalf("concurrent query failed: %v", qerr)
	}
	if row == nil {
		t.Fatalf("did not observe final flushed metadata+bytes for vanished connection")
	}
	if row["last_seen"].(float64) <= row["started_at"].(float64) {
		t.Fatalf("expected last_seen (%v) > started_at (%v)", row["last_seen"], row["started_at"])
	}
}

func TestConnectionFSMInvariants(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var connSession atomic.Int32

	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		if r.URL.Path != "/connections" {
			for {
				if _, _, err := ws.ReadMessage(); err != nil {
					return
				}
			}
		}
		start := time.Now().UTC().Format(time.RFC3339Nano)
		if connSession.Add(1) == 1 {
			// Session 1:
			// 1) c-same: Host A -> Host B after an invalid `{}` snapshot (missing "connections" must NOT wipe state)
			// 2) c-exit: bytes grow 10 -> 999 right before WS disconnect, never appears in session 2 (proves exit flush)
			// 3) c-reconn: Host A in session 1, Host B in session 2 (proves cross-session host consistency)
			_ = ws.WriteJSON(map[string]any{"connections": []map[string]any{
				{"id": "c-same", "upload": 1, "download": 10, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "a.example"}},
				{"id": "c-exit", "upload": 1, "download": 10, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "exit.example"}},
				{"id": "c-reconn", "upload": 1, "download": 10, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "a.example"}},
			}})
			time.Sleep(40 * time.Millisecond)
			_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"memory":123}`)) // missing connections key -> ignored
			time.Sleep(40 * time.Millisecond)
			_ = ws.WriteJSON(map[string]any{"connections": []map[string]any{
				{"id": "c-same", "upload": 1, "download": 20, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "b.example"}},
				{"id": "c-exit", "upload": 1, "download": 999, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "exit.example"}},
				{"id": "c-reconn", "upload": 1, "download": 10, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "a.example"}},
			}})
			time.Sleep(40 * time.Millisecond)
			return
		}
		// Session 2: c-reconn updates Host A -> B; c-null appears only here and is flushed by explicit `{"connections":null}` while WS stays open.
		_ = ws.WriteJSON(map[string]any{"connections": []map[string]any{
			{"id": "c-reconn", "upload": 1, "download": 20, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "b.example"}},
			{"id": "c-null", "upload": 1, "download": 50, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "null.example"}},
		}})
		time.Sleep(40 * time.Millisecond)
		_ = ws.WriteJSON(map[string]any{"connections": []map[string]any{
			{"id": "c-reconn", "upload": 1, "download": 20, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "b.example"}},
			{"id": "c-null", "upload": 1, "download": 77, "start": start, "chains": []string{"DIRECT"}, "metadata": map[string]string{"host": "null.example"}},
		}})
		time.Sleep(40 * time.Millisecond)
		_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"connections":null}`))
		for {
			if _, _, err := ws.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer mock.Close()

	dbPath := filepath.Join(t.TempDir(), "trace.db")
	db, err := openWriteDB(dbPath)
	if err != nil {
		t.Fatalf("openWriteDB: %v", err)
	}
	col := &collector{apiURL: mock.URL, dbPath: dbPath, db: db}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { col.run(ctx); close(done) }()

	ok := false
	for deadline := time.Now().Add(6 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		res, qerr := executeReadOnlyQuery(context.Background(), dbPath, "SELECT id, host, download FROM connections ORDER BY id", maxQueryRespBytes)
		if qerr != nil {
			continue
		}
		byID := map[string]map[string]any{}
		for _, r := range decodeRows(t, res) {
			byID[r["id"].(string)] = r
		}
		if len(byID) == 4 &&
			byID["c-same"]["host"] == "b.example" &&
			byID["c-exit"]["download"] == float64(999) &&
			byID["c-reconn"]["host"] == "b.example" &&
			byID["c-null"]["download"] == float64(77) {
			ok = true
			break
		}
	}
	cancel()
	<-done
	col.close()

	if !ok {
		t.Fatalf("FSM invariants not satisfied (sessions=%d)", connSession.Load())
	}
}
