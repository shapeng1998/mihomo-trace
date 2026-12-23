package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"
	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

const (
	writeRetryCooldown  = 5 * time.Second
	activeConnRefresh   = 15 * time.Second
	cleanupInterval     = time.Hour
	minFreeDiskBytes    = 1 << 30
	maxReconnectBackoff = 30 * time.Second
)

type logRow struct {
	TS                                         int64
	Level, Type, SrcIP, Host, Rule, Proxy, Raw string
	Port                                       int
}

type connRow struct {
	ID, SrcIP, Host, DestIP, Rule, Proxy  string
	StartedAt, LastSeen, Upload, Download int64
}

var errCoolingDown = errors.New("write cooldown")

type collector struct {
	apiURL string
	dbPath string
	db     *sqlite.Conn
	mu     sync.Mutex // serializes SQLite writes, cleanup & retry cooldowns

	logsRetryAt, connsRetryAt time.Time

	stMu                      sync.Mutex
	logsUp, connsUp           bool
	logsRx, connsRx           int64
	logsDropped, connsDropped uint64
	lastWriteMs, lastErrorMs  int64
	lastError                 string
	statfsWarned              bool
}

func (c *collector) health() map[string]any {
	c.stMu.Lock()
	defer c.stMu.Unlock()
	var errVal any
	if c.lastError != "" {
		errVal = c.lastError
	}
	return map[string]any{
		"version":     version,
		"logs":        map[string]any{"connected": c.logsUp, "last_rx_ms": c.logsRx, "dropped": c.logsDropped},
		"connections": map[string]any{"connected": c.connsUp, "last_rx_ms": c.connsRx, "dropped": c.connsDropped},
		"storage":     map[string]any{"last_write_ms": c.lastWriteMs, "last_error_ms": c.lastErrorMs, "last_error": errVal},
	}
}

func (c *collector) setState(fn func()) {
	c.stMu.Lock()
	fn()
	c.stMu.Unlock()
}

func (c *collector) run(ctx context.Context) {
	c.sysLog("info", fmt.Sprintf("mihomo-trace %s started (api=%s retention=%dd)", version, c.apiURL, retentionDays))
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); c.runLogs(ctx) }()
	go func() { defer wg.Done(); c.runConnections(ctx) }()
	go func() { defer wg.Done(); c.runCleanupLoop(ctx) }()
	wg.Wait()
	c.sysLog("info", "mihomo-trace stopped")
}

func (c *collector) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db != nil {
		_ = sqlitex.ExecuteTransient(c.db, "PRAGMA wal_checkpoint(TRUNCATE);", nil)
		_ = c.db.Close()
		c.db = nil
	}
}

func (c *collector) subscribeWS(ctx context.Context, name, path, query string, readLimit int64, setUp func(bool), consume func(*websocket.Conn) error) {
	u, err := url.Parse(c.apiURL)
	if err != nil {
		log.Printf("[%s] invalid api url %q: %v", name, c.apiURL, err)
		return
	}
	u.Scheme = strings.Replace(u.Scheme, "http", "ws", 1)
	u.Path, u.RawQuery = strings.TrimRight(u.Path, "/")+path, query

	dialer := websocket.Dialer{
		HandshakeTimeout: 10 * time.Second,
		NetDialContext:   (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	}

	backoff, seenOnce, lostAt := time.Second, false, time.Now()
	for ctx.Err() == nil {
		ws, _, err := dialer.DialContext(ctx, u.String(), nil)
		if err != nil {
			log.Printf("[%s] dial failed: %v (retry in %s)", name, err, backoff)
			if !sleepCtx(ctx, backoff*3/4+rand.N(backoff/2)) {
				return
			}
			backoff = min(backoff*2, maxReconnectBackoff)
			continue
		}
		ws.SetReadLimit(readLimit)
		stopClose := context.AfterFunc(ctx, func() { _ = ws.Close() })

		upAt := time.Now()
		setUp(true)
		if !seenOnce {
			seenOnce = true
			c.sysLog("info", name+" collector connected")
		} else {
			c.sysLog("warning", fmt.Sprintf("%s collector reconnected (gap_ms=%d)", name, time.Since(lostAt).Milliseconds()))
		}

		err = consume(ws)
		stopClose()
		setUp(false)
		_ = ws.Close()
		if ctx.Err() != nil {
			return
		}

		lostAt = time.Now()
		c.sysLog("warning", fmt.Sprintf("%s collector disconnected: %v", name, err))
		if time.Since(upAt) >= 15*time.Second {
			backoff = time.Second
		} else {
			backoff = min(backoff*2, maxReconnectBackoff)
		}
		if !sleepCtx(ctx, backoff*3/4+rand.N(backoff/2)) {
			return
		}
	}
}

func (c *collector) runLogs(ctx context.Context) {
	c.subscribeWS(ctx, "logs", "/logs", "level=info&format=structured", 1<<20,
		func(up bool) { c.setState(func() { c.logsUp = up }) },
		func(ws *websocket.Conn) error {
			for {
				_, data, err := ws.ReadMessage()
				if err != nil {
					return err
				}
				ts := time.Now().UTC().UnixMilli()
				c.setState(func() { c.logsRx = ts })
				if err := c.insertLogs([]logRow{decodeLog(ts, data)}); err != nil {
					c.setState(func() { c.logsDropped++ })
					if !errors.Is(err, errCoolingDown) {
						log.Printf("[logs] write error: %v", err)
					}
				}
			}
		})
}

type wsConn struct {
	ID, Start, Rule, RulePayload string
	Upload, Download             int64
	Chains                       []string
	Metadata                     struct{ SourceIP, DestinationIP, Host, SniffHost string }
}

func (c *collector) runConnections(ctx context.Context) {
	type mark struct {
		row       connRow
		nextFlush time.Time // zero means immediately due (new or metadata changed)
	}
	c.subscribeWS(ctx, "connections", "/connections", "", 16<<20,
		func(up bool) { c.setState(func() { c.connsUp = up }) },
		func(ws *websocket.Conn) error {
			state := make(map[string]*mark)
			defer func() {
				if len(state) == 0 {
					return
				}
				rows := make([]connRow, 0, len(state))
				for _, m := range state {
					rows = append(rows, m.row)
				}
				if err := c.upsertConnections(rows); err != nil {
					c.setState(func() { c.connsDropped += uint64(len(rows)) })
					if !errors.Is(err, errCoolingDown) {
						log.Printf("[conns] exit flush error (%d rows): %v", len(rows), err)
					}
				}
			}()

			for {
				_ = ws.SetReadDeadline(time.Now().Add(15 * time.Second))
				_, data, err := ws.ReadMessage()
				if err != nil {
					return err
				}
				now := time.Now()
				nowMs := now.UTC().UnixMilli()

				// Distinguish missing "connections" field (unknown) from explicit null/[] (empty).
				var raw struct {
					Connections json.RawMessage `json:"connections"`
				}
				if err := json.Unmarshal(data, &raw); err != nil || len(raw.Connections) == 0 {
					log.Printf("[conns] invalid snapshot ignored: %v", err)
					continue
				}
				var items []wsConn
				if err := json.Unmarshal(raw.Connections, &items); err != nil {
					log.Printf("[conns] decode connections error: %v", err)
					continue
				}
				c.setState(func() { c.connsRx = nowMs })

				alive := make(map[string]struct{}, len(items))
				var batch []connRow
				var due []*mark

				for _, item := range items {
					if item.ID == "" {
						continue
					}
					alive[item.ID] = struct{}{}
					row := toConnRow(item, nowMs)
					m, ok := state[item.ID]
					if !ok {
						m = &mark{row: row}
						state[item.ID] = m
					} else if mergeConn(&m.row, row) {
						m.nextFlush = time.Time{}
					}
					if !now.Before(m.nextFlush) {
						batch, due = append(batch, m.row), append(due, m)
					}
				}
				for id, m := range state {
					if _, ok := alive[id]; !ok {
						batch = append(batch, m.row)
						delete(state, id)
					}
				}

				if len(batch) == 0 {
					continue
				}
				if err := c.upsertConnections(batch); err != nil {
					c.setState(func() { c.connsDropped += uint64(len(batch)) })
					if !errors.Is(err, errCoolingDown) {
						log.Printf("[conns] upsert error (%d rows): %v", len(batch), err)
					}
					continue
				}
				next := now.Add(activeConnRefresh)
				for _, m := range due {
					m.nextFlush = next
				}
			}
		})
}

// Counters & LastSeen take max observed value; metadata takes latest non-empty value
// (matching SQLite's ON CONFLICT DO UPDATE semantics so WS reconnects cannot alter results).
func mergeConn(dst *connRow, src connRow) (metaChanged bool) {
	dst.LastSeen = max(dst.LastSeen, src.LastSeen)
	dst.Upload = max(dst.Upload, src.Upload)
	dst.Download = max(dst.Download, src.Download)
	for _, pair := range [][2]*string{
		{&dst.SrcIP, &src.SrcIP},
		{&dst.Host, &src.Host},
		{&dst.DestIP, &src.DestIP},
		{&dst.Rule, &src.Rule},
		{&dst.Proxy, &src.Proxy},
	} {
		if *pair[1] != "" && *pair[0] != *pair[1] {
			*pair[0] = *pair[1]
			metaChanged = true
		}
	}
	return metaChanged
}

func (c *collector) runCleanupLoop(ctx context.Context) {
	c.cleanup(ctx)
	tick := time.NewTicker(cleanupInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			c.cleanup(ctx)
		}
	}
}

func (c *collector) cleanup(ctx context.Context) {
	cutoff := time.Now().UTC().AddDate(0, 0, -retentionDays).UnixMilli()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.db == nil || ctx.Err() != nil {
		return
	}
	prev := c.db.SetInterrupt(ctx.Done())
	defer c.db.SetInterrupt(prev)
	for _, q := range []string{"DELETE FROM logs WHERE ts < ?", "DELETE FROM connections WHERE last_seen < ?"} {
		if err := sqlitex.ExecuteTransient(c.db, q, &sqlitex.ExecOptions{Args: []any{cutoff}}); err != nil {
			log.Printf("[cleanup] error: %v", err)
			return
		}
	}
	_ = sqlitex.ExecuteTransient(c.db, "PRAGMA wal_checkpoint(PASSIVE);", nil)
}

func (c *collector) writeTx(retryAt *time.Time, fn func(*sqlite.Conn) error) (err error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if retryAt != nil && time.Now().Before(*retryAt) {
		return errCoolingDown
	}

	defer func() {
		now := time.Now()
		nowMs := now.UTC().UnixMilli()
		if retryAt != nil {
			if err == nil {
				*retryAt = time.Time{}
			} else {
				*retryAt = now.Add(writeRetryCooldown)
			}
		}
		c.setState(func() {
			if err == nil {
				c.lastWriteMs = nowMs
			} else {
				c.lastError, c.lastErrorMs = err.Error(), nowMs
			}
		})
	}()

	var st syscall.Statfs_t
	if serr := syscall.Statfs(filepath.Dir(c.dbPath), &st); serr != nil {
		c.setState(func() {
			if !c.statfsWarned {
				c.statfsWarned = true
				log.Printf("[storage] statfs failed: %v", serr)
			}
		})
	} else {
		c.setState(func() { c.statfsWarned = false })
		if st.Bavail*uint64(st.Bsize) < minFreeDiskBytes {
			return fmt.Errorf("disk free space below %dMB; writes paused", minFreeDiskBytes>>20)
		}
	}

	if c.db == nil {
		return fmt.Errorf("db closed")
	}
	defer sqlitex.Transaction(c.db)(&err)
	return fn(c.db)
}

func (c *collector) sysLog(level, msg string) {
	_ = c.insertLogs([]logRow{{TS: time.Now().UTC().UnixMilli(), Level: level, Type: "system", Raw: msg}})
}

func (c *collector) insertLogs(batch []logRow) error {
	if len(batch) == 0 {
		return nil
	}
	const q = `INSERT INTO logs (ts, level, type, src_ip, host, port, rule, proxy, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
	return c.writeTx(&c.logsRetryAt, func(db *sqlite.Conn) error {
		for _, r := range batch {
			var port any
			if r.Port > 0 {
				port = r.Port
			}
			if err := sqlitex.Execute(db, q, &sqlitex.ExecOptions{
				Args: []any{r.TS, r.Level, r.Type, nullStr(r.SrcIP), nullStr(r.Host), port, nullStr(r.Rule), nullStr(r.Proxy), r.Raw},
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (c *collector) upsertConnections(batch []connRow) error {
	if len(batch) == 0 {
		return nil
	}
	const q = `
		INSERT INTO connections (id, started_at, last_seen, src_ip, host, dest_ip, rule, proxy, upload, download)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			last_seen = MAX(connections.last_seen, excluded.last_seen),
			src_ip    = COALESCE(NULLIF(excluded.src_ip, ''), connections.src_ip),
			host      = COALESCE(NULLIF(excluded.host, ''), connections.host),
			dest_ip   = COALESCE(NULLIF(excluded.dest_ip, ''), connections.dest_ip),
			rule      = COALESCE(NULLIF(excluded.rule, ''), connections.rule),
			proxy     = COALESCE(NULLIF(excluded.proxy, ''), connections.proxy),
			upload    = MAX(connections.upload, excluded.upload),
			download  = MAX(connections.download, excluded.download)`
	return c.writeTx(&c.connsRetryAt, func(db *sqlite.Conn) error {
		for _, r := range batch {
			if err := sqlitex.Execute(db, q, &sqlitex.ExecOptions{
				Args: []any{r.ID, r.StartedAt, r.LastSeen, nullStr(r.SrcIP), nullStr(r.Host), nullStr(r.DestIP), nullStr(r.Rule), nullStr(r.Proxy), r.Upload, r.Download},
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

var (
	reConnMatch = regexp.MustCompile(`^\[(TCP|UDP)\]\s+(\S+)\s+-->\s+(\S+)\s+match\s+(.+?)\s+using\s+(.+)$`)
	reDialErr   = regexp.MustCompile(`^\[(TCP|UDP)\]\s+dial\s+(.+?)\s+(?:\(match\s+(.+)\)\s+)?(\S+)\s+-->\s+(\S+)\s+error:\s+(.+)$`)
)

func decodeLog(ts int64, data []byte) logRow {
	var p struct{ Level, Message, Type, Payload string }
	if json.Unmarshal(data, &p) == nil {
		if p.Message != "" {
			return parseLog(ts, p.Level, p.Message)
		}
		if p.Payload != "" {
			return parseLog(ts, p.Type, p.Payload)
		}
	}
	return parseLog(ts, "info", string(data))
}

func parseLog(ts int64, level, msg string) logRow {
	lvl := strings.ToLower(strings.TrimSpace(level))
	switch lvl {
	case "", "info":
		lvl = "info"
	case "warn":
		lvl = "warning"
	case "err":
		lvl = "error"
	}
	s := strings.TrimSpace(msg)
	r := logRow{TS: ts, Level: lvl, Type: "other", Raw: msg}
	if m := reDialErr.FindStringSubmatch(s); m != nil {
		r.Type, r.Proxy, r.Rule = "error", strings.TrimSpace(m[2]), strings.TrimSpace(m[3])
		r.SrcIP, _ = splitHostPort(m[4])
		r.Host, r.Port = splitHostPort(m[5])
	} else if m := reConnMatch.FindStringSubmatch(s); m != nil {
		r.Type, r.Rule, r.Proxy = strings.ToLower(m[1]), strings.TrimSpace(m[4]), strings.TrimSpace(m[5])
		r.SrcIP, _ = splitHostPort(m[2])
		r.Host, r.Port = splitHostPort(m[3])
	} else if strings.HasPrefix(s, "[DNS]") {
		if lvl == "error" || lvl == "warning" || strings.Contains(strings.ToLower(s), "error:") {
			r.Type = "error"
		} else {
			r.Type = "dns"
		}
	} else if lvl == "error" {
		r.Type = "error"
	}
	return r
}

func splitHostPort(addr string) (string, int) {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().String(), int(ap.Port())
	}
	if ip, err := netip.ParseAddr(strings.Trim(addr, "[]")); err == nil {
		return ip.String(), 0
	}
	if host, portStr, err := net.SplitHostPort(addr); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
			return host, p
		}
		return host, 0
	}
	return addr, 0
}

func toConnRow(c wsConn, nowMs int64) connRow {
	started := nowMs
	if t, err := time.Parse(time.RFC3339Nano, c.Start); err == nil {
		started = t.UTC().UnixMilli()
	}
	host := strings.TrimSpace(c.Metadata.Host)
	if host == "" {
		host = strings.TrimSpace(c.Metadata.SniffHost)
	}
	rule := strings.TrimSpace(c.Rule)
	if p := strings.TrimSpace(c.RulePayload); p != "" {
		rule += "(" + p + ")"
	}
	chains := slices.Clone(c.Chains)
	slices.Reverse(chains)
	return connRow{
		ID: c.ID, StartedAt: started, LastSeen: nowMs,
		SrcIP: strings.TrimSpace(c.Metadata.SourceIP), Host: host, DestIP: strings.TrimSpace(c.Metadata.DestinationIP),
		Rule: rule, Proxy: strings.Join(chains, "->"), Upload: c.Upload, Download: c.Download,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
