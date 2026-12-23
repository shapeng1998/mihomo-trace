package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

const (
	maxSQLBytes       = 16 << 10
	queryTimeout      = 5 * time.Second
	maxQueryRows      = 500
	maxQueryRespBytes = 2 << 20
	maxConcurrentQ    = 4
)

type httpErr struct {
	status int
	msg    string
}

func (e *httpErr) Error() string { return e.msg }

type queryResponse struct {
	Columns   []string          `json:"columns"`
	Rows      []json.RawMessage `json:"rows"`
	Truncated bool              `json:"truncated"`
}

func newHTTPHandler(dbPath string, col *collector) http.Handler {
	sem := make(chan struct{}, maxConcurrentQ)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, col.health())
	})
	mux.HandleFunc("POST /query", func(w http.ResponseWriter, r *http.Request) {
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many concurrent queries"})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxSQLBytes)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "SQL query exceeds max size"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
			return
		}
		sqlText := strings.TrimSpace(string(body))
		if sqlText == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SQL query cannot be empty"})
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
		defer cancel()
		res, err := executeReadOnlyQuery(ctx, dbPath, sqlText, maxQueryRespBytes)
		if err != nil {
			status := http.StatusBadRequest
			var he *httpErr
			if errors.As(err, &he) {
				status = he.status
			} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				status = http.StatusGatewayTimeout
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
	return mux
}

func executeReadOnlyQuery(ctx context.Context, dbPath, sqlText string, maxRespBytes int) (queryResponse, error) {
	if strings.IndexByte(sqlText, 0) >= 0 {
		return queryResponse{}, &httpErr{http.StatusBadRequest, "NUL bytes are not allowed in SQL"}
	}
	conn, err := sqlite.OpenConn(dbPath, sqlite.OpenReadOnly)
	if err != nil {
		return queryResponse{}, &httpErr{http.StatusInternalServerError, fmt.Sprintf("open readonly db: %v", err)}
	}
	defer conn.Close()

	conn.SetBusyTimeout(2 * time.Second)
	if err := sqlitex.ExecuteTransient(conn, "PRAGMA query_only = ON;", nil); err != nil {
		return queryResponse{}, &httpErr{http.StatusInternalServerError, err.Error()}
	}
	conn.Limit(sqlite.LimitAttached, 0)
	conn.Limit(sqlite.LimitSQLLength, maxSQLBytes)
	conn.Limit(sqlite.LimitLength, 1<<20)
	conn.Limit(sqlite.LimitColumn, 100)
	conn.Limit(sqlite.LimitExprDepth, 100)

	if err := conn.SetAuthorizer(sqlite.AuthorizeFunc(func(a sqlite.Action) sqlite.AuthResult {
		switch a.Type() {
		case sqlite.OpSelect, sqlite.OpRead, sqlite.OpFunction, sqlite.OpRecursive:
			return sqlite.AuthResultOK
		}
		return sqlite.AuthResultDeny
	})); err != nil {
		return queryResponse{}, &httpErr{http.StatusInternalServerError, err.Error()}
	}
	conn.SetInterrupt(ctx.Done())

	stmt, trailing, err := conn.PrepareTransient(sqlText)
	if err != nil {
		if ctx.Err() != nil {
			return queryResponse{}, ctx.Err()
		}
		return queryResponse{}, err
	}
	defer stmt.Finalize()
	if stmt.ColumnCount() == 0 {
		return queryResponse{}, &httpErr{http.StatusBadRequest, "SQL query must return columns"}
	}
	for rest := sqlText[len(sqlText)-trailing:]; strings.TrimSpace(rest) != ""; {
		extra, more, err := conn.PrepareTransient(rest)
		if err != nil {
			return queryResponse{}, &httpErr{http.StatusBadRequest, "multiple SQL statements are not allowed"}
		}
		hasCols := extra.ColumnCount() > 0
		_ = extra.Finalize()
		if hasCols || more >= len(rest) {
			return queryResponse{}, &httpErr{http.StatusBadRequest, "multiple SQL statements are not allowed"}
		}
		rest = rest[len(rest)-more:]
	}

	cols := make([]string, stmt.ColumnCount())
	seen := make(map[string]struct{}, len(cols))
	for i := range cols {
		name := stmt.ColumnName(i)
		if name == "" {
			return queryResponse{}, &httpErr{http.StatusBadRequest, fmt.Sprintf("duplicate or empty column name at index %d; use AS aliases", i)}
		}
		if _, dup := seen[name]; dup {
			return queryResponse{}, &httpErr{http.StatusBadRequest, fmt.Sprintf("duplicate column name %q; use AS aliases", name)}
		}
		seen[name], cols[i] = struct{}{}, name
	}

	colsJSON, _ := json.Marshal(cols)
	res := queryResponse{Columns: cols, Rows: make([]json.RawMessage, 0)}
	used := len(colsJSON) + 48

	for {
		hasRow, err := stmt.Step()
		if err != nil {
			if ctx.Err() != nil {
				return queryResponse{}, ctx.Err()
			}
			return queryResponse{}, err
		}
		if !hasRow {
			break
		}
		if len(res.Rows) >= maxQueryRows {
			res.Truncated = true
			break
		}
		row := make(map[string]any, len(cols))
		for i, name := range cols {
			switch stmt.ColumnType(i) {
			case sqlite.TypeNull:
				row[name] = nil
			case sqlite.TypeInteger:
				row[name] = stmt.ColumnInt64(i)
			case sqlite.TypeFloat:
				f := stmt.ColumnFloat(i)
				if math.IsNaN(f) || math.IsInf(f, 0) {
					return queryResponse{}, &httpErr{http.StatusBadRequest, fmt.Sprintf("non-finite float in column %q", name)}
				}
				row[name] = f
			case sqlite.TypeBlob:
				b := make([]byte, stmt.ColumnLen(i))
				stmt.ColumnBytes(i, b)
				row[name] = b
			default:
				row[name] = stmt.ColumnText(i)
			}
		}
		encoded, err := json.Marshal(row)
		if err != nil {
			return queryResponse{}, &httpErr{http.StatusInternalServerError, err.Error()}
		}
		if used+len(encoded)+1 > maxRespBytes {
			res.Truncated = true
			break
		}
		used += len(encoded) + 1
		res.Rows = append(res.Rows, encoded)
	}
	return res, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if json.NewEncoder(&buf).Encode(v) != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"encode response failed"}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
