package main

import (
	"context"
	_ "embed"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"zombiezen.com/go/sqlite"
	"zombiezen.com/go/sqlite/sqlitex"
)

//go:embed schema.sql
var schemaSQL string

var version = "dev"

const retentionDays = 30

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func openWriteDB(dbPath string) (*sqlite.Conn, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, err
	}
	conn, err := sqlite.OpenConn(dbPath, sqlite.OpenReadWrite|sqlite.OpenCreate|sqlite.OpenWAL)
	if err != nil {
		return nil, err
	}
	conn.SetBusyTimeout(5 * time.Second)
	for _, p := range []string{"PRAGMA synchronous=NORMAL;", "PRAGMA temp_store=MEMORY;", "PRAGMA wal_autocheckpoint=1000;"} {
		if err := sqlitex.ExecuteTransient(conn, p, nil); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	if err := sqlitex.ExecuteScript(conn, schemaSQL, nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func main() {
	apiURL := envOr("MIHOMO_API_URL", "http://127.0.0.1:9090")
	dbPath := envOr("DB_PATH", "trace.db")
	listenAddr := envOr("LISTEN_ADDR", ":28490")

	db, err := openWriteDB(dbPath)
	if err != nil {
		log.Fatalf("open db: %v", err)
	}

	col := &collector{apiURL: apiURL, dbPath: dbPath, db: db}
	srv := &http.Server{
		Addr: listenAddr, Handler: newHTTPHandler(dbPath, col),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("mihomo-trace %s starting (api=%s listen=%s db=%s retention=%dd)", version, apiURL, listenAddr, dbPath, retentionDays)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); col.run(ctx) }()

	srvErrCh := make(chan error, 1)
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErrCh <- err
			stop()
		}
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := srv.Shutdown(shutCtx); err != nil {
		log.Printf("http shutdown: %v", err)
	}
	cancel()
	wg.Wait()
	col.close()

	select {
	case err := <-srvErrCh:
		log.Fatalf("http error: %v", err)
	default:
	}
}
