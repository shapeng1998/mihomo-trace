Mihomo `/logs` and `/connections` SQLite WAL collector with read-only HTTP API (`GET /health`, `POST /query` with raw SQL; see `schema.sql`).
Keep flat `package main`: `collect.go` writes only, `query.go` executes read-only SQL only—no business routes, backups, or extra abstractions.
