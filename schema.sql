CREATE TABLE IF NOT EXISTS logs (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      INTEGER NOT NULL, -- Unix ms (UTC)
    level   TEXT NOT NULL,    -- debug / info / warning / error
    type    TEXT NOT NULL,    -- tcp / udp / dns / error / system / other
    src_ip  TEXT,
    host    TEXT,
    port    INTEGER,
    rule    TEXT,
    proxy   TEXT,
    raw     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_ts      ON logs(ts);
CREATE INDEX IF NOT EXISTS idx_logs_host_ts ON logs(host, ts);
CREATE INDEX IF NOT EXISTS idx_logs_src_ts  ON logs(src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_logs_type_ts ON logs(type, ts);

CREATE TABLE IF NOT EXISTS connections (
    id          TEXT PRIMARY KEY, -- Mihomo connection UUID
    started_at  INTEGER NOT NULL, -- Unix ms (UTC)
    last_seen   INTEGER NOT NULL, -- Unix ms (UTC)
    src_ip      TEXT,
    host        TEXT,
    dest_ip     TEXT,             -- NULL under fake-ip when real IP is unobserved
    rule        TEXT,
    proxy       TEXT,
    upload      INTEGER NOT NULL, -- cumulative bytes observed for this UUID
    download    INTEGER NOT NULL  -- cumulative bytes observed for this UUID
);
CREATE INDEX IF NOT EXISTS idx_conns_last_seen  ON connections(last_seen);
CREATE INDEX IF NOT EXISTS idx_conns_started_at ON connections(started_at);
CREATE INDEX IF NOT EXISTS idx_conns_host_last  ON connections(host, last_seen);
CREATE INDEX IF NOT EXISTS idx_conns_src_last   ON connections(src_ip, last_seen);
