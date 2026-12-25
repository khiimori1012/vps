CREATE TABLE IF NOT EXISTS ops_edge_switcher_state (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  owner TEXT, until_ms INTEGER NOT NULL DEFAULT 0, snapshot TEXT NOT NULL DEFAULT '{}'
);
INSERT OR IGNORE INTO ops_edge_switcher_state(singleton) VALUES(1);
CREATE TABLE IF NOT EXISTS ops_edge_alerts (
  event TEXT PRIMARY KEY, created_ms INTEGER NOT NULL,
  body TEXT, attempts INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL CHECK(status IN ('pending','unknown','accepted','failed'))
);
CREATE TABLE IF NOT EXISTS ops_edge_drill (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  scenario TEXT NOT NULL CHECK(scenario IN ('fastest','fallback','traffic','receipt')),
  start_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ops_edge_alerts_status_created ON ops_edge_alerts(status, created_ms);
