-- Input tables for an independent metrics writer. The switcher only reads these.
CREATE TABLE IF NOT EXISTS servers (
  id TEXT PRIMARY KEY,
  history_partition_id INTEGER NOT NULL UNIQUE CHECK(history_partition_id BETWEEN 1 AND 900)
);
CREATE TABLE IF NOT EXISTS metrics_history (
  id INTEGER PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id),
  ip_v4 TEXT NOT NULL,
  timestamp INTEGER NOT NULL,
  ping_ct REAL, loss_ct REAL, ping_bd REAL, loss_bd REAL, ping_cu REAL, loss_cu REAL,
  ping_cm REAL, loss_cm REAL, ping_node_1 REAL, loss_node_1 REAL,
  ping_node_2 REAL, loss_node_2 REAL, ping_node_3 REAL, loss_node_3 REAL,
  ping_node_4 REAL, loss_node_4 REAL
);
