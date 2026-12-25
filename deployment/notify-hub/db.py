"""SQLite WAL persistence layer and encrypted credential store for Notify Hub."""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from crypto_util import SecretBox, redact_secrets, sha256_hex

DEFAULT_BASE_URL = "https://" + os.getenv("NOTIFY_HUB_DOMAIN", "notify.example.com")
DEFAULT_EGRESS_IP = os.getenv("NOTIFY_HUB_EGRESS_IP", "198.51.100.20")
VALID_PROVIDERS = ("wecom", "dingtalk", "feishu", "smtp")
VALID_PERSONAL_CHANNELS = ("wecom", "dingtalk", "feishu", "email")
VALID_GROUP_PLATFORMS = ("dingtalk_group", "feishu_group", "wecom_group")

DEFAULT_SETTINGS: Dict[str, str] = {
    "rate_limit_hourly": "60",
    "rate_limit_daily": "200",
    "rate_limit_email_daily": "30",
    "rate_limit_ip_per_min": "120",
    "rate_limit_login_per_15m": "10",
    "media_ttl_hours": "24",
    "media_max_total_bytes": str(512 * 1024**2),
    "media_max_user_bytes": str(128 * 1024**2),
    "media_min_free_disk_bytes": str(2 * 1024**3),
    "base_url": DEFAULT_BASE_URL,
    "egress_ip": DEFAULT_EGRESS_IP,
}

DELIVERY_SCHEMA = """
CREATE TABLE IF NOT EXISTS deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    channel_label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL CHECK(status IN ('pending', 'sent', 'partial', 'failed', 'skipped', 'unconfirmed')),
    latency_ms INTEGER NOT NULL DEFAULT 0,
    provider_msg_id TEXT NOT NULL DEFAULT '',
    error_summary TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
"""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin', 'member')),
    send_key_hash TEXT NOT NULL UNIQUE,
    send_key_prefix TEXT NOT NULL,
    send_key_enc TEXT NOT NULL,
    disabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS invites (
    code TEXT PRIMARY KEY,
    created_by INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    max_uses INTEGER NOT NULL,
    used_count INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS provider_configs (
    provider TEXT PRIMARY KEY CHECK(provider IN ('wecom', 'dingtalk', 'feishu', 'smtp')),
    enabled INTEGER NOT NULL DEFAULT 0,
    config_enc TEXT NOT NULL DEFAULT '',
    public_meta_json TEXT NOT NULL DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_bindings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK(channel IN ('wecom', 'dingtalk', 'feishu', 'email', 'webhook_dingtalk', 'webhook_feishu', 'webhook_wecom')),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'disabled', 'error')),
    target_id TEXT NOT NULL DEFAULT '',
    target_label TEXT NOT NULL DEFAULT '',
    secret_enc TEXT NOT NULL DEFAULT '',
    is_default INTEGER NOT NULL DEFAULT 1,
    last_error TEXT NOT NULL DEFAULT '',
    bound_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, channel)
);
CREATE INDEX IF NOT EXISTS idx_bindings_user ON user_bindings(user_id);

CREATE TABLE IF NOT EXISTS user_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    slug TEXT NOT NULL,
    name TEXT NOT NULL,
    platform TEXT NOT NULL CHECK(platform IN ('dingtalk_group', 'feishu_group', 'wecom_group')),
    webhook_url_enc TEXT NOT NULL,
    secret_enc TEXT NOT NULL DEFAULT '',
    url_masked TEXT NOT NULL,
    is_default INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'disabled', 'error')),
    last_error TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(user_id, slug)
);
CREATE INDEX IF NOT EXISTS idx_groups_user ON user_groups(user_id);

CREATE TABLE IF NOT EXISTS bind_challenges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    code TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL DEFAULT '',
    target_hint TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'confirmed', 'expired')),
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_challenges_code ON bind_challenges(channel, code, status);
CREATE INDEX IF NOT EXISTS idx_challenges_token ON bind_challenges(token_hash);
CREATE INDEX IF NOT EXISTS idx_challenges_user_ch ON bind_challenges(user_id, channel, created_at);

CREATE TABLE IF NOT EXISTS media_reservations (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    size_bytes INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS media_files (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL DEFAULT 'message' CHECK(purpose IN ('message', 'provider_qr')),
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    disk_path TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    deleted_at INTEGER,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_media_user ON media_files(user_id);
CREATE INDEX IF NOT EXISTS idx_media_exp ON media_files(purpose, expires_at);

CREATE TABLE IF NOT EXISTS messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    idempotency_key TEXT,
    source TEXT NOT NULL CHECK(source IN ('api_v1', 'serverchan', 'web_test', 'group_test')),
    title TEXT NOT NULL,
    body_preview TEXT NOT NULL,
    media_tokens_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL CHECK(status IN ('pending', 'sending', 'sent', 'partial', 'failed', 'unconfirmed')),
    created_at TEXT NOT NULL,
    UNIQUE(user_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS idx_messages_user_seq ON messages(user_id, seq DESC);

""" + DELIVERY_SCHEMA + """
CREATE INDEX IF NOT EXISTS idx_deliveries_msg ON deliveries(message_id);

CREATE TABLE IF NOT EXISTS callback_dedup (
    provider TEXT NOT NULL,
    event_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (provider, event_id)
);
CREATE INDEX IF NOT EXISTS idx_cb_dedup_exp ON callback_dedup(expires_at);

CREATE TABLE IF NOT EXISTS rate_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bucket TEXT NOT NULL,
    ts INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_bucket_ts ON rate_events(bucket, ts);

CREATE TABLE IF NOT EXISTS quota_usage (
    metric TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def month_key_utc(ts: Optional[int] = None) -> str:
    dt = datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc)
    return dt.strftime("%Y-%m")


class Database:
    """Thread-safe SQLite WAL database wrapper with Fernet credential encryption."""

    def __init__(
        self,
        db_path: str | Path,
        secret_box: SecretBox,
        media_dir: Optional[str | Path] = None,
        base_url: Optional[str] = None,
    ) -> None:
        self.db_path = Path(db_path).resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.db_path.parent, 0o700)
        except OSError:
            pass
        self.media_dir = Path(media_dir).resolve() if media_dir else (self.db_path.parent / "media")
        self.qr_dir = self.db_path.parent / "qr"
        self.media_dir.mkdir(parents=True, exist_ok=True)
        self.qr_dir.mkdir(parents=True, exist_ok=True)
        self.secret_box = secret_box
        self._write_lock = threading.RLock()
        self._init_schema(base_url=base_url)

    def _connect(self, busy_timeout_ms: int = 30000) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=busy_timeout_ms / 1000, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    @contextlib.contextmanager
    def read_conn(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextlib.contextmanager
    def transaction(self, busy_timeout_ms: Optional[int] = None) -> Iterator[sqlite3.Connection]:
        # The Python writer lock and SQLite must share one wait allowance.
        seconds = -1 if busy_timeout_ms is None else max(0, busy_timeout_ms) / 1000
        until = time.monotonic() + seconds
        if not self._write_lock.acquire(timeout=seconds):
            raise sqlite3.OperationalError("database is locked")
        try:
            def remaining_ms():
                return 30000 if busy_timeout_ms is None else max(0, int((until - time.monotonic()) * 1000))

            conn = self._connect(remaining_ms())
            try:
                if busy_timeout_ms is not None:
                    conn.execute(f"PRAGMA busy_timeout={remaining_ms()}")
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except Exception:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        finally:
            self._write_lock.release()

    def _init_schema(self, base_url: Optional[str] = None) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                # SQLite cannot add an allowed CHECK value in place. Preserve ids and receipts.
                conn.execute("BEGIN IMMEDIATE")
                schema = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='deliveries'").fetchone()[0]
                if "'partial'" not in schema:
                    conn.execute("ALTER TABLE deliveries RENAME TO old_deliveries")
                    conn.execute(DELIVERY_SCHEMA)
                    conn.execute("INSERT INTO deliveries SELECT * FROM old_deliveries")
                    conn.execute("DROP TABLE old_deliveries")
                    conn.execute("CREATE INDEX idx_deliveries_msg ON deliveries(message_id)")
                conn.execute("COMMIT")
                now = utc_now_iso()
                conn.execute("DELETE FROM media_reservations WHERE expires_at <= ?", (int(time.time()),))
                for key, val in DEFAULT_SETTINGS.items():
                    conn.execute(
                        "INSERT OR IGNORE INTO app_settings (key, value, updated_at) VALUES (?, ?, ?)",
                        (key, val, now),
                    )
                if base_url:
                    conn.execute(
                        "INSERT INTO app_settings (key, value, updated_at) VALUES ('base_url', ?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                        (base_url.rstrip("/"), now),
                    )
                for provider in VALID_PROVIDERS:
                    conn.execute(
                        "INSERT OR IGNORE INTO provider_configs (provider, enabled, config_enc, public_meta_json, updated_at) "
                        "VALUES (?, 0, '', '{}', ?)",
                        (provider, now),
                    )
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Settings & Quotas
    # ------------------------------------------------------------------

    def get_setting(self, key: str, default: str = "") -> str:
        with self.read_conn() as conn:
            row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def get_setting_int(self, key: str, default: int) -> int:
        val = self.get_setting(key, str(default))
        try:
            return int(val)
        except ValueError:
            return default

    def get_all_settings(self) -> Dict[str, Any]:
        with self.read_conn() as conn:
            rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
        raw = dict(DEFAULT_SETTINGS)
        for r in rows:
            raw[r["key"]] = r["value"]
        return {
            "rate_limit_hourly": int(raw["rate_limit_hourly"]),
            "rate_limit_daily": int(raw["rate_limit_daily"]),
            "rate_limit_email_daily": int(raw["rate_limit_email_daily"]),
            "media_ttl_hours": int(raw["media_ttl_hours"]),
            "media_max_total_bytes": int(raw["media_max_total_bytes"]),
            "media_max_user_bytes": int(raw["media_max_user_bytes"]),
            "media_min_free_disk_bytes": int(raw["media_min_free_disk_bytes"]),
            "base_url": raw["base_url"].rstrip("/"),
            "egress_ip": raw["egress_ip"],
        }

    def update_settings(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        now = utc_now_iso()
        with self.transaction() as conn:
            for key, val in updates.items():
                conn.execute(
                    "INSERT INTO app_settings (key, value, updated_at) VALUES (?, ?, ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                    (key, str(val), now),
                )
        return self.get_all_settings()

    def increment_monthly_quota(self, metric_prefix: str, delta: int = 1) -> int:
        metric = f"{metric_prefix}:{month_key_utc()}"
        now = utc_now_iso()
        with self.transaction(50) as conn:
            conn.execute(
                "INSERT INTO quota_usage (metric, count, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(metric) DO UPDATE SET count = count + excluded.count, updated_at = excluded.updated_at",
                (metric, delta, now),
            )
            row = conn.execute("SELECT count FROM quota_usage WHERE metric = ?", (metric,)).fetchone()
            return int(row["count"]) if row else delta

    def get_monthly_quota(self, metric_prefix: str) -> int:
        metric = f"{metric_prefix}:{month_key_utc()}"
        with self.read_conn() as conn:
            row = conn.execute("SELECT count FROM quota_usage WHERE metric = ?", (metric,)).fetchone()
            return int(row["count"]) if row else 0

    def count_bound_users(self, channel: str) -> int:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(DISTINCT user_id) AS cnt FROM user_bindings WHERE channel = ? AND status != 'disabled'",
                (channel,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_media_usage_stats(self, now: Optional[int] = None) -> Dict[str, Any]:
        cur = int(time.time()) if now is None else now
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes "
                "FROM media_files WHERE purpose = 'message' AND deleted_at IS NULL AND expires_at > ?",
                (cur,),
            ).fetchone()
        total_bytes = int(row["total_bytes"]) if row else 0
        return {
            "active_count": int(row["cnt"]) if row else 0,
            "total_bytes": total_bytes,
            "total_mb": round(total_bytes / (1024 * 1024), 2),
        }

    # ------------------------------------------------------------------
    # Provider Configs (Admin Base Configuration)
    # ------------------------------------------------------------------

    def get_provider_config(self, provider: str) -> Dict[str, Any]:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT provider, enabled, config_enc, public_meta_json, updated_at "
                "FROM provider_configs WHERE provider = ?",
                (provider,),
            ).fetchone()
        if not row:
            return {"provider": provider, "enabled": False, "config": {}, "public_meta": {}, "updated_at": ""}
        cfg = self.secret_box.decrypt_json(row["config_enc"]) if row["config_enc"] else {}
        try:
            meta = json.loads(row["public_meta_json"] or "{}")
        except Exception:
            meta = {}
        return {
            "provider": row["provider"],
            "enabled": bool(row["enabled"]),
            "config": cfg if isinstance(cfg, dict) else {},
            "public_meta": meta if isinstance(meta, dict) else {},
            "updated_at": row["updated_at"],
        }

    def save_provider_config(
        self,
        provider: str,
        enabled: bool,
        new_fields: Dict[str, Any],
        secret_keys: Tuple[str, ...],
        public_meta_updates: Dict[str, Any],
    ) -> Dict[str, Any]:
        if provider not in VALID_PROVIDERS:
            raise ValueError(f"unsupported provider: {provider}")
        current = self.get_provider_config(provider)
        merged = dict(current["config"])
        for k, v in new_fields.items():
            if k in secret_keys:
                # Preserve existing secret when incoming field is blank/None
                if isinstance(v, str) and v.strip():
                    merged[k] = v.strip()
            else:
                if v is not None:
                    merged[k] = v
        meta = dict(public_meta_updates)
        # Track boolean flags for whether each secret is present (never expose secret values!)
        for sk in secret_keys:
            meta[f"has_{sk}"] = bool(str(merged.get(sk, "")).strip())

        enc = self.secret_box.encrypt_json(merged)
        now = utc_now_iso()
        with self.transaction() as conn:
            # Preserve any QR replacement committed while the form was being saved.
            latest = conn.execute("SELECT public_meta_json FROM provider_configs WHERE provider=?", (provider,)).fetchone()
            meta = {**json.loads(latest[0]), **meta}
            conn.execute(
                "INSERT INTO provider_configs (provider, enabled, config_enc, public_meta_json, updated_at) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(provider) DO UPDATE SET enabled=excluded.enabled, config_enc=excluded.config_enc, "
                "public_meta_json=excluded.public_meta_json, updated_at=excluded.updated_at",
                (provider, 1 if enabled else 0, enc, json.dumps(meta, ensure_ascii=False), now),
            )
        return self.get_provider_config(provider)

    def update_provider_public_meta(self, provider: str, updates: Dict[str, Any]) -> Dict[str, Any]:
        with self.transaction() as conn:
            row = conn.execute("SELECT public_meta_json FROM provider_configs WHERE provider=?", (provider,)).fetchone()
            if not row:
                raise ValueError("未知平台")
            previous = json.loads(row[0])
            conn.execute(
                "UPDATE provider_configs SET public_meta_json = ?, updated_at = ? WHERE provider = ?",
                (json.dumps({**previous, **updates}, ensure_ascii=False), utc_now_iso(), provider),
            )
        return previous

    def is_provider_ready(self, provider: str) -> bool:
        cfg = self.get_provider_config(provider)
        if not cfg["enabled"]:
            return False
        c = cfg["config"]
        if provider == "wecom":
            return bool(c.get("corp_id") and c.get("agent_id") and c.get("corp_secret"))
        if provider == "dingtalk":
            return bool(c.get("client_id") and c.get("client_secret"))
        if provider == "feishu":
            return bool(c.get("app_id") and c.get("app_secret"))
        if provider == "smtp":
            return bool(c.get("host") and c.get("port") and c.get("from_email"))
        return False

    # ------------------------------------------------------------------
    # Bind Challenges & Callback Deduplication
    # ------------------------------------------------------------------

    def claim_callback_event(self, provider: str, event_id: str, ttl_seconds: int = 86400) -> bool:
        """Atomically record callback event_id. Returns True if new, False if duplicate."""
        if not event_id:
            return True
        now = int(time.time())
        with self.transaction() as conn:
            conn.execute("DELETE FROM callback_dedup WHERE expires_at <= ?", (now,))
            cur = conn.execute(
                "INSERT OR IGNORE INTO callback_dedup (provider, event_id, expires_at) VALUES (?, ?, ?)",
                (provider, event_id, now + ttl_seconds),
            )
            return cur.rowcount == 1

    def create_code_challenge(self, user_id: int, channel: str, ttl_seconds: int = 600) -> Dict[str, Any]:
        now = int(time.time())
        expires_at = now + ttl_seconds
        with self.transaction() as conn:
            # Expire older pending challenges for this user+channel
            conn.execute(
                "UPDATE bind_challenges SET status = 'expired' "
                "WHERE user_id = ? AND channel = ? AND status = 'pending'",
                (user_id, channel),
            )
            # Generate globally unique 6-digit active code for this channel
            code = ""
            for _ in range(30):
                candidate = f"{secrets.randbelow(900000) + 100000:06d}"
                exists = conn.execute(
                    "SELECT 1 FROM bind_challenges WHERE channel = ? AND code = ? AND status = 'pending' AND expires_at > ?",
                    (channel, candidate, now),
                ).fetchone()
                if not exists:
                    code = candidate
                    break
            if not code:
                raise RuntimeError("unable to allocate unique bind code")
            cur = conn.execute(
                "INSERT INTO bind_challenges (user_id, channel, code, token_hash, target_hint, status, expires_at, created_at) "
                "VALUES (?, ?, ?, '', '', 'pending', ?, ?)",
                (user_id, channel, code, expires_at, now),
            )
            cid = int(cur.lastrowid)
        return {
            "challenge_id": cid,
            "channel": channel,
            "code": code,
            "display_code": f"绑定 {code}",
            "status": "pending",
            "expires_at": expires_at,
            "expires_in": ttl_seconds,
        }

    def get_latest_challenge_created_at(self, user_id: int, channel: str) -> Optional[int]:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT MAX(created_at) AS ts FROM bind_challenges WHERE user_id = ? AND channel = ?",
                (user_id, channel),
            ).fetchone()
            return int(row["ts"]) if row and row["ts"] is not None else None

    def create_token_challenge(
        self,
        user_id: int,
        channel: str,
        raw_token: str,
        target_hint: str,
        ttl_seconds: int = 900,
    ) -> Dict[str, Any]:
        now = int(time.time())
        expires_at = now + ttl_seconds
        token_hash = sha256_hex(raw_token)
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO bind_challenges (user_id, channel, code, token_hash, target_hint, status, expires_at, created_at) "
                "VALUES (?, ?, '', ?, ?, 'pending', ?, ?)",
                (user_id, channel, token_hash, target_hint, expires_at, now),
            )
            cid = int(cur.lastrowid)
        return {
            "challenge_id": cid,
            "channel": channel,
            "status": "pending",
            "expires_at": expires_at,
            "expires_in": ttl_seconds,
        }

    def get_challenge_for_user(self, challenge_id: int, user_id: int) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT id, user_id, channel, code, target_hint, status, expires_at, created_at "
                "FROM bind_challenges WHERE id = ? AND user_id = ?",
                (challenge_id, user_id),
            ).fetchone()
        if not row:
            return None
        st = row["status"]
        if st == "pending" and int(row["expires_at"]) <= now:
            st = "expired"
        return {
            "challenge_id": int(row["id"]),
            "channel": row["channel"],
            "code": row["code"],
            "target_hint": row["target_hint"],
            "status": st,
            "expires_at": int(row["expires_at"]),
            "remaining_seconds": max(0, int(row["expires_at"]) - now),
        }

    def consume_code_challenge_guarded(
        self,
        channel: str,
        sender_id: str,
        code: str,
        target_id: str,
        target_label: str,
        *,
        max_failures: int = 5,
        window_seconds: int = 600,
    ) -> Tuple[str, Optional[Dict[str, Any]]]:
        """Atomically enforce per-sender sliding-window brute-force limit before matching 6-digit code.

        Returns ``("ok", bound_info)``, ``("invalid", None)``, or ``("rate_limited", None)``.
        """
        now_ts = int(time.time())
        now_iso = utc_now_iso()
        cutoff = now_ts - window_seconds
        bucket = f"bind_code_fail:{channel}:{sender_id}"
        with self.transaction() as conn:
            conn.execute("DELETE FROM rate_events WHERE bucket = ? AND ts <= ?", (bucket, cutoff))
            fail_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM rate_events WHERE bucket = ? AND ts > ?",
                (bucket, cutoff),
            ).fetchone()
            if fail_row and int(fail_row["cnt"]) >= max_failures:
                return "rate_limited", None

            row = conn.execute(
                "SELECT id, user_id FROM bind_challenges "
                "WHERE channel = ? AND code = ? AND status = 'pending' AND expires_at > ? "
                "ORDER BY id DESC LIMIT 1",
                (channel, code, now_ts),
            ).fetchone()
            if not row:
                conn.execute("INSERT INTO rate_events (bucket, ts) VALUES (?, ?)", (bucket, now_ts))
                return "invalid", None
            cid = int(row["id"])
            uid = int(row["user_id"])
            cur = conn.execute(
                "UPDATE bind_challenges SET status = 'confirmed' WHERE id = ? AND status = 'pending'",
                (cid,),
            )
            if cur.rowcount != 1:
                conn.execute("INSERT INTO rate_events (bucket, ts) VALUES (?, ?)", (bucket, now_ts))
                return "invalid", None
            conn.execute("DELETE FROM rate_events WHERE bucket = ?", (bucket,))
            conn.execute(
                "INSERT INTO user_bindings (user_id, channel, status, target_id, target_label, secret_enc, is_default, last_error, bound_at, updated_at) "
                "VALUES (?, ?, 'active', ?, ?, '', 1, '', ?, ?) "
                "ON CONFLICT(user_id, channel) DO UPDATE SET status='active', target_id=excluded.target_id, "
                "target_label=excluded.target_label, is_default=1, last_error='', updated_at=excluded.updated_at",
                (uid, channel, target_id, target_label, now_iso, now_iso),
            )
            user_row = conn.execute("SELECT username FROM users WHERE id = ?", (uid,)).fetchone()
            return "ok", {
                "challenge_id": cid,
                "user_id": uid,
                "username": user_row["username"] if user_row else "",
                "channel": channel,
                "target_id": target_id,
                "target_label": target_label,
            }

    def consume_code_challenge(
        self, channel: str, code: str, target_id: str, target_label: str
    ) -> Optional[Dict[str, Any]]:
        """Atomically match an active 6-digit code and activate the user's binding."""
        status, bound = self.consume_code_challenge_guarded(channel, target_id, code, target_id, target_label)
        return bound if status == "ok" else None

    def consume_token_challenge(
        self,
        channel: str,
        raw_token: str,
        target_id: str,
        target_label: str,
        expected_user_id: Optional[int] = None,
        binding_channel: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Atomically consume a single-use token challenge and activate binding."""
        now_ts = int(time.time())
        now_iso = utc_now_iso()
        token_hash = sha256_hex(raw_token)
        target_channel = binding_channel or channel
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT id, user_id, target_hint FROM bind_challenges "
                "WHERE channel = ? AND token_hash = ? AND status = 'pending' AND expires_at > ?",
                (channel, token_hash, now_ts),
            ).fetchone()
            if not row:
                return None
            uid = int(row["user_id"])
            if expected_user_id is not None and uid != expected_user_id:
                return None
            cur = conn.execute(
                "UPDATE bind_challenges SET status = 'confirmed' WHERE id = ? AND status = 'pending'",
                (int(row["id"]),),
            )
            if cur.rowcount != 1:
                return None
            final_target = target_id or row["target_hint"]
            conn.execute(
                "INSERT INTO user_bindings (user_id, channel, status, target_id, target_label, secret_enc, is_default, last_error, bound_at, updated_at) "
                "VALUES (?, ?, 'active', ?, ?, '', 1, '', ?, ?) "
                "ON CONFLICT(user_id, channel) DO UPDATE SET status='active', target_id=excluded.target_id, "
                "target_label=excluded.target_label, is_default=1, last_error='', updated_at=excluded.updated_at",
                (uid, target_channel, final_target, target_label, now_iso, now_iso),
            )
            return {
                "challenge_id": int(row["id"]),
                "user_id": uid,
                "channel": target_channel,
                "target_id": final_target,
                "target_label": target_label,
            }

    # ------------------------------------------------------------------
    # User Bindings (Strictly Tenant-Scoped)
    # ------------------------------------------------------------------

    def list_user_bindings(self, user_id: int) -> Dict[str, Dict[str, Any]]:
        with self.read_conn() as conn:
            rows = conn.execute(
                "SELECT id, channel, status, target_id, target_label, is_default, last_error, bound_at, updated_at "
                "FROM user_bindings WHERE user_id = ?",
                (user_id,),
            ).fetchall()
        out: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            out[r["channel"]] = {
                "id": int(r["id"]),
                "channel": r["channel"],
                "status": r["status"],
                "target_id": r["target_id"],
                "target_label": r["target_label"],
                "is_default": bool(r["is_default"]),
                "last_error": r["last_error"],
                "bound_at": r["bound_at"],
                "updated_at": r["updated_at"],
            }
        return out

    def upsert_user_binding(
        self,
        user_id: int,
        channel: str,
        target_id: str,
        target_label: str,
        is_default: bool = True,
        status: str = "active",
    ) -> None:
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO user_bindings (user_id, channel, status, target_id, target_label, secret_enc, is_default, last_error, bound_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, '', ?, '', ?, ?) "
                "ON CONFLICT(user_id, channel) DO UPDATE SET status=excluded.status, target_id=excluded.target_id, "
                "target_label=excluded.target_label, is_default=excluded.is_default, last_error='', updated_at=excluded.updated_at",
                (user_id, channel, status, target_id, target_label, 1 if is_default else 0, now, now),
            )

    def update_user_binding(
        self,
        user_id: int,
        channel: str,
        is_default: Optional[bool] = None,
        status: Optional[str] = None,
    ) -> bool:
        now = utc_now_iso()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT id, is_default, status FROM user_bindings WHERE user_id = ? AND channel = ?",
                (user_id, channel),
            ).fetchone()
            if not row:
                return False
            new_default = row["is_default"] if is_default is None else (1 if is_default else 0)
            new_status = row["status"] if status is None else status
            conn.execute(
                "UPDATE user_bindings SET is_default = ?, status = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                (new_default, new_status, now, int(row["id"]), user_id),
            )
            return True

    def delete_user_binding(self, user_id: int, channel: str) -> bool:
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM user_bindings WHERE user_id = ? AND channel = ?",
                (user_id, channel),
            )
            return cur.rowcount > 0

    def record_binding_result(self, user_id: int, channel: str, ok: bool, error_summary: str = "",
                              busy_timeout_ms: Optional[int] = None) -> None:
        now = utc_now_iso()
        with self.transaction(busy_timeout_ms) as conn:
            if ok:
                conn.execute(
                    "UPDATE user_bindings SET status = CASE WHEN status = 'error' THEN 'active' ELSE status END, "
                    "last_error = '', updated_at = ? WHERE user_id = ? AND channel = ?",
                    (now, user_id, channel),
                )
            else:
                conn.execute(
                    "UPDATE user_bindings SET status = CASE WHEN status = 'disabled' THEN 'disabled' ELSE 'error' END, "
                    "last_error = ?, updated_at = ? WHERE user_id = ? AND channel = ?",
                    (error_summary[:300], now, user_id, channel),
                )

    # ------------------------------------------------------------------
    # Multi-Group Push (`user_groups`, AC-11) — Strictly Tenant-Scoped
    # ------------------------------------------------------------------

    def _row_to_group(self, row: sqlite3.Row, include_secrets: bool = False) -> Dict[str, Any]:
        item: Dict[str, Any] = {
            "id": int(row["id"]),
            "user_id": int(row["user_id"]),
            "slug": row["slug"],
            "name": row["name"],
            "platform": row["platform"],
            "url_masked": row["url_masked"],
            "has_secret": bool(row["secret_enc"]),
            "is_default": bool(row["is_default"]),
            "status": row["status"],
            "last_error": row["last_error"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if include_secrets:
            item["webhook_url"] = self.secret_box.decrypt_text(row["webhook_url_enc"])
            item["secret"] = self.secret_box.decrypt_text(row["secret_enc"]) if row["secret_enc"] else ""
        return item

    def list_user_groups(self, user_id: int, include_secrets: bool = False) -> List[Dict[str, Any]]:
        with self.read_conn() as conn:
            rows = conn.execute(
                "SELECT * FROM user_groups WHERE user_id = ? ORDER BY id ASC",
                (user_id,),
            ).fetchall()
        return [self._row_to_group(r, include_secrets=include_secrets) for r in rows]

    def get_user_group(self, user_id: int, group_id: int, include_secrets: bool = False) -> Optional[Dict[str, Any]]:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM user_groups WHERE id = ? AND user_id = ?",
                (group_id, user_id),
            ).fetchone()
        return self._row_to_group(row, include_secrets=include_secrets) if row else None

    def get_user_group_by_slug(
        self, user_id: int, slug: str, include_secrets: bool = False
    ) -> Optional[Dict[str, Any]]:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM user_groups WHERE user_id = ? AND slug = ?",
                (user_id, slug),
            ).fetchone()
        return self._row_to_group(row, include_secrets=include_secrets) if row else None

    def create_user_group(
        self,
        user_id: int,
        slug: str,
        name: str,
        platform: str,
        webhook_url: str,
        secret: str,
        url_masked: str,
        is_default: bool,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        url_enc = self.secret_box.encrypt_text(webhook_url)
        sec_enc = self.secret_box.encrypt_text(secret) if secret else ""
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO user_groups (user_id, slug, name, platform, webhook_url_enc, secret_enc, url_masked, is_default, status, last_error, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', '', ?, ?)",
                (user_id, slug, name, platform, url_enc, sec_enc, url_masked, 1 if is_default else 0, now, now),
            )
            gid = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM user_groups WHERE id = ? AND user_id = ?", (gid, user_id)).fetchone()
        return self._row_to_group(row, include_secrets=False)

    def update_user_group(
        self,
        user_id: int,
        group_id: int,
        *,
        slug: Optional[str] = None,
        name: Optional[str] = None,
        platform: Optional[str] = None,
        webhook_url: Optional[str] = None,
        url_masked: Optional[str] = None,
        secret: Optional[str] = None,
        clear_secret: bool = False,
        is_default: Optional[bool] = None,
        status: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM user_groups WHERE id = ? AND user_id = ?",
                (group_id, user_id),
            ).fetchone()
            if not row:
                return None
            new_slug = row["slug"] if slug is None else slug
            new_name = row["name"] if name is None else name
            new_platform = row["platform"] if platform is None else platform
            new_url_enc = row["webhook_url_enc"] if not webhook_url else self.secret_box.encrypt_text(webhook_url)
            new_url_masked = row["url_masked"] if not url_masked else url_masked
            if clear_secret:
                new_sec_enc = ""
            elif secret:
                new_sec_enc = self.secret_box.encrypt_text(secret)
            else:
                new_sec_enc = row["secret_enc"]
            new_default = row["is_default"] if is_default is None else (1 if is_default else 0)
            new_status = row["status"] if status is None else status
            conn.execute(
                "UPDATE user_groups SET slug=?, name=?, platform=?, webhook_url_enc=?, secret_enc=?, "
                "url_masked=?, is_default=?, status=?, updated_at=? WHERE id=? AND user_id=?",
                (
                    new_slug,
                    new_name,
                    new_platform,
                    new_url_enc,
                    new_sec_enc,
                    new_url_masked,
                    new_default,
                    new_status,
                    now,
                    group_id,
                    user_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM user_groups WHERE id = ? AND user_id = ?",
                (group_id, user_id),
            ).fetchone()
        return self._row_to_group(updated, include_secrets=False) if updated else None

    def delete_user_group(self, user_id: int, group_id: int) -> bool:
        with self.transaction() as conn:
            cur = conn.execute(
                "DELETE FROM user_groups WHERE id = ? AND user_id = ?",
                (group_id, user_id),
            )
            return cur.rowcount > 0

    def record_group_result(self, user_id: int, group_id: int, ok: bool, error_summary: str = "",
                              busy_timeout_ms: Optional[int] = None) -> None:
        now = utc_now_iso()
        with self.transaction(busy_timeout_ms) as conn:
            if ok:
                conn.execute(
                    "UPDATE user_groups SET status = CASE WHEN status = 'error' THEN 'active' ELSE status END, "
                    "last_error = '', updated_at = ? WHERE id = ? AND user_id = ?",
                    (now, group_id, user_id),
                )
            else:
                conn.execute(
                    "UPDATE user_groups SET status = CASE WHEN status = 'disabled' THEN 'disabled' ELSE 'error' END, "
                    "last_error = ?, updated_at = ? WHERE id = ? AND user_id = ?",
                    (error_summary[:300], now, group_id, user_id),
                )

    # ------------------------------------------------------------------
    # Media Files
    # ------------------------------------------------------------------

    def insert_media_file(
        self,
        token: str,
        user_id: int,
        mime_type: str,
        size_bytes: int,
        sha256: str,
        disk_path: str,
        expires_at: int,
        purpose: str = "message",
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        with self.transaction() as conn:
            if purpose == "message":
                released = conn.execute(
                    "DELETE FROM media_reservations WHERE token=? AND user_id=? AND size_bytes=? AND expires_at>?",
                    (token, user_id, size_bytes, int(time.time())),
                )
                if released.rowcount != 1:
                    raise RuntimeError("图片空间预留已失效。")
            conn.execute(
                "INSERT INTO media_files (token, user_id, purpose, mime_type, size_bytes, sha256, disk_path, expires_at, deleted_at, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
                (token, user_id, purpose, mime_type, size_bytes, sha256, disk_path, expires_at, now),
            )
        return {
            "token": token,
            "mime_type": mime_type,
            "size_bytes": size_bytes,
            "expires_at": expires_at,
            "created_at": now,
        }

    def get_live_media(self, token: str, now: Optional[int] = None) -> Optional[Dict[str, Any]]:
        cur = int(time.time()) if now is None else now
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM media_files WHERE token = ? AND purpose = 'message' AND deleted_at IS NULL AND expires_at > ?",
                (token, cur),
            ).fetchone()
        return dict(row) if row else None

    def get_media_for_user(self, token: str, user_id: int) -> Optional[Dict[str, Any]]:
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM media_files WHERE token = ? AND user_id = ? AND purpose = 'message'",
                (token, user_id),
            ).fetchone()
        return dict(row) if row else None

    def mark_media_deleted(self, token: str, user_id: int) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM media_files WHERE token = ? AND user_id = ? AND purpose = 'message'",
                (token, user_id),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                "UPDATE media_files SET deleted_at = ? WHERE token = ? AND user_id = ?",
                (now, token, user_id),
            )
            return dict(row)

    # ------------------------------------------------------------------
    # Messages & Deliveries (Idempotent Reserve + Receipt)
    # ------------------------------------------------------------------

    def reserve_message(
        self,
        user_id: int,
        source: str,
        title: str,
        body_preview: str,
        media_tokens: List[str],
        idempotency_key: Optional[str] = None,
    ) -> Tuple[bool, str, int]:
        """Atomically reserve a message row.

        Returns ``(created, message_id, seq)``. If ``idempotency_key`` already
        exists for this user, returns ``(False, existing_id, existing_seq)``.
        """
        clean_idem = idempotency_key.strip() if isinstance(idempotency_key, str) and idempotency_key.strip() else None
        msg_id = f"msg_{datetime.now(timezone.utc).strftime('%Y%m%d')}_{secrets.token_hex(6)}"
        now = utc_now_iso()
        media_json = json.dumps(media_tokens, ensure_ascii=False)
        # Rechecks of an existing key are read-only even while another writer is holding the database.
        if clean_idem is not None:
            with self.read_conn() as conn:
                existing = conn.execute(
                    "SELECT id, seq FROM messages WHERE user_id = ? AND idempotency_key = ?",
                    (user_id, clean_idem),
                ).fetchone()
                if existing:
                    return False, str(existing["id"]), int(existing["seq"])
        with self.transaction() as conn:
            # A concurrent first request is resolved by the unique constraint below.
            try:
                cur = conn.execute(
                    "INSERT INTO messages (id, user_id, idempotency_key, source, title, body_preview, media_tokens_json, status, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?)",
                    (msg_id, user_id, clean_idem, source, title[:200], body_preview[:1000], media_json, now),
                )
                return True, msg_id, int(cur.lastrowid)
            except sqlite3.IntegrityError:
                if clean_idem is not None:
                    existing = conn.execute(
                        "SELECT id, seq FROM messages WHERE user_id = ? AND idempotency_key = ?",
                        (user_id, clean_idem),
                    ).fetchone()
                    if existing:
                        return False, str(existing["id"]), int(existing["seq"])
                raise

    def update_message_media(self, message_id: str, media_tokens: List[str]) -> None:
        with self.transaction() as conn:
            conn.execute(
                "UPDATE messages SET media_tokens_json = ? WHERE id = ?",
                (json.dumps(media_tokens, ensure_ascii=False), message_id),
            )

    def consume_oauth_state_challenge(
        self, channel: str, raw_token: str, expected_user_id: int
    ) -> Optional[Dict[str, Any]]:
        """Atomically consume a single-use OAuth state BEFORE calling upstream OAuth APIs."""
        now_ts = int(time.time())
        token_hash = sha256_hex(raw_token)
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT id, user_id FROM bind_challenges "
                "WHERE channel = ? AND token_hash = ? AND user_id = ? AND status = 'pending' AND expires_at > ?",
                (channel, token_hash, expected_user_id, now_ts),
            ).fetchone()
            if not row:
                return None
            cur = conn.execute(
                "UPDATE bind_challenges SET status = 'confirmed' WHERE id = ? AND status = 'pending'",
                (int(row["id"]),),
            )
            if cur.rowcount != 1:
                return None
            return {"challenge_id": int(row["id"]), "user_id": int(row["user_id"])}

    def reserve_email_consent_challenge(
        self,
        user_id: int,
        email_addr: str,
        raw_token: str,
        *,
        cooldown_seconds: int = 60,
        ttl_seconds: int = 900,
        daily_limit: int = 30,
    ) -> Tuple[Optional[Dict[str, Any]], int, str]:
        """Atomically enforce 60s cooldown + daily email quota and persist challenge in ONE transaction.

        Returns ``(challenge_dict_or_None, retry_after_seconds, error_reason)``.
        """
        now_ts = int(time.time())
        expires_at = now_ts + ttl_seconds
        token_hash = sha256_hex(raw_token)
        email_bucket = f"user_email_daily:{user_id}"
        cutoff_day = now_ts - 86400
        with self.transaction() as conn:
            # 1. Check 60s resend cooldown atomically
            row = conn.execute(
                "SELECT MAX(created_at) AS ts FROM bind_challenges WHERE user_id = ? AND channel = 'email'",
                (user_id,),
            ).fetchone()
            last_ts = int(row["ts"]) if row and row["ts"] is not None else None
            if last_ts is not None and (now_ts - last_ts) < cooldown_seconds:
                wait = max(1, cooldown_seconds - (now_ts - last_ts))
                return None, wait, f"发送验证邮件过于频繁，请在 {wait} 秒后再试。"

            # 2. Check & consume daily email quota in the same transaction
            if daily_limit > 0:
                conn.execute("DELETE FROM rate_events WHERE bucket = ? AND ts <= ?", (email_bucket, cutoff_day))
                qrow = conn.execute(
                    "SELECT COUNT(*) AS cnt, MIN(ts) AS oldest FROM rate_events WHERE bucket = ? AND ts > ?",
                    (email_bucket, cutoff_day),
                ).fetchone()
                cnt = int(qrow["cnt"]) if qrow else 0
                if cnt >= daily_limit:
                    oldest = int(qrow["oldest"]) if qrow and qrow["oldest"] is not None else now_ts
                    wait = max(1, (oldest + 86400) - now_ts)
                    return None, wait, f"已触发每日邮件发送上限，请在 {wait} 秒后重试。"
                conn.execute("INSERT INTO rate_events (bucket, ts) VALUES (?, ?)", (email_bucket, now_ts))

            # 3. Expire older pending email challenges for this user & persist the new challenge
            conn.execute(
                "UPDATE bind_challenges SET status = 'expired' WHERE user_id = ? AND channel = 'email' AND status = 'pending'",
                (user_id,),
            )
            cur = conn.execute(
                "INSERT INTO bind_challenges (user_id, channel, code, token_hash, target_hint, status, expires_at, created_at) "
                "VALUES (?, 'email', '', ?, ?, 'pending', ?, ?)",
                (user_id, token_hash, email_addr, expires_at, now_ts),
            )
            cid = int(cur.lastrowid)
        return (
            {
                "challenge_id": cid,
                "channel": "email",
                "status": "pending",
                "expires_at": expires_at,
                "expires_in": ttl_seconds,
            },
            0,
            "",
        )

    def delete_pending_message(self, message_id: str) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM messages WHERE id = ? AND status = 'pending'", (message_id,))

    def mark_message_sending(
        self,
        message_id: str,
        title: str,
        body_preview: str,
        media_tokens: List[str],
        planned_deliveries: List[Tuple[str, str]],
    ) -> None:
        """Persist sending state + pending delivery slots BEFORE invoking any upstream platform."""
        now = utc_now_iso()
        with self.transaction() as conn:
            conn.execute(
                "UPDATE messages SET title = ?, body_preview = ?, media_tokens_json = ?, status = 'sending' "
                "WHERE id = ? AND status = 'pending'",
                (title[:200], body_preview[:1000], json.dumps(media_tokens, ensure_ascii=False), message_id),
            )
            for ch, label in planned_deliveries:
                conn.execute(
                    "INSERT INTO deliveries (message_id, channel, channel_label, status, latency_ms, provider_msg_id, error_summary, created_at) "
                    "VALUES (?, ?, ?, 'pending', 0, '', '', ?)",
                    (message_id, ch, label, now),
                )

    def finalize_message(
        self, message_id: str, status: str, deliveries: List[Dict[str, Any]],
        *, busy_timeout_ms: Optional[int] = None,
    ) -> None:
        now = utc_now_iso()
        with self.transaction(busy_timeout_ms) as conn:
            cur = conn.execute(
                "UPDATE messages SET status = ? WHERE id = ? AND status IN ('pending', 'sending')",
                (status, message_id),
            )
            if cur.rowcount != 1:
                return
            conn.execute("DELETE FROM deliveries WHERE message_id = ? AND status = 'pending'", (message_id,))
            for d in deliveries:
                conn.execute(
                    "INSERT INTO deliveries (message_id, channel, channel_label, status, latency_ms, provider_msg_id, error_summary, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        message_id,
                        d["channel"],
                        d.get("channel_label", d["channel"]),
                        d["status"],
                        int(d.get("latency_ms", 0)),
                        str(d.get("provider_msg_id", "")),
                        str(d.get("error_summary", ""))[:300],
                        now,
                    ),
                )

    def record_late_receipt(self, message_id: str, channel: str, receipt: str) -> None:
        with self.transaction(busy_timeout_ms=1000) as conn:
            conn.execute(
                "UPDATE deliveries SET provider_msg_id=? WHERE message_id=? AND channel=? "
                "AND status IN ('partial', 'unconfirmed') AND length(provider_msg_id)<length(?)",
                (receipt, message_id, channel, receipt),
            )

    def recover_unconfirmed(self) -> Dict[str, int]:
        """Recover crash-orphaned pending/sending messages as unconfirmed without ever resending."""
        with self.transaction() as conn:
            d_cur = conn.execute(
                "UPDATE deliveries SET status = 'unconfirmed', error_summary = '服务中断，接收情况待核实' "
                "WHERE status = 'pending'"
            )
            m_cur = conn.execute(
                "UPDATE messages SET status = 'unconfirmed' WHERE status IN ('pending', 'sending')"
            )
        return {"messages_recovered": m_cur.rowcount, "deliveries_recovered": d_cur.rowcount}

    def get_message_receipt(self, message_id: str, user_id: int) -> Optional[Dict[str, Any]]:
        now = int(time.time())
        base_url = self.get_setting("base_url", DEFAULT_BASE_URL).rstrip("/")
        with self.read_conn() as conn:
            msg = conn.execute(
                "SELECT * FROM messages WHERE id = ? AND user_id = ?",
                (message_id, user_id),
            ).fetchone()
            if not msg:
                return None
            delivs = conn.execute(
                "SELECT channel, channel_label, status, latency_ms, provider_msg_id, error_summary, created_at "
                "FROM deliveries WHERE message_id = ? ORDER BY id ASC",
                (message_id,),
            ).fetchall()
            tokens = json.loads(msg["media_tokens_json"] or "[]")
            media_items: List[Dict[str, Any]] = []
            for tok in tokens:
                mf = conn.execute(
                    "SELECT token, mime_type, size_bytes, expires_at, deleted_at FROM media_files WHERE token = ? AND user_id = ?",
                    (tok, user_id),
                ).fetchone()
                if mf:
                    alive = mf["deleted_at"] is None and int(mf["expires_at"]) > now
                    media_items.append(
                        {
                            "token": mf["token"],
                            "url": f"{base_url}/m/{mf['token']}",
                            "mime_type": mf["mime_type"],
                            "size_bytes": int(mf["size_bytes"]),
                            "expires_at": int(mf["expires_at"]),
                            "alive": alive,
                            "remaining_seconds": max(0, int(mf["expires_at"]) - now) if alive else 0,
                        }
                    )
        return {
            "seq": int(msg["seq"]),
            "message_id": msg["id"],
            "source": msg["source"],
            "title": msg["title"],
            "body_preview": msg["body_preview"],
            "status": msg["status"],
            "created_at": msg["created_at"],
            "media": media_items,
            "deliveries": [
                {
                    "channel": d["channel"],
                    "channel_label": d["channel_label"],
                    "status": d["status"],
                    "latency_ms": int(d["latency_ms"]),
                    "provider_msg_id": d["provider_msg_id"],
                    "error": d["error_summary"],
                }
                for d in delivs
            ],
        }

    def list_user_messages(
        self,
        user_id: int,
        channel_filter: str = "",
        status_filter: str = "",
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        now = int(time.time())
        base_url = self.get_setting("base_url", DEFAULT_BASE_URL).rstrip("/")
        limit = max(1, min(limit, 100))
        with self.read_conn() as conn:
            sql = "SELECT * FROM messages WHERE user_id = ? AND status NOT IN ('pending', 'sending')"
            params: List[Any] = [user_id]
            if status_filter in ("sent", "partial", "failed", "unconfirmed"):
                sql += " AND status = ?"
                params.append(status_filter)
            if channel_filter:
                sql += " AND id IN (SELECT message_id FROM deliveries WHERE channel = ?)"
                params.append(channel_filter)
            sql += " ORDER BY seq DESC LIMIT ?"
            params.append(limit)
            rows = conn.execute(sql, params).fetchall()
            results: List[Dict[str, Any]] = []
            for msg in rows:
                delivs = conn.execute(
                    "SELECT channel, channel_label, status, latency_ms, error_summary "
                    "FROM deliveries WHERE message_id = ? ORDER BY id ASC",
                    (msg["id"],),
                ).fetchall()
                tokens = json.loads(msg["media_tokens_json"] or "[]")
                media_items: List[Dict[str, Any]] = []
                for tok in tokens:
                    mf = conn.execute(
                        "SELECT token, mime_type, size_bytes, expires_at, deleted_at FROM media_files WHERE token = ? AND user_id = ?",
                        (tok, user_id),
                    ).fetchone()
                    if mf:
                        alive = mf["deleted_at"] is None and int(mf["expires_at"]) > now
                        media_items.append(
                            {
                                "token": mf["token"],
                                "url": f"{base_url}/m/{mf['token']}",
                                "mime_type": mf["mime_type"],
                                "size_bytes": int(mf["size_bytes"]),
                                "expires_at": int(mf["expires_at"]),
                                "alive": alive,
                                "remaining_seconds": max(0, int(mf["expires_at"]) - now) if alive else 0,
                            }
                        )
                results.append(
                    {
                        "message_id": msg["id"],
                        "source": msg["source"],
                        "title": msg["title"],
                        "body_preview": msg["body_preview"],
                        "status": msg["status"],
                        "created_at": msg["created_at"],
                        "media": media_items,
                        "deliveries": [
                            {
                                "channel": d["channel"],
                                "channel_label": d["channel_label"],
                                "status": d["status"],
                                "latency_ms": int(d["latency_ms"]),
                                "error": d["error_summary"],
                            }
                            for d in delivs
                        ],
                    }
                )
        return results

    def scrub_user_preview(self, user_id: int, title: str, body: str) -> Tuple[str, str]:
        """Scrub pasted credentials from title/body_preview using ONLY pattern matching + this user's own secrets.

        Never decrypts admin provider_configs or other tenants' secrets (zero cross-tenant secret oracle).
        """
        own_secrets: List[str] = []
        with self.read_conn() as conn:
            urow = conn.execute("SELECT send_key_enc FROM users WHERE id = ?", (user_id,)).fetchone()
            if urow and urow["send_key_enc"]:
                try:
                    sk = self.secret_box.decrypt_text(urow["send_key_enc"])
                    if len(sk) >= 8:
                        own_secrets.append(sk)
                except Exception:
                    pass
            for row in conn.execute(
                "SELECT webhook_url_enc, secret_enc FROM user_groups WHERE user_id = ?",
                (user_id,),
            ):
                try:
                    if row["webhook_url_enc"]:
                        url_val = self.secret_box.decrypt_text(row["webhook_url_enc"])
                        if len(url_val) >= 8:
                            own_secrets.append(url_val)
                    if row["secret_enc"]:
                        sec_val = self.secret_box.decrypt_text(row["secret_enc"])
                        if len(sec_val) >= 8:
                            own_secrets.append(sec_val)
                except Exception:
                    pass
        clean_title = redact_secrets(title, extra_secrets=own_secrets)[:200]
        clean_body = redact_secrets(body, extra_secrets=own_secrets)[:1000]
        return clean_title, clean_body

    def get_provider_secrets(self, provider: str) -> List[str]:
        """Return ONLY secret values (len >= 8) for a single provider, for redacting its own error/log output."""
        found: List[str] = []
        prov_name = "smtp" if provider == "email" else provider
        if prov_name not in VALID_PROVIDERS:
            return found
        with self.read_conn() as conn:
            row = conn.execute(
                "SELECT config_enc FROM provider_configs WHERE provider = ? AND config_enc != ''",
                (prov_name,),
            ).fetchone()
        if not row:
            return found
        try:
            cfg = self.secret_box.decrypt_json(row["config_enc"])
            if isinstance(cfg, dict):
                for k, v in cfg.items():
                    if (
                        any(kw in k for kw in ("secret", "password", "aes", "encrypt", "token"))
                        and isinstance(v, str)
                        and len(v) >= 8
                    ):
                        found.append(v)
        except Exception:
            pass
        return found
