"""Authentication, invite codes, sessions, CSRF, SendKeys, and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from crypto_util import HAS_FAST_SCRYPT, HAS_NATIVE_SCRYPT, derive_scrypt, mask_value, sha256_hex
from db import Database, utc_now_iso

USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{2,32}$")
SESSION_COOKIE_NAME = "nh_session"
SESSION_TTL_SECONDS = 7 * 86400
INVITE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
PASSWORD_SLOTS = threading.BoundedSemaphore(2)
PASSWORD_SLOT_TIMEOUT = 10.0
SCRYPT_TARGET_N = 16384
PBKDF2_TARGET_ITERATIONS = 600000
TARGET_SCRYPT_N = SCRYPT_TARGET_N


class AuthError(Exception):
    """Domain error with HTTP status code and user-safe Chinese message."""

    def __init__(self, message: str, status_code: int = 400, retry_after: int = 0) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retry_after = retry_after


# ---------------------------------------------------------------------------
# scrypt Password Hashing
# ---------------------------------------------------------------------------


def _run_scrypt_bounded(password: bytes, salt: bytes, n: int, r: int, p: int, dklen: int = 32) -> bytes:
    if not PASSWORD_SLOTS.acquire(timeout=PASSWORD_SLOT_TIMEOUT):
        raise AuthError("密码校验服务繁忙，请稍后再试。", 503, retry_after=2)
    try:
        return derive_scrypt(password, salt, n=n, r=r, p=p, dklen=dklen)
    finally:
        PASSWORD_SLOTS.release()


def _run_pbkdf2_bounded(password: bytes, salt: bytes, iterations: int, dklen: int = 32) -> bytes:
    if not PASSWORD_SLOTS.acquire(timeout=PASSWORD_SLOT_TIMEOUT):
        raise AuthError("密码校验服务繁忙，请稍后再试。", 503, retry_after=2)
    try:
        return hashlib.pbkdf2_hmac("sha256", password, salt, iterations, dklen=dklen)
    finally:
        PASSWORD_SLOTS.release()


def hash_password(
    password: str,
    *,
    cost_n: Optional[int] = None,
    pbkdf2_iterations: Optional[int] = None,
) -> str:
    """Hash password at full production strength across all runtimes (never silently N=256).

    Priority:
      1. Native C scrypt (`hashlib.scrypt` or `cryptography` Scrypt): scrypt$16384$8$1$...
      2. Fallback without C scrypt (e.g. macOS LibreSSL Py 3.9): pbkdf2_sha256$600000$...
    Explicit `cost_n` / `pbkdf2_iterations` are supported only for test fixtures.
    """
    if not isinstance(password, str) or len(password) < 10:
        raise AuthError("密码长度至少需要 10 位。", 400)
    if len(password) > 128:
        raise AuthError("密码长度不能超过 128 位。", 400)
    salt = os.urandom(16)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    if pbkdf2_iterations is not None:
        iters = max(1000, int(pbkdf2_iterations))
        dk = _run_pbkdf2_bounded(password.encode("utf-8"), salt, iterations=iters, dklen=32)
        dk_b64 = base64.b64encode(dk).decode("ascii")
        return f"pbkdf2_sha256${iters}${salt_b64}${dk_b64}"
    if cost_n is not None or HAS_FAST_SCRYPT:
        n = int(cost_n) if cost_n is not None else SCRYPT_TARGET_N
        r, p = 8, 1
        dk = _run_scrypt_bounded(password.encode("utf-8"), salt, n=n, r=r, p=p, dklen=32)
        dk_b64 = base64.b64encode(dk).decode("ascii")
        return f"scrypt${n}${r}${p}${salt_b64}${dk_b64}"
    dk = _run_pbkdf2_bounded(password.encode("utf-8"), salt, iterations=PBKDF2_TARGET_ITERATIONS, dklen=32)
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${PBKDF2_TARGET_ITERATIONS}${salt_b64}${dk_b64}"


def needs_password_rehash(stored_hash: str) -> bool:
    """Return True if stored_hash is below the active runtime's strong target policy."""
    if not stored_hash:
        return True
    parts = stored_hash.split("$")
    if parts[0] == "scrypt" and len(parts) == 6:
        try:
            n = int(parts[1])
        except ValueError:
            return True
        return n < SCRYPT_TARGET_N
    if parts[0] == "pbkdf2_sha256" and len(parts) == 4:
        if HAS_FAST_SCRYPT:
            return True
        try:
            iters = int(parts[1])
        except ValueError:
            return True
        return iters < PBKDF2_TARGET_ITERATIONS
    return True


def verify_password_with_upgrade(
    password: str, stored_hash: str, *, target_n: Optional[int] = None
) -> Tuple[bool, Optional[str]]:
    """Verify scrypt or pbkdf2_sha256 hash and return an upgraded strong hash when needed."""
    if not password or not stored_hash:
        return False, None
    parts = stored_hash.split("$")
    scheme = parts[0]
    if scheme == "scrypt" and len(parts) == 6:
        try:
            n = int(parts[1])
            r = int(parts[2])
            p = int(parts[3])
            salt = base64.b64decode(parts[4])
            expected = base64.b64decode(parts[5])
        except Exception:
            return False, None
        if (
            n < 2
            or n > (1 << 20)
            or (n & (n - 1)) != 0
            or r < 1
            or r > 32
            or p < 1
            or p > 16
            or len(salt) < 8
            or len(expected) < 16
        ):
            return False, None
        try:
            candidate = _run_scrypt_bounded(password.encode("utf-8"), salt, n=n, r=r, p=p, dklen=len(expected))
        except Exception:
            return False, None
        if not hmac.compare_digest(candidate, expected):
            return False, None
        if target_n is not None:
            if n < target_n:
                return True, hash_password(password, cost_n=target_n)
            return True, None
        if needs_password_rehash(stored_hash):
            return True, hash_password(password)
        return True, None

    if scheme == "pbkdf2_sha256" and len(parts) == 4:
        try:
            iters = int(parts[1])
            salt = base64.b64decode(parts[2])
            expected = base64.b64decode(parts[3])
        except Exception:
            return False, None
        if iters < 1000 or iters > 5_000_000 or len(salt) < 8 or len(expected) < 16:
            return False, None
        try:
            candidate = _run_pbkdf2_bounded(password.encode("utf-8"), salt, iterations=iters, dklen=len(expected))
        except Exception:
            return False, None
        if not hmac.compare_digest(candidate, expected):
            return False, None
        if target_n is not None:
            return True, hash_password(password, cost_n=target_n)
        if needs_password_rehash(stored_hash):
            return True, hash_password(password)
        return True, None

    return False, None


def verify_password(password: str, stored_hash: str) -> bool:
    ok, _upgraded = verify_password_with_upgrade(password, stored_hash)
    return ok


# ---------------------------------------------------------------------------
# SendKey Helpers
# ---------------------------------------------------------------------------


def generate_send_key() -> str:
    return "nk_" + secrets.token_urlsafe(24)


def validate_username(username: str) -> str:
    u = (username or "").strip()
    if not USERNAME_RE.fullmatch(u):
        raise AuthError("用户名需为 2~32 位字母、数字、下划线、点或短横线。", 400)
    return u


def _make_invite_code() -> str:
    p1 = "".join(secrets.choice(INVITE_ALPHABET) for _ in range(4))
    p2 = "".join(secrets.choice(INVITE_ALPHABET) for _ in range(4))
    return f"NH-{p1}-{p2}"


# ---------------------------------------------------------------------------
# Sliding-Window Rate Limiter (SQLite-backed)
# ---------------------------------------------------------------------------


class RateLimiter:
    """Sliding-window rate limiter backed by SQLite rate_events."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def check_and_record(
        self,
        bucket: str,
        limit: int,
        window_seconds: int,
        *,
        now: Optional[int] = None,
        record: bool = True,
    ) -> Tuple[bool, int]:
        if limit <= 0:
            return True, 0
        cur = int(time.time()) if now is None else now
        cutoff = cur - window_seconds
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM rate_events WHERE bucket = ? AND ts <= ?", (bucket, cutoff))
            row = conn.execute(
                "SELECT COUNT(*) AS cnt, MIN(ts) AS oldest FROM rate_events WHERE bucket = ? AND ts > ?",
                (bucket, cutoff),
            ).fetchone()
            cnt = int(row["cnt"]) if row else 0
            if cnt >= limit:
                oldest = int(row["oldest"]) if row and row["oldest"] is not None else cur
                retry_after = max(1, (oldest + window_seconds) - cur)
                return False, retry_after
            if record:
                conn.execute("INSERT INTO rate_events (bucket, ts) VALUES (?, ?)", (bucket, cur))
        return True, 0

    def check_and_consume_multi(
        self,
        checks: List[Tuple[str, int, int, str]],
        now: Optional[int] = None,
    ) -> Tuple[bool, int, str]:
        """Atomically verify all sliding windows before recording any event.

        Each check tuple is ``(bucket, limit, window_seconds, reason)``.
        Returns ``(allowed, retry_after, reason)``.
        """
        cur = int(time.time()) if now is None else now
        with self.db.transaction() as conn:
            for bucket, limit, window_seconds, reason in checks:
                if limit <= 0:
                    continue
                cutoff = cur - window_seconds
                conn.execute("DELETE FROM rate_events WHERE bucket = ? AND ts <= ?", (bucket, cutoff))
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt, MIN(ts) AS oldest FROM rate_events WHERE bucket = ? AND ts > ?",
                    (bucket, cutoff),
                ).fetchone()
                cnt = int(row["cnt"]) if row else 0
                if cnt >= limit:
                    oldest = int(row["oldest"]) if row and row["oldest"] is not None else cur
                    retry_after = max(1, (oldest + window_seconds) - cur)
                    return False, retry_after, reason
            for bucket, limit, _window_seconds, _reason in checks:
                if limit <= 0:
                    continue
                conn.execute("INSERT INTO rate_events (bucket, ts) VALUES (?, ?)", (bucket, cur))
        return True, 0, ""

    def get_usage(self, bucket: str, window_seconds: int, now: Optional[int] = None) -> int:
        cur = int(time.time()) if now is None else now
        cutoff = cur - window_seconds
        with self.db.read_conn() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM rate_events WHERE bucket = ? AND ts > ?",
                (bucket, cutoff),
            ).fetchone()
        return int(row["cnt"]) if row else 0


# ---------------------------------------------------------------------------
# Auth Service
# ---------------------------------------------------------------------------


class AuthService:
    """Handles bootstrap, invite registration, login, sessions, CSRF, and SendKeys."""

    def __init__(self, db: Database, limiter: RateLimiter, setup_token: Optional[str] = None) -> None:
        self.db = db
        self.limiter = limiter
        self._setup_token = (setup_token or "").strip()

    def has_any_user(self) -> bool:
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT 1 FROM users LIMIT 1").fetchone()
            return row is not None

    def is_setup_completed(self) -> bool:
        if self.db.get_setting("setup_completed", "0") == "1":
            return True
        return self.has_any_user()

    def setup_token_required(self) -> bool:
        return bool(self._setup_token) and not self.is_setup_completed()

    def _row_to_public_user(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": int(row["id"]),
            "username": row["username"],
            "role": row["role"],
            "send_key_prefix": row["send_key_prefix"],
            "disabled": bool(row["disabled"]),
            "created_at": row["created_at"],
        }

    def _create_session_in_tx(self, conn: sqlite3.Connection, user_id: int) -> Tuple[str, str]:
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        token_hash = sha256_hex(raw_token)
        now_ts = int(time.time())
        conn.execute(
            "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
            (token_hash, user_id, csrf_token, now_ts + SESSION_TTL_SECONDS, utc_now_iso()),
        )
        return raw_token, csrf_token

    def setup_admin(
        self,
        username: str,
        password: str,
        *,
        setup_token: str = "",
        client_ip: str = "",
        bypass_setup_token: bool = False,
        create_session: bool = True,
    ) -> Tuple[Dict[str, Any], str, str]:
        if self.is_setup_completed():
            raise AuthError("站点已完成站长初始化，请直接登录或使用邀请码注册。", 403)

        if not bypass_setup_token and self._setup_token:
            setup_limit = self.db.get_setting_int("rate_limit_login_per_15m", 10)
            if client_ip:
                ok, retry = self.limiter.check_and_record(f"ip_setup:{client_ip}", setup_limit, 900)
                if not ok:
                    raise AuthError(f"建站引导验证过于频繁，请在 {retry} 秒后重试。", 429, retry_after=retry)
            provided = (setup_token or "").strip()
            if not provided or not hmac.compare_digest(provided, self._setup_token):
                raise AuthError("建站引导口令缺失或不正确，请先从服务器受控路径核对口令后重试。", 403)

        uname = validate_username(username)
        pw_hash = hash_password(password)
        send_key = generate_send_key()
        sk_hash = sha256_hex(send_key)
        sk_prefix = mask_value(send_key, head=4, tail=4)
        sk_enc = self.db.secret_box.encrypt_text(send_key)
        now = utc_now_iso()

        with self.db.transaction() as conn:
            done_row = conn.execute("SELECT value FROM app_settings WHERE key = 'setup_completed'").fetchone()
            existing = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            if (done_row and str(done_row["value"]) == "1") or (existing and int(existing["cnt"]) > 0):
                raise AuthError("站点已完成站长初始化，请直接登录或使用邀请码注册。", 403)
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, send_key_hash, send_key_prefix, send_key_enc, disabled, created_at) "
                "VALUES (?, ?, 'admin', ?, ?, ?, 0, ?)",
                (uname, pw_hash, sk_hash, sk_prefix, sk_enc, now),
            )
            uid = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO app_settings (key, value, updated_at) VALUES ('setup_completed', '1', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = '1', updated_at = excluded.updated_at",
                (now,),
            )
            if create_session:
                session_token, csrf_token = self._create_session_in_tx(conn, uid)
            else:
                session_token, csrf_token = "", ""
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return self._row_to_public_user(row), session_token, csrf_token

    def register_with_invite(
        self, username: str, password: str, invite_code: str, client_ip: str = ""
    ) -> Tuple[Dict[str, Any], str, str]:
        if client_ip:
            ok, retry = self.limiter.check_and_record(f"ip_reg:{client_ip}", 15, 900)
            if not ok:
                raise AuthError(f"注册请求过于频繁，请在 {retry} 秒后重试。", 429, retry_after=retry)

        uname = validate_username(username)
        code = (invite_code or "").strip().upper()
        if not code:
            raise AuthError("本站采用熟人邀请制，请输入有效的邀请码。", 400)
        pw_hash = hash_password(password)
        send_key = generate_send_key()
        sk_hash = sha256_hex(send_key)
        sk_prefix = mask_value(send_key, head=4, tail=4)
        sk_enc = self.db.secret_box.encrypt_text(send_key)
        now_ts = int(time.time())
        now_iso = utc_now_iso()

        with self.db.transaction() as conn:
            total = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            if not total or int(total["cnt"]) == 0:
                raise AuthError("站点尚未初始化，请先创建站长账号。", 400)

            exists_u = conn.execute("SELECT 1 FROM users WHERE username = ?", (uname,)).fetchone()
            if exists_u:
                raise AuthError("该用户名已被使用，请更换一个用户名。", 409)

            # Atomic redemption prevents concurrent registration from exceeding max_uses
            upd = conn.execute(
                "UPDATE invites SET used_count = used_count + 1 "
                "WHERE code = ? AND revoked = 0 AND expires_at > ? AND used_count < max_uses",
                (code, now_ts),
            )
            if upd.rowcount != 1:
                inv = conn.execute("SELECT * FROM invites WHERE code = ?", (code,)).fetchone()
                if not inv:
                    raise AuthError("邀请码无效，请核对后重试。", 403)
                if int(inv["revoked"]) != 0:
                    raise AuthError("该邀请码已被站长作废。", 403)
                if int(inv["expires_at"]) <= now_ts:
                    raise AuthError("该邀请码已过期，请联系站长重新生成。", 403)
                raise AuthError("该邀请码使用次数已用完。", 403)

            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, send_key_hash, send_key_prefix, send_key_enc, disabled, created_at) "
                "VALUES (?, ?, 'member', ?, ?, ?, 0, ?)",
                (uname, pw_hash, sk_hash, sk_prefix, sk_enc, now_iso),
            )
            uid = int(cur.lastrowid)
            session_token, csrf_token = self._create_session_in_tx(conn, uid)
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return self._row_to_public_user(row), session_token, csrf_token

    def login(self, username: str, password: str, client_ip: str = "") -> Tuple[Dict[str, Any], str, str]:
        uname = (username or "").strip()
        login_limit = self.db.get_setting_int("rate_limit_login_per_15m", 10)
        if client_ip:
            ok, retry = self.limiter.check_and_record(f"ip_login:{client_ip}", login_limit, 900)
            if not ok:
                raise AuthError(f"登录尝试次数过多，请在 {retry} 秒后重试。", 429, retry_after=retry)
        if not uname or not password:
            raise AuthError("请输入用户名和密码。", 400)

        with self.db.read_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
        if not row:
            raise AuthError("用户名或密码不正确。", 401)
        ok_pw, upgraded_hash = verify_password_with_upgrade(password, row["password_hash"])
        if not ok_pw:
            raise AuthError("用户名或密码不正确。", 401)
        if int(row["disabled"]) != 0:
            raise AuthError("该账号已被管理员停用，请联系站长处理。", 403)

        with self.db.transaction() as conn:
            if upgraded_hash:
                conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (upgraded_hash, int(row["id"])))
            session_token, csrf_token = self._create_session_in_tx(conn, int(row["id"]))
        return self._row_to_public_user(row), session_token, csrf_token

    def authenticate_session(self, raw_cookie_token: Optional[str]) -> Optional[Dict[str, Any]]:
        if not raw_cookie_token:
            return None
        token_hash = sha256_hex(raw_cookie_token)
        now_ts = int(time.time())
        with self.db.read_conn() as conn:
            row = conn.execute(
                "SELECT s.token_hash, s.csrf_token, s.expires_at, u.* "
                "FROM sessions s JOIN users u ON s.user_id = u.id "
                "WHERE s.token_hash = ? AND s.expires_at > ?",
                (token_hash, now_ts),
            ).fetchone()
        if not row or int(row["disabled"]) != 0:
            return None
        if not hmac.compare_digest(row["token_hash"], token_hash):
            return None
        return {
            "token_hash": row["token_hash"],
            "csrf_token": row["csrf_token"],
            "user": self._row_to_public_user(row),
        }

    def logout(self, raw_cookie_token: Optional[str]) -> None:
        if not raw_cookie_token:
            return
        token_hash = sha256_hex(raw_cookie_token)
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    @staticmethod
    def verify_csrf(session: Dict[str, Any], header_token: Optional[str]) -> bool:
        expected = str(session.get("csrf_token", ""))
        provided = str(header_token or "")
        return bool(expected and provided and hmac.compare_digest(expected, provided))

    # ------------------------------------------------------------------
    # SendKey Auth & Management
    # ------------------------------------------------------------------

    def authenticate_send_key(self, raw_send_key: str) -> Optional[Dict[str, Any]]:
        candidate = (raw_send_key or "").strip()
        if not candidate or len(candidate) < 8:
            return None
        cand_hash = sha256_hex(candidate)
        with self.db.read_conn() as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE send_key_hash = ?",
                (cand_hash,),
            ).fetchone()
        if not row or int(row["disabled"]) != 0:
            return None
        if not hmac.compare_digest(row["send_key_hash"], cand_hash):
            return None
        return self._row_to_public_user(row)

    def reveal_send_key(self, user_id: int) -> str:
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT send_key_enc FROM users WHERE id = ?", (user_id,)).fetchone()
        if not row:
            raise AuthError("用户不存在。", 404)
        return self.db.secret_box.decrypt_text(row["send_key_enc"])

    def reset_send_key(self, user_id: int) -> Dict[str, str]:
        new_key = generate_send_key()
        sk_hash = sha256_hex(new_key)
        sk_prefix = mask_value(new_key, head=4, tail=4)
        sk_enc = self.db.secret_box.encrypt_text(new_key)
        with self.db.transaction() as conn:
            cur = conn.execute(
                "UPDATE users SET send_key_hash = ?, send_key_prefix = ?, send_key_enc = ? WHERE id = ?",
                (sk_hash, sk_prefix, sk_enc, user_id),
            )
            if cur.rowcount != 1:
                raise AuthError("用户不存在。", 404)
        return {"send_key": new_key, "send_key_prefix": sk_prefix}

    # ------------------------------------------------------------------
    # Invite Management (Admin)
    # ------------------------------------------------------------------

    def create_invite(
        self, admin_user_id: int, max_uses: int = 5, expires_hours: int = 168, note: str = ""
    ) -> Dict[str, Any]:
        max_uses = max(1, min(int(max_uses), 100))
        expires_hours = max(1, min(int(expires_hours), 24 * 365))
        now_ts = int(time.time())
        expires_at = now_ts + expires_hours * 3600
        now_iso = utc_now_iso()
        clean_note = (note or "").strip()[:80]
        with self.db.transaction() as conn:
            code = ""
            for _ in range(20):
                cand = _make_invite_code()
                if not conn.execute("SELECT 1 FROM invites WHERE code = ?", (cand,)).fetchone():
                    code = cand
                    break
            if not code:
                raise AuthError("生成邀请码失败，请重试。", 500)
            conn.execute(
                "INSERT INTO invites (code, created_by, max_uses, used_count, expires_at, revoked, note, created_at) "
                "VALUES (?, ?, ?, 0, ?, 0, ?, ?)",
                (code, admin_user_id, max_uses, expires_at, clean_note, now_iso),
            )
        return {
            "code": code,
            "max_uses": max_uses,
            "used_count": 0,
            "expires_at": expires_at,
            "revoked": False,
            "active": True,
            "note": clean_note,
            "created_at": now_iso,
        }

    def list_invites(self) -> List[Dict[str, Any]]:
        now_ts = int(time.time())
        with self.db.read_conn() as conn:
            rows = conn.execute(
                "SELECT code, max_uses, used_count, expires_at, revoked, note, created_at "
                "FROM invites ORDER BY created_at DESC"
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            active = (
                int(r["revoked"]) == 0
                and int(r["expires_at"]) > now_ts
                and int(r["used_count"]) < int(r["max_uses"])
            )
            out.append(
                {
                    "code": r["code"],
                    "max_uses": int(r["max_uses"]),
                    "used_count": int(r["used_count"]),
                    "expires_at": int(r["expires_at"]),
                    "revoked": bool(r["revoked"]),
                    "expired": int(r["expires_at"]) <= now_ts,
                    "exhausted": int(r["used_count"]) >= int(r["max_uses"]),
                    "active": active,
                    "note": r["note"],
                    "created_at": r["created_at"],
                }
            )
        return out

    def revoke_invite(self, code: str) -> bool:
        c = (code or "").strip().upper()
        with self.db.transaction() as conn:
            cur = conn.execute("UPDATE invites SET revoked = 1 WHERE code = ?", (c,))
            return cur.rowcount > 0

    def list_users(self) -> List[Dict[str, Any]]:
        with self.db.read_conn() as conn:
            rows = conn.execute(
                "SELECT id, username, role, send_key_prefix, disabled, created_at FROM users ORDER BY id ASC"
            ).fetchall()
            binding_rows = conn.execute(
                "SELECT user_id, channel, status FROM user_bindings ORDER BY id ASC"
            ).fetchall()
            group_rows = conn.execute(
                "SELECT user_id, COUNT(*) AS cnt FROM user_groups GROUP BY user_id"
            ).fetchall()
        bindings_by_uid: Dict[int, List[str]] = {}
        for br in binding_rows:
            bindings_by_uid.setdefault(int(br["user_id"]), []).append(str(br["channel"]))
        groups_by_uid = {int(gr["user_id"]): int(gr["cnt"]) for gr in group_rows}
        out: List[Dict[str, Any]] = []
        for r in rows:
            u = self._row_to_public_user(r)
            uid = int(r["id"])
            u["bindings"] = bindings_by_uid.get(uid, [])
            u["groups_count"] = groups_by_uid.get(uid, 0)
            out.append(u)
        return out

    def set_user_disabled(self, target_user_id: int, disabled: bool, actor_user_id: int) -> bool:
        if target_user_id == actor_user_id and disabled:
            raise AuthError("不能停用当前正在使用的站长账号。", 400)
        with self.db.transaction() as conn:
            cur = conn.execute(
                "UPDATE users SET disabled = ? WHERE id = ?",
                (1 if disabled else 0, target_user_id),
            )
            if disabled:
                conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_user_id,))
            return cur.rowcount > 0


def build_session_cookie(token: str, *, secure: bool = False, clear: bool = False) -> str:
    if clear:
        parts = [f"{SESSION_COOKIE_NAME}=", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=0"]
    else:
        parts = [
            f"{SESSION_COOKIE_NAME}={token}",
            "HttpOnly",
            "SameSite=Lax",
            "Path=/",
            f"Max-Age={SESSION_TTL_SECONDS}",
        ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)
