"""Credential creation is separate from the unprivileged service."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import time
from http.cookies import SimpleCookie, CookieError

MONTH = 30 * 86400


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password(value, salt):
    if not hasattr(hashlib, "scrypt"):
        raise RuntimeError("当前 Python 缺少 scrypt，请改用带 OpenSSL 的标准 Python")
    return hashlib.scrypt(value.encode(), salt=bytes.fromhex(salt),
                          n=16384, r=8, p=1, dklen=32).hex()


def generate():
    upload = secrets.token_hex(32)
    code = secrets.token_urlsafe(12)
    salt = secrets.token_hex(16)
    return (dict(upload_token_hash=digest(upload), passcode_hash=salt + ":" + password(code, salt),
                 storage_key=secrets.token_hex(32), session_secret=secrets.token_hex(32)), dict(uploadToken=upload, passcode=code))


def credentials():
    path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "secrets.json"
    if path.stat().st_mode & 0o077:
        raise ValueError("凭据权限过宽")
    config = json.loads(path.read_bytes())
    return validate(config)


def validate(config):
    if not isinstance(config, dict) or set(config) != {"storage_key","session_secret","upload_token_hash","passcode_hash"}:
        raise ValueError("凭据格式异常")
    for key in ("storage_key", "session_secret", "upload_token_hash", "passcode_hash"):
        pattern = r"[a-f0-9]{32}:" if key == "passcode_hash" else ""
        if not re.fullmatch(pattern + r"[a-f0-9]{64}", config[key]):
            raise ValueError("凭据格式异常")
    return config


def bearer(headers, config):
    values = headers.get_all("Authorization", [])
    if len(values) == 1 and re.fullmatch(r"Bearer [A-Za-z0-9_-]{43,128}", values[0]):
        token = values[0][7:]
        if hmac.compare_digest(digest(token), config["upload_token_hash"]):
            return token


def sign(key, value):
    return hmac.digest(bytes.fromhex(key), value.encode(), "sha256")


def cookie(config, logout=False):
    until = str(int(time.time()) + MONTH)
    value = "" if logout else until + "." + sign(config["session_secret"], until).hex()
    return f"md_sess={value}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={0 if logout else MONTH}"


def valid(headers, config):
    try:
        value = SimpleCookie(headers.get("Cookie", ""))["md_sess"].value
        if re.fullmatch(r"\d{10}\.[a-f0-9]{64}", value):
            until, mac = value.split(".")
            return int(until) > time.time() and hmac.compare_digest(
                sign(config["session_secret"], until).hex(), mac)
    except (KeyError, CookieError, ValueError):
        pass
    return False


def login(db, config, ip, code):
    # Serialize scrypt and the failure update even across concurrent requests.
    db.execute("BEGIN IMMEDIATE")
    now = int(time.time())
    db.execute("DELETE FROM failures WHERE at<=?", (now - 1500,))
    times = [r[0] for r in db.execute("SELECT at FROM failures WHERE ip=? ORDER BY at", (ip,))]
    if len(times) >= 5 and times[-1] > now - 900:
        return 429
    salt, expected = config["passcode_hash"].split(":")
    if hmac.compare_digest(password(code, salt), expected):
        db.execute("DELETE FROM failures WHERE ip=?", (ip,))
        return 200
    db.execute("DELETE FROM failures WHERE ip=? AND at<=?", (ip, now - 600))
    db.execute("INSERT INTO failures VALUES (?,?)", (ip, now))
    return 429 if sum(t > now - 600 for t in times) >= 4 else 401
