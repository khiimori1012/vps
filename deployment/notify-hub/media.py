#!/usr/bin/env python3
"""Safe temporary media hosting, magic-byte validation, SSRF-protected fetch, and cleanup."""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import hashlib
import shutil
import http.client
import ipaddress
import os
import secrets
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit

from crypto_util import SecretBox, load_or_create_master_key
from db import DEFAULT_BASE_URL, Database

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_DIMENSION = 12000
MAX_IMAGE_PIXELS = 40_000_000
MAX_IMAGES_PER_SEND = 3
MAX_URL_REDIRECTS = 2
FETCH_TIMEOUT_SECONDS = 8.0

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_LINK_LOCAL_V4 = ipaddress.ip_network("169.254.0.0/16")
_THIS_NET_V4 = ipaddress.ip_network("0.0.0.0/8")
_BENCHMARK_V4 = ipaddress.ip_network("198.18.0.0/15")
_IETF_V4 = ipaddress.ip_network("192.0.0.0/24")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")

_DNS_EXECUTOR = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="media-dns")
DNS_SLOTS = threading.BoundedSemaphore(8)


class MediaError(Exception):
    """Validation or SSRF rejection error with HTTP status code."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


# ---------------------------------------------------------------------------
# Strict Magic-Byte Image Detection (AC-7)
# ---------------------------------------------------------------------------


def extract_image_dimensions(data: bytes, mime_type: str) -> Optional[Tuple[int, int]]:
    """Parse width and height from PNG/JPEG/GIF/WEBP headers without decoding pixels."""
    if mime_type == "image/png":
        if len(data) >= 24 and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return int(w), int(h)
        return None

    if mime_type == "image/gif":
        if len(data) >= 10:
            w, h = struct.unpack("<HH", data[6:10])
            return int(w), int(h)
        return None

    if mime_type == "image/webp":
        if len(data) >= 30 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
            chunk = data[12:16]
            if chunk == b"VP8X":
                w = 1 + int.from_bytes(data[24:27], "little")
                h = 1 + int.from_bytes(data[27:30], "little")
                return w, h
            if chunk == b"VP8L" and len(data) >= 25 and data[20] == 0x2F:
                bits = int.from_bytes(data[21:25], "little")
                w = 1 + (bits & 0x3FFF)
                h = 1 + ((bits >> 14) & 0x3FFF)
                return w, h
            if chunk == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
                w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
                h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
                return int(w), int(h)
        return None

    if mime_type == "image/jpeg":
        pos = 2
        n = len(data)
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
        }
        while pos < n:
            if data[pos] != 0xFF:
                break
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = data[pos]
            pos += 1
            if marker == 0x00:
                break
            if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if marker in (0xD9, 0xDA):
                break
            if pos + 2 > n:
                break
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                break
            if marker in sof_markers and seg_len >= 7:
                h, w = struct.unpack(">HH", data[pos + 3 : pos + 7])
                return int(w), int(h)
            pos += seg_len
        return None

    return None


def detect_image_type(data: bytes) -> Tuple[str, str]:
    """Validate image strictly by magic bytes and safe pixel dimensions (anti-pixel-bomb)."""
    if not data:
        raise MediaError("图片内容为空。", 400)
    if len(data) > MAX_IMAGE_BYTES:
        raise MediaError("单张图片大小不能超过 5 MB。", 400)
    mime_ext: Optional[Tuple[str, str]] = None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        mime_ext = ("image/png", ".png")
    elif data.startswith(b"\xff\xd8\xff"):
        mime_ext = ("image/jpeg", ".jpg")
    elif data.startswith((b"GIF87a", b"GIF89a")):
        mime_ext = ("image/gif", ".gif")
    elif len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        mime_ext = ("image/webp", ".webp")
    if mime_ext is None:
        raise MediaError("仅支持 PNG、JPEG、WEBP、GIF 格式的真实图片文件（已拒绝非图片或伪造扩展名文件）。", 400)

    dims = extract_image_dimensions(data, mime_ext[0])
    if dims is None:
        raise MediaError("无法解析图片头部尺寸或图片已损坏，已拒绝上传。", 400)
    w, h = dims
    if w <= 0 or h <= 0:
        raise MediaError("图片头部尺寸无效，已拒绝上传。", 400)
    if w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION or (w * h) > MAX_IMAGE_PIXELS:
        raise MediaError(
            f"图片像素尺寸过大（{w}x{h}），超过单边 {MAX_IMAGE_DIMENSION} 像素或总像素 4000 万的安全限制。",
            400,
        )
    # Check the container terminator/declared length without decoding pixels.
    if not {
        "image/png": lambda: b"\x00\x00\x00\x00IEND\xaeB\x60\x82" in data,
        "image/jpeg": lambda: b"\xff\xda" in data and b"\xff\xd9" in data,
        "image/gif": lambda: data.rfind(b"\x00;") > 12 and b"," in data,
        "image/webp": lambda: 22 <= int.from_bytes(data[4:8], "little") <= len(data) - 8,
    }[mime_ext[0]]():
        raise MediaError("图片文件不完整。")
    return mime_ext


# ---------------------------------------------------------------------------
# SSRF-Hardened IP & URL Validation + IP-Pinned Fetch (AC-7)
# ---------------------------------------------------------------------------


def is_ip_public_allowed(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP (blocking all SSRF targets)."""
    try:
        ip = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address):
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL:
            return False
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip.sixtofour is not None:
            if not is_ip_public_allowed(str(ip.sixtofour)):
                return False
        elif ip.teredo is not None:
            for part in ip.teredo:
                if not is_ip_public_allowed(str(part)):
                    return False

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return False

    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET or ip in _LINK_LOCAL_V4 or ip in _THIS_NET_V4 or ip in _BENCHMARK_V4 or ip in _IETF_V4:
            return False

    return True


def _default_resolve(hostname: str, port: int) -> List[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: List[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    return ips


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, pinned_ip: str, port: int, timeout: float) -> None:
        super().__init__(pinned_ip, port=port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, pinned_ip: str, server_hostname: str, port: int, timeout: float) -> None:
        ctx = ssl.create_default_context()
        super().__init__(pinned_ip, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except Exception:
            raw_sock.close()
            raise


def _remaining_budget(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise MediaError("拉取远程图片超时。", 400)
    return remaining


def _resolve_with_deadline(
    resolver: Callable[[str, int], Sequence[str]],
    hostname: str,
    port: int,
    deadline: float,
) -> List[str]:
    remaining = _remaining_budget(deadline)
    if not DNS_SLOTS.acquire(timeout=min(remaining, 1.0)):
        raise MediaError("远程拉图并发过高，请稍后重试。", 503)
    released = False

    def _release_once(_fut: Any = None) -> None:
        nonlocal released
        if not released:
            released = True
            DNS_SLOTS.release()

    try:
        fut = _DNS_EXECUTOR.submit(resolver, hostname, port)
        fut.add_done_callback(_release_once)
    except Exception:
        _release_once()
        raise

    remaining = _remaining_budget(deadline)
    try:
        resolved = list(fut.result(timeout=remaining))
    except concurrent.futures.TimeoutError as exc:
        raise MediaError("拉取远程图片超时。", 400) from exc
    except MediaError:
        raise
    except Exception as exc:
        raise MediaError("图片链接域名解析失败。", 400) from exc
    _remaining_budget(deadline)
    return resolved


def _validate_and_resolve_url(
    url: str,
    resolver: Callable[[str, int], Sequence[str]],
    deadline: Optional[float] = None,
) -> Tuple[str, str, int, str, str]:
    parsed = urlsplit(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise MediaError("图片链接仅支持 http 或 https 协议。", 400)
    if parsed.username is not None or parsed.password is not None:
        raise MediaError("图片链接不允许包含认证凭据。", 400)
    hostname = (parsed.hostname or "").strip().rstrip(".")
    if not hostname:
        raise MediaError("图片链接缺少有效域名。", 400)
    if hostname.lower() in ("localhost", "localhost.localdomain") or hostname.lower().endswith(".local"):
        raise MediaError("禁止拉取本地或内网地址图片。", 400)
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise MediaError("图片链接端口无效。", 400) from exc
    if not (1 <= port <= 65535):
        raise MediaError("图片链接端口超出范围。", 400)

    # Check if hostname is already an IP literal
    try:
        ipaddress.ip_address(hostname)
        resolved_ips = [hostname]
    except ValueError:
        if deadline is not None:
            resolved_ips = _resolve_with_deadline(resolver, hostname, port, deadline)
        else:
            try:
                resolved_ips = list(resolver(hostname, port))
            except Exception as exc:
                raise MediaError("图片链接域名解析失败。", 400) from exc

    if not resolved_ips:
        raise MediaError("图片链接未解析到任何有效 IP 地址。", 400)

    for ip_str in resolved_ips:
        if not is_ip_public_allowed(ip_str):
            raise MediaError("安全拦截：禁止访问内网、回环或保留地址的图片链接。", 400)

    path_query = parsed.path or "/"
    if parsed.query:
        path_query = f"{path_query}?{parsed.query}"
    return scheme, hostname, port, path_query, resolved_ips[0]


def fetch_image_url(
    url: str,
    *,
    timeout: float = FETCH_TIMEOUT_SECONDS,
    max_bytes: int = MAX_IMAGE_BYTES,
    max_redirects: int = MAX_URL_REDIRECTS,
    resolver: Optional[Callable[[str, int], Sequence[str]]] = None,
    opener: Optional[Callable[[str, str, int, str, str, float], Tuple[int, Dict[str, str], Any]]] = None,
) -> Tuple[bytes, str, str]:
    """Safely download a remote image URL with full SSRF defense, single monotonic deadline, and magic-byte validation."""
    dns_resolver = resolver or _default_resolve
    current_url = (url or "").strip()
    if not current_url:
        raise MediaError("图片链接不能为空。", 400)

    budget = max(0.001, float(timeout))
    deadline = time.monotonic() + budget

    for hop in range(max_redirects + 1):
        _remaining_budget(deadline)
        scheme, hostname, port, path_query, pinned_ip = _validate_and_resolve_url(
            current_url, dns_resolver, deadline=deadline
        )
        conn: Optional[http.client.HTTPConnection] = None
        watchdog: Optional[threading.Timer] = None
        timed_out_flag = threading.Event()

        def _abort_conn() -> None:
            timed_out_flag.set()
            if conn is not None:
                try:
                    sock = getattr(conn, "sock", None)
                    if sock is not None:
                        sock.close()
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass

        try:
            rem = _remaining_budget(deadline)
            if opener is not None:
                status, headers_map, body_stream = opener(scheme, hostname, port, path_query, pinned_ip, rem)
                _remaining_budget(deadline)
            else:
                if scheme == "https":
                    conn = _PinnedHTTPSConnection(pinned_ip, hostname, port, timeout=rem)
                else:
                    conn = _PinnedHTTPConnection(pinned_ip, port, timeout=rem)
                watchdog = threading.Timer(rem, _abort_conn)
                watchdog.daemon = True
                watchdog.start()
                host_hdr = hostname if ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)) else f"{hostname}:{port}"
                conn.request(
                    "GET",
                    path_query,
                    headers={
                        "Host": host_hdr,
                        "User-Agent": "NotifyHub-MediaFetcher/1.0",
                        "Accept": "image/png,image/jpeg,image/webp,image/gif,*/*;q=0.1",
                    },
                )
                rem_after_req = _remaining_budget(deadline)
                if getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(rem_after_req)
                resp = conn.getresponse()
                _remaining_budget(deadline)
                status = resp.status
                headers_map = {k.lower(): v for k, v in resp.getheaders()}
                body_stream = resp

            if status in (301, 302, 303, 307, 308):
                loc = headers_map.get("location", "").strip()
                if not loc:
                    raise MediaError("图片链接重定向目标为空。", 400)
                if hop >= max_redirects:
                    raise MediaError("图片链接重定向次数过多（最多允许 2 跳）。", 400)
                current_url = urljoin(current_url, loc)
                continue

            if status != 200:
                raise MediaError(f"拉取图片链接失败（上游状态码 {status}）。", 400)

            cl_hdr = headers_map.get("content-length")
            if cl_hdr:
                try:
                    if int(cl_hdr) > max_bytes:
                        raise MediaError("远程图片超过 5 MB 大小限制。", 400)
                except ValueError:
                    pass

            chunks = bytearray()
            while True:
                rem_chunk = _remaining_budget(deadline)
                if conn is not None and getattr(conn, "sock", None) is not None:
                    conn.sock.settimeout(rem_chunk)
                part = body_stream.read(65536)
                _remaining_budget(deadline)
                if not part:
                    break
                chunks.extend(part)
                if len(chunks) > max_bytes:
                    raise MediaError("远程图片超过 5 MB 大小限制，已中止下载。", 400)

            data = bytes(chunks)
            mime_type, ext = detect_image_type(data)
            return data, mime_type, ext
        except MediaError:
            raise
        except socket.timeout as exc:
            raise MediaError("拉取远程图片超时。", 400) from exc
        except Exception as exc:
            if timed_out_flag.is_set() or time.monotonic() >= deadline:
                raise MediaError("拉取远程图片超时。", 400) from exc
            raise MediaError(f"拉取远程图片失败：{type(exc).__name__}。", 400) from exc
        finally:
            if watchdog is not None:
                watchdog.cancel()
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    raise MediaError("图片链接重定向次数过多。", 400)


# ---------------------------------------------------------------------------
# Media Store & Cleanup
# ---------------------------------------------------------------------------


def _write_new_file_full(path: Path, data: bytes, mode: int = 0o600) -> None:
    # Only unlink a file we exclusively created. A name collision must never remove another writer's file.
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("图片写入中断")
                written += n
            if written != len(data) or os.fstat(fd).st_size != len(data):
                raise OSError("图片写入不完整")
            os.fsync(fd)
        finally:
            os.close(fd)
        with contextlib.suppress(OSError):
            parent = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


class MediaStore:
    """Stores, serves, destroys, and cleans up temporary message images and admin QR images."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @contextlib.contextmanager
    def reserve_images(self, user_id: int, blobs: List[bytes]):
        """Reserve the entire batch before writing its first byte. No lock is held across I/O."""
        tokens = [secrets.token_urlsafe(32) for _ in blobs]
        size = sum(map(len, blobs))
        with self.db.transaction() as conn:
            now = int(time.time())
            conn.execute("DELETE FROM media_reservations WHERE expires_at <= ?", (now,))
            limits = {k: int(v) for k, v in conn.execute(
                "SELECT key,value FROM app_settings WHERE key IN "
                "('media_max_total_bytes','media_max_user_bytes','media_min_free_disk_bytes')")}
            total, personal, reserved = conn.execute(
                "SELECT COALESCE(SUM(size_bytes),0), COALESCE(SUM(CASE WHEN user_id=? THEN size_bytes END),0), "
                "COALESCE(SUM(held),0) FROM ("
                "SELECT user_id,size_bytes,0 AS held FROM media_files "
                "WHERE purpose='message' AND deleted_at IS NULL AND expires_at>? UNION ALL "
                "SELECT user_id,size_bytes,size_bytes FROM media_reservations)", (user_id, now)
            ).fetchone()
            if total + size > limits["media_max_total_bytes"]:
                raise MediaError("全站图片空间不足。", 507)
            if personal + size > limits["media_max_user_bytes"]:
                raise MediaError("个人图片空间不足，请先销毁不需要的图片。", 507)
            if shutil.disk_usage(self.db.media_dir).free - reserved - size < limits["media_min_free_disk_bytes"]:
                raise MediaError("服务器磁盘剩余空间不足。", 507)
            conn.executemany("INSERT INTO media_reservations VALUES (?,?,?,?)",
                             [(t, user_id, len(b), now + 300) for t, b in zip(tokens, blobs)])
        try:
            yield tokens
        finally:
            with self.db.transaction() as conn:
                conn.executemany("DELETE FROM media_reservations WHERE token=?", [(t,) for t in tokens])

    def save_message_image(self, user_id: int, data: bytes, ttl_hours: Optional[int] = None,
                           *, token: Optional[str] = None) -> Dict[str, Any]:
        if token is None:
            with self.reserve_images(user_id, [data]) as tokens:
                return self.save_message_image(user_id, data, ttl_hours, token=tokens[0])
        mime_type, ext = detect_image_type(data)
        digest = hashlib.sha256(data).hexdigest()
        hours = ttl_hours if ttl_hours is not None else self.db.get_setting_int("media_ttl_hours", 24)
        hours = max(1, min(hours, 168))
        expires_at = int(time.time()) + hours * 3600

        self.db.media_dir.mkdir(parents=True, exist_ok=True)
        disk_path = (self.db.media_dir / f"{token}{ext}").resolve()
        if disk_path.parent != self.db.media_dir.resolve():
            raise MediaError("无效的存储路径。", 500)

        base_url = self.db.get_setting("base_url", DEFAULT_BASE_URL).rstrip("/")
        _write_new_file_full(disk_path, data)
        try:
            self.db.insert_media_file(
                token=token,
                user_id=user_id,
                mime_type=mime_type,
                size_bytes=len(data),
                sha256=digest,
                disk_path=str(disk_path),
                expires_at=expires_at,
                purpose="message",
            )
        except Exception:
            try:
                disk_path.unlink()
            except OSError:
                pass
            raise
        return {
            "token": token,
            "url": f"{base_url}/m/{token}",
            "mime_type": mime_type,
            "ext": ext,
            "size_bytes": len(data),
            "sha256": digest,
            "expires_at": expires_at,
            "disk_path": str(disk_path),
            "file_path": str(disk_path),
        }

    def save_provider_qr(self, provider: str, admin_user_id: int, data: bytes) -> Dict[str, Any]:
        if provider not in ("wecom", "dingtalk", "feishu"):
            raise MediaError("不支持为该渠道上传二维码。", 400)
        mime_type, ext = detect_image_type(data)
        self.db.qr_dir.mkdir(parents=True, exist_ok=True)
        disk_path = self.db.qr_dir / f"qr_{provider}_{secrets.token_hex(8)}{ext}"
        _write_new_file_full(disk_path, data)
        try:
            previous = self.db.update_provider_public_meta(
                provider,
                {"has_qr": True, "qr_mime": mime_type, "qr_path": str(disk_path), "qr_updated_at": int(time.time())},
            )
        except BaseException:
            disk_path.unlink(missing_ok=True)
            raise
        if previous.get("qr_path"):
            old = Path(previous["qr_path"])
            if old.parent == self.db.qr_dir and old != disk_path:
                with contextlib.suppress(OSError):
                    old.unlink()
        return {"provider": provider, "mime_type": mime_type, "size_bytes": len(data), "has_qr": True}

    def read_provider_qr(self, provider: str) -> Optional[Tuple[bytes, str]]:
        if provider not in ("wecom", "dingtalk", "feishu"):
            return None
        cfg = self.db.get_provider_config(provider)
        meta = cfg.get("public_meta", {})
        qr_path = meta.get("qr_path")
        qr_mime = meta.get("qr_mime", "image/png")
        if not qr_path:
            return None
        p = Path(qr_path).resolve()
        if p.parent != self.db.qr_dir.resolve() or not p.is_file():
            return None
        try:
            return p.read_bytes(), str(qr_mime)
        except FileNotFoundError:
            return None

    def read_live_media(self, token: str, now: Optional[int] = None) -> Optional[Tuple[bytes, str, int]]:
        if not token or "/" in token or "\\" in token or ".." in token:
            return None
        rec = self.db.get_live_media(token, now=now)
        if not rec:
            return None
        p = Path(rec["disk_path"]).resolve()
        if p.parent != self.db.media_dir.resolve() or not p.is_file():
            return None
        try:
            return p.read_bytes(), str(rec["mime_type"]), int(rec["expires_at"])
        except FileNotFoundError:
            return None

    def destroy_user_media(self, token: str, user_id: int) -> Optional[Dict[str, bool]]:
        rec = self.db.mark_media_deleted(token, user_id)
        if not rec:
            return None
        try:
            p = Path(rec["disk_path"])
            if p.parent != self.db.media_dir:
                raise OSError("无效的存储路径")
            p.unlink(missing_ok=True)
        except OSError:
            return {"link_revoked": True, "file_deleted": False}
        return {"link_revoked": True, "file_deleted": True}


def cleanup_expired(
    db: Database,
    now: Optional[int] = None,
    *,
    orphan_grace_seconds: int = 60,
) -> Dict[str, int]:
    """Purge expired media files (retaining DB rows on unlink OSError), disk orphans, and transient DB rows."""
    cur = int(time.time()) if now is None else now
    stats = {
        "media_files_unlinked": 0,
        "media_rows_deleted": 0,
        "unlink_errors": 0,
        "orphan_files_removed": 0,
        "challenges_deleted": 0,
        "sessions_deleted": 0,
        "callback_dedup_deleted": 0,
        "rate_events_deleted": 0,
    }
    media_root = db.media_dir.resolve()

    with db.transaction() as conn:
        conn.execute("DELETE FROM media_reservations WHERE expires_at<=?", (cur,))
        reserved = {row[0] for row in conn.execute("SELECT token FROM media_reservations")}
        # 1. Remove disk files for expired or manually destroyed media; keep DB rows if unlink fails
        rows = conn.execute(
            "SELECT token, disk_path, expires_at, deleted_at FROM media_files "
            "WHERE purpose = 'message' AND (expires_at <= ? OR deleted_at IS NOT NULL)",
            (cur,),
        ).fetchall()
        deletable_tokens: List[str] = []
        for r in rows:
            p = Path(r["disk_path"]).resolve()
            unlink_ok = True
            if p.parent == media_root and p.is_file():
                try:
                    p.unlink()
                    stats["media_files_unlinked"] += 1
                except OSError:
                    stats["unlink_errors"] += 1
                    unlink_ok = False
            if unlink_ok and int(r["expires_at"]) <= cur:
                deletable_tokens.append(str(r["token"]))

        if deletable_tokens:
            for tok in deletable_tokens:
                cur_m = conn.execute(
                    "DELETE FROM media_files WHERE token = ? AND purpose = 'message' AND expires_at <= ?",
                    (tok, cur),
                )
                stats["media_rows_deleted"] += cur_m.rowcount

        # 1b. Sweep orphan disk files not referenced by any remaining media_files row
        known_paths: Set[str] = set()
        for row in conn.execute("SELECT disk_path FROM media_files").fetchall():
            try:
                known_paths.add(str(Path(row["disk_path"]).resolve()))
            except Exception:
                pass
        if media_root.is_dir():
            for entry in media_root.iterdir():
                if entry.stem in reserved or entry.name.startswith(".") or entry.name.endswith(".tmp"):
                    continue
                if entry.is_symlink() or not entry.is_file():
                    continue
                try:
                    rp = entry.resolve()
                except OSError:
                    continue
                if rp.parent != media_root or str(rp) in known_paths:
                    continue
                try:
                    mtime = entry.stat().st_mtime
                except OSError:
                    continue
                if (cur - mtime) < orphan_grace_seconds:
                    continue
                try:
                    entry.unlink()
                    stats["orphan_files_removed"] += 1
                except OSError:
                    stats["unlink_errors"] += 1

        # 2. Clean expired challenges (keep confirmed/expired for at most 24h)
        cur_c = conn.execute(
            "DELETE FROM bind_challenges WHERE expires_at <= ? OR (status != 'pending' AND created_at <= ?)",
            (cur, cur - 86400),
        )
        stats["challenges_deleted"] = cur_c.rowcount

        # 3. Clean expired sessions
        cur_s = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (cur,))
        stats["sessions_deleted"] = cur_s.rowcount

        # 4. Clean expired callback dedup
        cur_d = conn.execute("DELETE FROM callback_dedup WHERE expires_at <= ?", (cur,))
        stats["callback_dedup_deleted"] = cur_d.rowcount

        # 5. Clean old rate events (>48h)
        cur_r = conn.execute("DELETE FROM rate_events WHERE ts <= ?", (cur - 2 * 86400,))
        stats["rate_events_deleted"] = cur_r.rowcount

    return stats


def main(argv: Optional[Sequence[str]] = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Notify Hub media maintenance CLI")
    parser.add_argument("--cleanup", action="store_true", help="Purge expired media files and transient DB records")
    parser.add_argument("--db", default=os.environ.get("NOTIFY_HUB_DB", "/var/lib/notify-hub/notify.db"))
    parser.add_argument("--media-dir", default=os.environ.get("NOTIFY_HUB_MEDIA_DIR", ""))
    parser.add_argument("--master-key-file", default=os.environ.get("NOTIFY_HUB_MASTER_KEY_FILE", "/etc/notify-hub/master.key"))
    args = parser.parse_args(argv)

    if not args.cleanup:
        parser.print_help()
        return 2

    master_key = load_or_create_master_key(key_file=args.master_key_file, auto_create=False)
    db = Database(args.db, SecretBox(master_key), media_dir=args.media_dir or None)
    stats = cleanup_expired(db)
    print(
        f"cleanup ok: media_unlinked={stats['media_files_unlinked']} "
        f"media_rows={stats['media_rows_deleted']} unlink_errors={stats['unlink_errors']} "
        f"orphans={stats['orphan_files_removed']} challenges={stats['challenges_deleted']} "
        f"sessions={stats['sessions_deleted']} dedup={stats['callback_dedup_deleted']} "
        f"rate_events={stats['rate_events_deleted']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
