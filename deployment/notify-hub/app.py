#!/usr/bin/env python3
"""Notify Hub HTTP application server (https://notify.example.com)."""

from __future__ import annotations

import argparse
import concurrent.futures
import logging
import html
import http.cookies
import json
import os
import re
import secrets
import signal
import socket
import shutil
import sqlite3
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from auth import AuthError, AuthService, RateLimiter, SESSION_COOKIE_NAME, build_session_cookie  # noqa: E402
from channels import (  # noqa: E402
    ChannelDispatcher,
    MediaLease,
    EmailError,
    GroupValidationError,
    PERSONAL_CHANNEL_LABELS,
    TargetNotFoundError,
)
from channels.email_smtp import SMTPProbeHook, SMTPSenderHook  # noqa: E402
from channels.groups import (  # noqa: E402
    PLATFORM_LABELS,
    mask_group_webhook_url,
    validate_group_platform,
    validate_group_slug,
    validate_group_webhook_url,
)
from channels.http_client import HttpClient  # noqa: E402
from crypto_util import (  # noqa: E402
    SecretBox,
    ensure_setup_token_file,
    load_or_create_master_key,
    load_setup_token,
    mask_value,
    redact_secrets,
)
from db import DEFAULT_BASE_URL, DEFAULT_EGRESS_IP, VALID_PERSONAL_CHANNELS, VALID_PROVIDERS, Database  # noqa: E402
from media import (  # noqa: E402
    MAX_IMAGES_PER_SEND,
    MAX_IMAGE_BYTES,
    FETCH_TIMEOUT_SECONDS,
    MediaError,
    MediaStore,
    detect_image_type,
    fetch_image_url,
)

IDEMPOTENCY_WAIT_SECONDS = 10.0
IMAGE_FETCH_TOTAL_SECONDS = 12.0
REQUEST_BUDGET_SECONDS = 24.0


class InputError(ValueError):
    pass


def bounded_int(value: Any, field: str, low: int, high: int) -> int:
    if type(value) is int or (isinstance(value, str) and re.fullmatch(r"[0-9]{1,18}", value.strip())):
        number = int(value)
        if low <= number <= high:
            return number
    raise InputError(f"{field}请填写 {low} 到 {high} 之间的整数。")


STATIC_DIR = HERE / "static"
MAX_REQUEST_BODY_BYTES = 18 * 1024 * 1024  # 18 MiB (matches Nginx client_max_body_size 18m)
ALLOWED_LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
STRICT_HTML_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)
SERVERCHAN_PATH_RE = re.compile(r"^/([A-Za-z0-9_-]{8,128})\.send$")
MEDIA_PATH_RE = re.compile(r"^/m/([A-Za-z0-9_-]{16,128})$")
UI_MEDIA_DELETE_RE = re.compile(r"^/api/ui/media/([A-Za-z0-9_-]{16,128})$")
UI_BINDING_CHALLENGE_RE = re.compile(r"^/api/ui/bindings/(wecom|dingtalk|feishu|email)/challenge$")
UI_BINDING_POLL_RE = re.compile(r"^/api/ui/bindings/(wecom|dingtalk|feishu|email)/challenge/(\d+)$")
UI_BINDING_ITEM_RE = re.compile(r"^/api/ui/bindings/(wecom|dingtalk|feishu|email)$")
UI_PROVIDER_QR_RE = re.compile(r"^/api/ui/provider-qr/(wecom|dingtalk|feishu)$")
UI_GROUP_ITEM_RE = re.compile(r"^/api/ui/groups/(\d+)$")
UI_GROUP_TEST_RE = re.compile(r"^/api/ui/groups/(\d+)/test$")
ADMIN_PROVIDER_RE = re.compile(r"^/api/admin/providers/(wecom|dingtalk|feishu|smtp)$")
ADMIN_PROVIDER_QR_RE = re.compile(r"^/api/admin/providers/(wecom|dingtalk|feishu)/qr$")
ADMIN_PROVIDER_TEST_RE = re.compile(r"^/api/admin/providers/(wecom|dingtalk|feishu|smtp)/test$")
ADMIN_INVITE_REVOKE_RE = re.compile(r"^/api/admin/invites/([A-Za-z0-9_-]{4,64})/revoke$")
ADMIN_USER_TOGGLE_RE = re.compile(r"^/api/admin/users/(\d+)$")

STATIC_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}


# ---------------------------------------------------------------------------
# Pure-Stdlib Multipart Parser (Python 3.9–3.12 safe, no cgi module)
# ---------------------------------------------------------------------------


def parse_multipart_formdata(
    content_type: str, body: bytes
) -> Tuple[Dict[str, List[str]], List[Tuple[str, str, str, bytes]]]:
    """Parse multipart/form-data preserving exact binary payloads."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, re.IGNORECASE)
    if not m:
        raise ValueError("缺少 multipart boundary")
    boundary_str = m.group(1) or m.group(2)
    delimiter = b"--" + boundary_str.encode("latin-1")

    fields: Dict[str, List[str]] = {}
    files: List[Tuple[str, str, str, bytes]] = []

    pos = body.find(delimiter)
    while pos >= 0:
        start = pos + len(delimiter)
        if body.startswith(b"--", start):
            break
        pos = body.find(delimiter, start)
        if pos < 0:
            raise ValueError("图片上传内容不完整。")
        end = pos
        if body.startswith(b"\r\n", start):
            start += 2
        elif body.startswith(b"\n", start):
            start += 1
        if body.endswith(b"\r\n", start, end):
            end -= 2
        elif body.endswith(b"\n", start, end):
            end -= 1
        sep_idx = body.find(b"\r\n\r\n", start, end)
        sep_len = 4
        if sep_idx == -1:
            sep_idx = body.find(b"\n\n", start, end)
            sep_len = 2
        if sep_idx == -1:
            continue
        header_block = body[start:sep_idx].decode("utf-8", errors="replace")
        payload = body[sep_idx + sep_len:end]
        headers: Dict[str, str] = {}
        for line in header_block.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        disp = headers.get("content-disposition", "")
        name_m = re.search(r'name="([^"]+)"', disp)
        if not name_m:
            continue
        field_name = name_m.group(1)

        fn_star = re.search(r"filename\*\s*=\s*(?:UTF-8|utf-8)''([^;\s]+)", disp)
        fn_plain = re.search(r'filename="([^"]*)"', disp)
        filename: Optional[str] = None
        if fn_star:
            filename = urllib.parse.unquote(fn_star.group(1))
        elif fn_plain:
            filename = fn_plain.group(1)

        if filename is not None:
            ctype = headers.get("content-type", "application/octet-stream")
            files.append((field_name, filename, ctype, payload))
        else:
            fields.setdefault(field_name, []).append(payload.decode("utf-8", errors="replace"))

    return fields, files


def _split_list_param(raw: Any) -> List[str]:
    if raw is None:
        return []
    out: List[str] = []
    if isinstance(raw, str):
        for item in raw.split(","):
            val = item.strip()
            if val:
                out.append(val)
    elif isinstance(raw, list):
        for elem in raw:
            if isinstance(elem, str):
                for item in elem.split(","):
                    val = item.strip()
                    if val:
                        out.append(val)
    return out


def _parse_descriptions_param(raw: Any) -> List[str]:
    """Parse optional image_descriptions / captions preserving positional alignment."""
    if raw is None:
        return []
    if isinstance(raw, list):
        if len(raw) == 1 and isinstance(raw[0], str) and raw[0].strip().startswith("["):
            try:
                parsed = json.loads(raw[0])
                if isinstance(parsed, list):
                    return [str(x or "").strip()[:500] for x in parsed]
            except Exception:
                pass
        return [str(x or "").strip()[:500] for x in raw]
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(x or "").strip()[:500] for x in parsed]
            except Exception:
                pass
        return [s[:500]]
    return []


def validate_loopback_host(host: str) -> str:
    h = (host or "").strip()
    if h not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(f"安全限制：仅允许绑定本机回环地址（127.0.0.1 / ::1 / localhost），已拒绝 {h!r}。")
    return h


def _render_result_html(ok: bool, title: str, message: str) -> str:
    safe_title = html.escape(title)
    safe_msg = html.escape(message)
    badge_cls = "badge-ok" if ok else "badge-err"
    badge_text = "操作成功" if ok else "无法完成"
    return (
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\" />"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />"
        f"<title>{safe_title} · Notify Hub</title>"
        "<link rel=\"stylesheet\" href=\"/static/app.css\" />"
        "</head><body class=\"result-page\"><div class=\"card card-accent result-card\">"
        f"<span class=\"badge {badge_cls}\">{badge_text}</span>"
        f"<h1 class=\"result-title\">{safe_title}</h1><p class=\"result-msg\">{safe_msg}</p>"
        "<a class=\"btn btn-primary\" href=\"/\">返回 Notify Hub 控制台</a>"
        "</div></body></html>"
    )


# ---------------------------------------------------------------------------
# Application Context
# ---------------------------------------------------------------------------


class NotifyHubApp:
    """Core application service container."""

    def __init__(
        self,
        db: Database,
        *,
        http_client: Optional[HttpClient] = None,
        smtp_sender: Optional[SMTPSenderHook] = None,
        smtp_probe: Optional[SMTPProbeHook] = None,
        image_fetcher: Optional[Callable[[str], Tuple[bytes, str, str]]] = None,
        channel_timeout: float = 12.0,
        max_concurrent_requests: int = 12,
        max_concurrent_uploads: int = 2,
        request_slot_timeout: float = 0.25,
        upload_slot_timeout: float = 1.0,
        setup_token: Optional[str] = None,
    ) -> None:
        self.db = db
        self.limiter = RateLimiter(db)
        self.auth = AuthService(db, self.limiter, setup_token=setup_token)
        self.media = MediaStore(db)
        self.dispatcher = ChannelDispatcher(
            db,
            http_client=http_client,
            smtp_sender=smtp_sender,
            smtp_probe=smtp_probe,
            channel_timeout=channel_timeout,
        )
        self._image_fetcher = image_fetcher
        self.max_concurrent_requests = max(1, int(max_concurrent_requests))
        self.request_slots = threading.BoundedSemaphore(self.max_concurrent_requests)
        self.upload_slots = threading.BoundedSemaphore(max(1, int(max_concurrent_uploads)))
        self.request_slot_timeout = max(0.01, float(request_slot_timeout))
        self.upload_slot_timeout = max(0.01, float(upload_slot_timeout))
        # Reserve capacity before external delivery so a confirmed receipt can always be queued.
        self._receipt_slots = threading.BoundedSemaphore(64)
        self._receipt_writer = concurrent.futures.ThreadPoolExecutor(max_workers=1, thread_name_prefix="receipts")
        self._inflight_sends_cond = threading.Condition()
        self._inflight_sends = 0
        self._shutting_down = False
        self._idem_lock = threading.Lock()
        self._idem_events: Dict[Tuple[int, str], threading.Event] = {}

    def recover_on_startup(self) -> Dict[str, int]:
        return self.db.recover_unconfirmed()

    def start_background_workers(self) -> None:
        self.recover_on_startup()
        self.dispatcher.dingtalk.start_stream_worker()

    def stop_background_workers(self) -> None:
        with self._inflight_sends_cond:
            self._shutting_down = True
        self.dispatcher.dingtalk.stop_stream_worker()

    def shutdown(self) -> None:
        self.stop_background_workers()
        with self._inflight_sends_cond:
            self._inflight_sends_cond.wait_for(lambda: self._inflight_sends == 0, timeout=12)
        self.dispatcher.shutdown()
        self.drain_receipts()

    def drain_receipts(self) -> None:
        self._receipt_writer.shutdown(wait=True)

    @staticmethod
    def _write_busy(exc: sqlite3.OperationalError) -> bool:
        return "locked" in str(exc).lower() or "busy" in str(exc).lower()

    def _queue_late(self, msg_id, channel, receipt):
        self._receipt_writer.submit(self._save_deferred, msg_id,
                                    lambda: self.db.record_late_receipt(msg_id, channel, receipt))

    def _save_deferred(self, msg_id, write, finish=None):
        # Retry only the idempotent database transaction. Never invoke a channel here.
        try:
            while True:
                try:
                    write()
                    break
                except sqlite3.OperationalError as exc:
                    if not self._write_busy(exc):
                        raise
                    time.sleep(0.05)
        except Exception as exc:
            logging.error("后台保存回执失败，需核实消息 %s (%s)", msg_id, type(exc).__name__)
        finally:
            if finish:
                finish()

    # ------------------------------------------------------------------
    # Unified Idempotent Send Pipeline (AC-2, AC-7, AC-8, AC-11)
    # ------------------------------------------------------------------

    def execute_send(
        self,
        *,
        user: Dict[str, Any],
        source: str,
        title: str,
        content: str,
        requested_channels: Optional[List[str]],
        requested_groups: Optional[List[str]],
        uploaded_images: List[bytes],
        image_urls: List[str],
        idempotency_key: str,
        client_ip: str,
        image_descriptions: Optional[List[str]] = None,
        deadline: Optional[float] = None,
    ) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        stopping = 503, {"ok": False, "error": "服务正在停止，请稍后再试。"}, {"Retry-After": "2"}
        if self._shutting_down:
            return stopping
        deadline = deadline or time.monotonic() + REQUEST_BUDGET_SECONDS
        if requested_channels is not None or requested_groups is not None:
            if not any(t.strip().lower() not in ("", "group:") for t in (requested_channels or []) + (requested_groups or [])):
                return 400, {"ok": False, "error": "已指定空目标列表，请至少选择一个接收渠道或群组，或省略目标字段以使用默认配置"}, {}
        uid = int(user["id"])
        clean_title = (title or "").strip()[:200]
        clean_content = (content or "").strip()
        # A caller who omitted a key still needs a usable lookup key if the receipt is deferred.
        clean_idem = idempotency_key or secrets.token_hex(16)
        if len(clean_idem) > 128 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in clean_idem):
            return 400, {"ok": False, "error": "幂等键长度不能超过 128 个字符，且不能包含空白或控制字符。"}, {}
        clean_urls = [u.strip() for u in image_urls if isinstance(u, str) and u.strip()]
        total_images = len(uploaded_images) + len(clean_urls)

        if not clean_title and not clean_content and not total_images:
            return 400, {"ok": False, "error": "标题、正文与图片不能全部为空。"}, {}

        if not clean_title:
            clean_title = (clean_content[:40] + "…") if len(clean_content) > 40 else (clean_content or "图片通知")

        if total_images > MAX_IMAGES_PER_SEND:
            return 400, {"ok": False, "error": f"单次推送最多附带 {MAX_IMAGES_PER_SEND} 张图片。"}, {}

        clean_descs = [(d or "").strip()[:500] for d in (image_descriptions or [])][:total_images]
        desc_notes = [f"图 {idx + 1} 说明：{desc}" for idx, desc in enumerate(clean_descs) if desc]
        if desc_notes:
            effective_content = (clean_content + "\n\n" + "\n".join(desc_notes)) if clean_content else "\n".join(desc_notes)
        else:
            effective_content = clean_content

        # Scrub stored history preview using ONLY pattern matching + current sender's own secrets (zero cross-tenant scan)
        preview_title, preview_body = self.db.scrub_user_preview(uid, clean_title, effective_content[:1000])

        # Step 1: Reserve idempotency slot BEFORE charging rate limits or calling downstream!
        created, msg_id, _seq = self.db.reserve_message(
            user_id=uid,
            source=source,
            title=preview_title,
            body_preview=preview_body,
            media_tokens=[],
            idempotency_key=clean_idem,
        )

        if not created:
            wait_until = min(deadline, time.monotonic() + IDEMPOTENCY_WAIT_SECONDS)
            with self._idem_lock:
                event = self._idem_events.get((uid, clean_idem))
            if event:
                event.wait(max(0, wait_until - time.monotonic()))
            while True:
                receipt = self.db.get_message_receipt(msg_id, uid)
                if not receipt:
                    # The original did not enter delivery. Never start a second send from a lookup.
                    return 409, {"ok": False, "error": "原请求未进入投递，请保留原幂等键稍后重试。"}, {}
                if receipt["status"] not in ("pending", "sending"):
                    return 200, {"ok": receipt["status"] in ("sent", "partial"),
                                 "deduplicated": True, **receipt}, {}
                remaining = wait_until - time.monotonic()
                if remaining <= 0:
                    return 202, {"ok": True, "status": "in_progress", "deduplicated": True,
                                 "message_id": msg_id, "seq": receipt["seq"], "idempotency_key": clean_idem,
                                 "message": "相同幂等键的请求正在处理中，请保留原幂等键稍后复查，切勿换键重发。"}, {}
                time.sleep(min(0.05, remaining))

        inflight_evt = threading.Event()
        with self._idem_lock:
            self._idem_events[(uid, clean_idem)] = inflight_evt

        saved_media: List[Dict[str, Any]] = []
        entered_sending = False
        lease = None
        deferred = False
        counted = False
        reserved = self._receipt_slots.acquire(blocking=False)

        def finish():
            if reserved:
                self._receipt_slots.release()
            inflight_evt.set()
            with self._idem_lock:
                if self._idem_events.get((uid, clean_idem)) is inflight_evt:
                    self._idem_events.pop((uid, clean_idem))

        try:
            if not reserved:
                return 503, {"ok": False, "error": "回执保存繁忙，请稍后再试。"}, {"Retry-After": "2"}
            # Step 2: Resolve personal bindings + user_groups strictly for this user BEFORE rate limits
            runnable, pre_failed = self.dispatcher.resolve_targets(uid, requested_channels, requested_groups)
            if not runnable and not pre_failed:
                return (
                    400,
                    {
                        "ok": False,
                        "error": "尚未开启任何可用的接收渠道或群组，请先前往「通道绑定」完成配置。",
                    },
                    {},
                )

            # Step 3: Enforce sliding-window rate limits (IP burst, user hourly, user daily, email daily)
            settings = self.db.get_all_settings()
            ip_limit = self.db.get_setting_int("rate_limit_ip_per_min", 120)
            checks: List[Tuple[str, int, int, str]] = [
                (f"user_hourly:{uid}", settings["rate_limit_hourly"], 3600, "已触发每小时推送次数上限"),
                (f"user_daily:{uid}", settings["rate_limit_daily"], 86400, "已触发每日推送次数上限"),
            ]
            if client_ip:
                checks.insert(0, (f"ip_api:{client_ip}", ip_limit, 60, "来源 IP 请求频率过高"))
            includes_email = any(t["kind"] == "personal" and t["channel"] == "email" for t in runnable)
            if includes_email:
                checks.append(
                    (f"user_email_daily:{uid}", settings["rate_limit_email_daily"], 86400, "已触发每日邮件发送上限")
                )

            if total_images:
                # Reject already exhausted accounts before fetching; charge atomically only after storage succeeds.
                for bucket, limit, window, reason in checks:
                    allowed, retry = self.limiter.check_and_record(bucket, limit, window, record=False)
                    if not allowed:
                        return 429, {"ok": False, "error": reason, "retry_after": retry}, {"Retry-After": str(retry)}
                candidate = MediaLease(sum(map(len, uploaded_images)) + len(clean_urls) * MAX_IMAGE_BYTES)
                if not candidate.acquire():
                    return 503, {"ok": False, "error": "带图通知发送繁忙，请稍后重试。"}, {"Retry-After": "2"}
                lease = candidate
                if not self.upload_slots.acquire(timeout=self.upload_slot_timeout):
                    return 503, {"ok": False, "error": "图片处理繁忙，请稍后重试。"}, {"Retry-After": "2"}
                try:
                    blobs = list(uploaded_images)
                    fetch_until = min(deadline, time.monotonic() + IMAGE_FETCH_TOTAL_SECONDS)
                    for url in clean_urls:
                        remaining = min(FETCH_TIMEOUT_SECONDS, fetch_until - time.monotonic())
                        if remaining <= 0.05:
                            raise MediaError("拉取图片总时间已到。")
                        fetched = (self._image_fetcher(url) if self._image_fetcher else
                                   fetch_image_url(url, timeout=remaining))
                        if time.monotonic() >= fetch_until:
                            raise MediaError("拉取图片总时间已到。")
                        blobs.append(fetched[0])
                        del fetched
                    for blob in blobs:
                        detect_image_type(blob)
                    with self.media.reserve_images(uid, blobs) as tokens:
                        for idx, blob in enumerate(blobs):
                            saved = self.media.save_message_image(uid, blob, settings["media_ttl_hours"], token=tokens[idx])
                            saved["description"] = clean_descs[idx] if idx < len(clean_descs) else ""
                            saved_media.append(saved)
                    del blob, blobs
                    uploaded_images.clear()
                finally:
                    self.upload_slots.release()

            with self._inflight_sends_cond:
                if self._shutting_down:
                    return stopping
                self._inflight_sends += 1
                counted = True

            allowed, retry_after, reason = self.limiter.check_and_consume_multi(checks)
            if not allowed:
                return (
                    429,
                    {
                        "ok": False,
                        "error": f"{reason}，请在 {retry_after} 秒后重试。",
                        "retry_after": retry_after,
                    },
                    {"Retry-After": str(retry_after)},
                )

            # Step 5: Persist durable `sending` state BEFORE calling any external provider
            # Once entered_sending=True, never delete the message or idempotency slot on failure/crash!
            planned_deliveries = [(str(t["channel"]), str(t["label"])) for t in runnable]
            self.db.mark_message_sending(
                msg_id,
                preview_title,
                preview_body,
                [m["token"] for m in saved_media],
                planned_deliveries,
            )
            entered_sending = True

            # Step 6: Concurrent fan-out with per-channel timeout isolation
            late_futures: List = []
            overall_status, deliveries = self.dispatcher.fanout(
                uid, runnable, pre_failed, clean_title, effective_content, saved_media,
                deadline=deadline, lease=lease, late_futures=late_futures,
            )
            # Leave time for reading and returning the receipt within the 24 s request budget.
            wait_ms = 0 if self._shutting_down else max(0, min(1000, int((deadline - time.monotonic() - 0.15) * 1000)))
            try:
                self.db.finalize_message(msg_id, overall_status, deliveries, busy_timeout_ms=wait_ms)
            except sqlite3.OperationalError as exc:
                if not self._write_busy(exc):
                    raise
                self._receipt_writer.submit(self._save_deferred, msg_id,
                    lambda: self.db.finalize_message(msg_id, overall_status, deliveries, busy_timeout_ms=1000), finish)
                deferred = True
            # Queue late IDs after the primary write on the same FIFO, never from a closing writer.
            self.dispatcher.retain_late_receipts(msg_id, late_futures, self._queue_late)
            if deferred:
                return 202, {"ok": True, "status": "in_progress", "deduplicated": False,
                             "message_id": msg_id, "seq": _seq, "idempotency_key": clean_idem,
                             "message": "消息已提交通道处理，正在写入回执，请保留原幂等键稍后查询，勿换键重发。"}, {}

            receipt = self.db.get_message_receipt(msg_id, uid)
            assert receipt is not None
            return (
                200,
                {
                    "ok": overall_status in ("sent", "partial"),
                    "deduplicated": False,
                    **receipt,
                },
                {},
            )
        except TargetNotFoundError as exc:
            return exc.status_code, {"ok": False, "error": exc.message}, {}
        except MediaError as exc:
            return exc.status_code, {"ok": False, "error": exc.message}, {}
        finally:
            try:
                if lease:
                    lease.release()
                if not entered_sending:
                    for m in saved_media:
                        try:
                            self.media.destroy_user_media(m["token"], uid)
                        except Exception:
                            pass
                    self.db.delete_pending_message(msg_id)
            finally:
                if not deferred:
                    finish()
                if counted:
                    with self._inflight_sends_cond:
                        self._inflight_sends -= 1
                        self._inflight_sends_cond.notify_all()

    # ------------------------------------------------------------------
    # Admin & User View Builders
    # ------------------------------------------------------------------

    def get_user_bindings_view(self, user_id: int) -> List[Dict[str, Any]]:
        bindings = self.db.list_user_bindings(user_id)
        meta_desc = {
            "wecom": ("微信", "经站长企业微信插件，直接在普通微信聊天窗收文字和原图。"),
            "dingtalk": ("钉钉", "扫一次码加入团队，机器人直接私聊推文字和原图。"),
            "feishu": ("飞书", "扫一次码或点授权链接同意，机器人单聊发原生大图卡片。"),
            "email": ("邮件", "填邮箱后点 1 次确认链接，正文直接内嵌原图不依赖外链。"),
        }
        provider_map = {"wecom": "wecom", "dingtalk": "dingtalk", "feishu": "feishu", "email": "smtp"}
        cards: List[Dict[str, Any]] = []
        for ch in VALID_PERSONAL_CHANNELS:
            prov_name = provider_map[ch]
            prov_cfg = self.db.get_provider_config(prov_name)
            provider_ready = self.db.is_provider_ready(prov_name)
            b = bindings.get(ch)
            name, desc = meta_desc[ch]
            cards.append(
                {
                    "channel": ch,
                    "name": name,
                    "desc": desc,
                    "provider_ready": provider_ready,
                    **(self.dispatcher.dingtalk.readiness() if ch == "dingtalk" else
                       {"bind_ready": provider_ready, "send_ready": provider_ready}),
                    "has_qr": bool(prov_cfg["public_meta"].get("has_qr")),
                    "bound": b is not None,
                    "status": b["status"] if b else "unbound",
                    "is_default": bool(b["is_default"]) if b else False,
                    "target_label": b["target_label"] if b else "",
                    "last_error": b["last_error"] if b else "",
                    "bound_at": b["bound_at"] if b else "",
                }
            )
        return cards

    def get_admin_overview(self) -> Dict[str, Any]:
        settings = self.db.get_all_settings()
        base_url = settings["base_url"]
        providers: Dict[str, Any] = {}
        for p in VALID_PROVIDERS:
            raw = self.db.get_provider_config(p)
            cfg = raw["config"]
            meta = dict(raw["public_meta"])
            # Build strictly non-sensitive display dict (NEVER return plaintext secrets!)
            safe_fields: Dict[str, Any] = {}
            if p == "wecom":
                safe_fields = {
                    "corp_id": str(cfg.get("corp_id", "")),
                    "agent_id": str(cfg.get("agent_id", "")),
                    "has_corp_secret": bool(cfg.get("corp_secret")),
                    "has_callback_token": bool(cfg.get("callback_token")),
                    "has_encoding_aes_key": bool(cfg.get("encoding_aes_key")),
                }
            elif p == "dingtalk":
                safe_fields = {
                    "client_id": str(cfg.get("client_id", "")),
                    "robot_code": str(cfg.get("robot_code", "")),
                    "has_client_secret": bool(cfg.get("client_secret")),
                    "stream": self.dispatcher.dingtalk.get_stream_status(),
                }
            elif p == "feishu":
                safe_fields = {
                    "app_id": str(cfg.get("app_id", "")),
                    "has_app_secret": bool(cfg.get("app_secret")),
                    "has_verification_token": bool(cfg.get("verification_token")),
                    "has_encrypt_key": bool(cfg.get("encrypt_key")),
                }
            elif p == "smtp":
                safe_fields = {
                    "host": str(cfg.get("host", "")),
                    "port": int(cfg.get("port", 465) or 465),
                    "mode": str(cfg.get("mode", "ssl") or "ssl"),
                    "username": str(cfg.get("username", "")),
                    "from_email": str(cfg.get("from_email", "")),
                    "from_name": str(cfg.get("from_name", "Notify Hub 提醒")),
                    "tls_servername": str(cfg.get("tls_servername", "")),
                    "reject_unauthorized": bool(cfg.get("reject_unauthorized", True)),
                    "has_password": bool(cfg.get("password")),
                }
            providers[p] = {
                "provider": p,
                "enabled": raw["enabled"],
                "ready": self.db.is_provider_ready(p),
                "has_qr": bool(meta.get("has_qr")),
                "fields": safe_fields,
                "updated_at": raw["updated_at"],
            }

        usage = self.db.get_media_usage_stats()
        capacity = {k: settings[k] for k in ("media_max_total_bytes", "media_max_user_bytes", "media_min_free_disk_bytes")}
        capacity.update(media_total_bytes=usage["total_bytes"], disk_free_bytes=shutil.disk_usage(self.db.media_dir).free)
        return {
            **capacity,
            "egress_ip": settings["egress_ip"],
            "base_url": base_url,
            "callbacks": {
                "wecom": f"{base_url}/callbacks/wecom",
                "feishu": f"{base_url}/callbacks/feishu",
                "feishu_oauth": f"{base_url}/callbacks/feishu/oauth",
            },
            "quotas": {
                "wecom_bound": self.db.count_bound_users("wecom"),
                "wecom_limit": 100,
                "feishu_bound": self.db.count_bound_users("feishu"),
                "feishu_limit": 50,
                "feishu_monthly_calls": self.db.get_monthly_quota("feishu_calls"),
                "feishu_monthly_limit": 10000,
                "media": {**usage, **capacity},
            },
            "providers": providers,
            "invites": self.auth.list_invites(),
            "settings": settings,
            "users": self.auth.list_users(),
            "crypto_backend": self.db.secret_box.backend_name,
        }


# ---------------------------------------------------------------------------
# HTTP Request Handler Factory
# ---------------------------------------------------------------------------


def make_handler_class(app: NotifyHubApp) -> type:
    class NotifyHubHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            self.request.settimeout(15.0)
            super().setup()

        def log_message(self, format: str, *args: Any) -> None:
            msg = format % args if args else format
            msg = re.sub(r"\?[^\s\"']+", "?[REDACTED]", msg)
            safe = redact_secrets(msg)
            sys.stderr.write(f"[notify-hub] {self.address_string()} - {safe}\n")

        # ---- Utilities ----

        def _client_ip(self) -> str:
            peer = self.client_address[0] if self.client_address else ""
            if peer in ("127.0.0.1", "::1"):
                real_ip = (self.headers.get("X-Real-IP") or "").strip()
                if real_ip:
                    return real_ip
                xff = (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
                if xff:
                    return xff
            return peer

        def _is_https(self) -> bool:
            peer = self.client_address[0] if self.client_address else ""
            if peer in ("127.0.0.1", "::1"):
                proto = (self.headers.get("X-Forwarded-Proto") or "").strip().lower()
                return proto == "https"
            return False

        def _get_session_cookie(self) -> Optional[str]:
            raw = self.headers.get("Cookie", "")
            if not raw:
                return None
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(raw)
            except Exception:
                return None
            morsel = jar.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else None

        def _current_session(self) -> Optional[Dict[str, Any]]:
            return app.auth.authenticate_session(self._get_session_cookie())

        def _require_auth(self, require_csrf: bool = False, require_admin: bool = False) -> Optional[Dict[str, Any]]:
            sess = self._current_session()
            if not sess:
                self._send_json(401, {"ok": False, "error": "请先登录通知站。"})
                return None
            if require_admin and sess["user"]["role"] != "admin":
                self._send_json(403, {"ok": False, "error": "仅站长管理员可执行此操作。"})
                return None
            if require_csrf:
                hdr_csrf = self.headers.get("X-CSRF-Token", "")
                if not app.auth.verify_csrf(sess, hdr_csrf):
                    self._send_json(403, {"ok": False, "error": "安全令牌校验失败，请刷新页面后重试。"})
                    return None
            return sess

        def _read_body(self) -> Optional[bytes]:
            cl_raw = self.headers.get("Content-Length")
            if cl_raw is None:
                return b""
            try:
                length = int(cl_raw)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "无效的请求体长度。"})
                return None
            if length < 0 or length > MAX_REQUEST_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "请求体积超过 18 MB 上限。"})
                return None
            if length == 0:
                return b""
            return self.rfile.read(length)

        def _read_json(self) -> Optional[Dict[str, Any]]:
            raw = self._read_body()
            if raw is None:
                return None
            if not raw.strip():
                return {}
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send_json(400, {"ok": False, "error": "请求体 JSON 格式错误。"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "error": "请求体必须为 JSON 对象。"})
                return None
            return data

        def _send_bytes(
            self,
            status: int,
            body: bytes,
            content_type: str,
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            if status >= 400:
                self.close_connection = True
            self.send_response(status)
            ordered: List[Tuple[str, str]] = [
                ("Content-Type", content_type),
                ("Content-Length", str(len(body))),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
            ]
            if status >= 400:
                ordered.append(("Connection", "close"))
            extra_keys_lower = {k.lower() for k in (extra_headers or {})}
            for k, v in ordered:
                if k.lower() in extra_keys_lower:
                    continue
                self.send_header(k, v)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            status: int,
            payload: Dict[str, Any],
            extra_headers: Optional[Dict[str, str]] = None,
        ) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            hdrs = {"Cache-Control": "no-store"}
            if extra_headers:
                hdrs.update(extra_headers)
            self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers=hdrs)

        @staticmethod
        def _normalize_host(scheme: str, netloc: str) -> str:
            h = (netloc or "").strip().lower()
            if scheme == "http" and h.endswith(":80"):
                return h[:-3]
            if scheme == "https" and h.endswith(":443"):
                return h[:-4]
            return h

        def _verify_same_origin(self) -> bool:
            origin = (self.headers.get("Origin") or "").strip()
            if not origin:
                self._send_json(403, {"ok": False, "error": "缺少同源请求来源头（Origin），已拒绝认证请求。"})
                return False
            parsed = urllib.parse.urlsplit(origin)
            origin_scheme = parsed.scheme.lower()
            if origin_scheme not in ("http", "https") or not parsed.netloc or (parsed.path not in ("", "/")) or parsed.query or parsed.fragment:
                self._send_json(403, {"ok": False, "error": "跨源认证请求已被拒绝。"})
                return False
            expected_scheme = "https" if self._is_https() else "http"
            req_host = (self.headers.get("Host") or "").strip().lower()
            if not req_host:
                self._send_json(403, {"ok": False, "error": "缺少请求主机头（Host），已拒绝认证请求。"})
                return False
            if origin_scheme != expected_scheme:
                self._send_json(403, {"ok": False, "error": "认证请求协议与来源协议不一致，已被拒绝。"})
                return False
            if self._normalize_host(origin_scheme, parsed.netloc) != self._normalize_host(expected_scheme, req_host):
                self._send_json(403, {"ok": False, "error": "跨源认证请求已被拒绝。"})
                return False
            return True

        def _dispatch_with_slot(self, fn: Callable[[], None]) -> None:
            self.send_deadline = time.monotonic() + REQUEST_BUDGET_SECONDS
            try:
                self._run_with_slot(fn)
            except InputError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
            except (ConnectionError, socket.timeout):
                self.close_connection = True
            except Exception as exc:
                self.log_message("请求处理异常（%s）", type(exc).__name__)
                self.close_connection = True
                self._send_json(500, {"ok": False, "error": "服务暂时无法处理请求，请稍后再试。"})

        def _run_with_slot(self, fn: Callable[[], None]) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path == "/api/health":
                fn()
                return
            if not app.request_slots.acquire(timeout=app.request_slot_timeout):
                self._send_json(
                    503,
                    {"ok": False, "error": "服务当前并发繁忙，请稍后重试。"},
                    extra_headers={"Retry-After": "2"},
                )
                return
            try:
                fn()
            finally:
                app.request_slots.release()

        def _send_html(self, status: int, html_text: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
            hdrs = {
                "Referrer-Policy": "same-origin",
                "Content-Security-Policy": STRICT_HTML_CSP,
            }
            if extra_headers:
                hdrs.update(extra_headers)
            self._send_bytes(status, html_text.encode("utf-8"), "text/html; charset=utf-8", extra_headers=hdrs)

        def _send_idem_error(self, msg: str, *, serverchan: bool) -> None:
            if serverchan:
                self._send_json(400, {"code": 400, "message": msg, "data": {}})
            else:
                self._send_json(400, {"ok": False, "error": msg})

        def _validate_idem_value(self, raw_val: str, *, serverchan: bool) -> Optional[str]:
            if not raw_val:
                return ""
            if len(raw_val) > 128 or any(ord(c) < 0x21 or ord(c) == 0x7F for c in raw_val):
                self._send_idem_error(
                    "幂等键（Idempotency-Key）长度不能超过 128 个字符，且不能包含空白或控制字符。",
                    serverchan=serverchan,
                )
                return None
            return raw_val

        def _resolve_idempotency_key(self, body_or_query_key: str, *, serverchan: bool = False) -> Optional[str]:
            raw_hdr = self.headers.get("Idempotency-Key")
            hdr_key = self._validate_idem_value(raw_hdr if raw_hdr is not None else "", serverchan=serverchan)
            if hdr_key is None:
                return None
            val_key = self._validate_idem_value(body_or_query_key if body_or_query_key is not None else "", serverchan=serverchan)
            if val_key is None:
                return None
            if hdr_key and val_key and hdr_key != val_key:
                self._send_idem_error("请求头 Idempotency-Key 与请求参数 idempotency_key 不一致。", serverchan=serverchan)
                return None
            return hdr_key or val_key

        @staticmethod
        def _targets(params, query):
            result = {}
            for field in ("channels", "groups"):
                value = next((source[k] for source in (params, query) for k in (field, field[:-1])
                              if source.get(k) is not None), None)
                result[field + "_provided"] = value is not None
                result[field] = _split_list_param(value) if value is not None else None
            return result

        def _parse_send_payload(
            self, query_params: Dict[str, List[str]], *, serverchan: bool = False
        ) -> Optional[Dict[str, Any]]:
            ctype = (self.headers.get("Content-Type") or "").lower()
            title = ""
            content = ""
            target_params: Dict[str, Any]
            image_urls: List[str] = []
            image_descriptions: List[str] = []
            uploaded_images: List[bytes] = []
            idempotency_key = ""

            if ctype.startswith("multipart/form-data"):
                # Acquire upload concurrency slot BEFORE reading large multipart body into RAM (P2-3)
                if not app.upload_slots.acquire(timeout=app.upload_slot_timeout):
                    self._send_json(
                        503,
                        {"ok": False, "error": "图片上传解析并发繁忙，请稍后重试。"},
                        extra_headers={"Retry-After": "2"},
                    )
                    return None
                try:
                    raw = self._read_body()
                    if raw is None:
                        return None
                    try:
                        fields, files = parse_multipart_formdata(self.headers.get("Content-Type", ""), raw)
                    except ValueError as exc:
                        self._send_json(400, {"ok": False, "error": str(exc)})
                        return None
                finally:
                    app.upload_slots.release()
                title = (fields.get("title") or fields.get("text") or [""])[0]
                content = (fields.get("content") or fields.get("desp") or [""])[0]
                target_params = fields
                image_urls = _split_list_param(fields.get("image_urls") or fields.get("image_url"))
                image_descriptions = _parse_descriptions_param(
                    fields.get("image_descriptions")
                    or fields.get("image_descriptions[]")
                    or fields.get("captions")
                    or fields.get("captions[]")
                )
                idempotency_key = (fields.get("idempotency_key") or [""])[0]
                for fname, _filename, _ct, fbytes in files:
                    if fname in ("images", "image", "file", "images[]"):
                        uploaded_images.append(fbytes)
            else:
                raw = self._read_body()
                if raw is None:
                    return None
                if ctype.startswith("application/json"):
                    if raw.strip():
                        try:
                            data = json.loads(raw.decode("utf-8"))
                        except Exception:
                            self._send_json(400, {"ok": False, "error": "JSON 格式错误。"})
                            return None
                        if not isinstance(data, dict):
                            self._send_json(400, {"ok": False, "error": "请求体必须为 JSON 对象。"})
                            return None
                    else:
                        data = {}
                    title = str(data.get("title") or data.get("text") or "")
                    content = str(data.get("content") or data.get("desp") or "")
                    target_params = data
                    image_urls = _split_list_param(data.get("image_urls") if "image_urls" in data else data.get("image_url"))
                    image_descriptions = _parse_descriptions_param(
                        data.get("image_descriptions") if "image_descriptions" in data else data.get("captions")
                    )
                    raw_idem_json = data.get("idempotency_key")
                    if raw_idem_json is not None and not isinstance(raw_idem_json, str):
                        self._send_idem_error("幂等键（idempotency_key）必须为字符串。", serverchan=serverchan)
                        return None
                    idempotency_key = raw_idem_json or ""
                else:
                    # Form-urlencoded or query string fallback (ServerChan compatibility)
                    form = urllib.parse.parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=True) if raw else {}
                    merged = dict(query_params)
                    merged.update(form)
                    title = (merged.get("title") or merged.get("text") or [""])[0]
                    content = (merged.get("content") or merged.get("desp") or [""])[0]
                    target_params = merged
                    image_urls = _split_list_param(merged.get("image_urls") or merged.get("image_url"))
                    image_descriptions = _parse_descriptions_param(
                        merged.get("image_descriptions") or merged.get("captions")
                    )
                    idempotency_key = (merged.get("idempotency_key") or [""])[0]

            # Allow query fallback for idempotency_key if not in body
            if not idempotency_key and query_params.get("idempotency_key"):
                idempotency_key = query_params["idempotency_key"][0]

            resolved_idem = self._resolve_idempotency_key(idempotency_key, serverchan=serverchan)
            if resolved_idem is None:
                return None

            return {
                "title": title,
                "content": content,
                **self._targets(target_params, query_params),
                "image_urls": image_urls,
                "image_descriptions": image_descriptions,
                "uploaded_images": uploaded_images,
                "idempotency_key": resolved_idem,
            }

        def _handle_serverchan(self, send_key: str, query_params: Dict[str, List[str]], is_get: bool) -> None:
            user = app.auth.authenticate_send_key(send_key)
            if not user:
                self._send_json(401, {"code": 401, "message": "推送密钥无效或账号已停用。"})
                return
            if is_get:
                raw_q_idem = (query_params.get("idempotency_key") or [""])[0]
                resolved_idem = self._resolve_idempotency_key(raw_q_idem, serverchan=True)
                if resolved_idem is None:
                    return
                parsed = {
                    "title": (query_params.get("title") or query_params.get("text") or [""])[0],
                    "content": (query_params.get("content") or query_params.get("desp") or [""])[0],
                    **self._targets(query_params, {}),
                    "image_urls": _split_list_param(query_params.get("image_urls") or query_params.get("image_url")),
                    "image_descriptions": _parse_descriptions_param(
                        query_params.get("image_descriptions") or query_params.get("captions")
                    ),
                    "uploaded_images": [],
                    "idempotency_key": resolved_idem,
                }
            else:
                parsed = self._parse_send_payload(query_params, serverchan=True)
                if parsed is None:
                    return

            status, res, hdrs = app.execute_send(
                deadline=self.send_deadline,
                user=user,
                source="serverchan",
                title=parsed["title"],
                content=parsed["content"],
                requested_channels=parsed["channels"],
                requested_groups=parsed["groups"],
                uploaded_images=parsed["uploaded_images"],
                image_urls=parsed["image_urls"],
                idempotency_key=parsed["idempotency_key"],
                client_ip=self._client_ip(),
                image_descriptions=parsed.get("image_descriptions"),
            )
            if status == 202:
                self._send_json(200, {"code": 202,
                    "message": ("相同幂等键的请求仍在处理中，请保留原幂等键稍后复查，勿换键重发"
                                if res["deduplicated"] else res["message"]),
                    "data": {"pushid": str(res["seq"]), "message_id": res["message_id"],
                             "status": "in_progress", "deduplicated": res["deduplicated"],
                             "idempotency_key": res["idempotency_key"]}})
                return
            if status != 200:
                self._send_json(
                    status,
                    {"code": status, "message": res.get("error", "推送失败"), "data": {}},
                    extra_headers=hdrs,
                )
                return
            msg_status = str(res.get("status", ""))
            ok = msg_status in ("sent", "partial")
            err_code = 504 if msg_status == "unconfirmed" else 500
            err_msg = "平台未返回明确确认，接收情况待核实" if msg_status == "unconfirmed" else "全部通道推送失败"
            self._send_json(
                200,
                {
                    "code": 0 if ok else err_code,
                    "message": "success" if ok else err_msg,
                    "data": {
                        "pushid": str(res.get("seq", "")),
                        "message_id": res.get("message_id", ""),
                        "status": msg_status,
                        "deduplicated": bool(res.get("deduplicated", False)),
                        "media": res.get("media", []),
                        "deliveries": res.get("deliveries", []),
                    },
                },
                extra_headers=hdrs,
            )

        # ---- HTTP Verbs ----

        def do_GET(self) -> None:
            self._dispatch_with_slot(self._do_GET_inner)

        def _do_GET_inner(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            q_multi = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            q_single = {k: v[0] for k, v in q_multi.items() if v}

            # 1. Static SPA & Assets
            if path == "/" or path == "/index.html":
                html_path = STATIC_DIR / "index.html"
                if not html_path.is_file():
                    self._send_json(404, {"ok": False, "error": "前端页面缺失。"})
                    return
                self._send_html(200, html_path.read_text(encoding="utf-8"))
                return

            if path.startswith("/static/"):
                rel = path[len("/static/") :]
                if not rel or "/" in rel or "\\" in rel or ".." in rel:
                    self._send_json(404, {"ok": False, "error": "资源不存在。"})
                    return
                target = (STATIC_DIR / rel).resolve()
                if target.parent != STATIC_DIR.resolve() or not target.is_file():
                    self._send_json(404, {"ok": False, "error": "资源不存在。"})
                    return
                ctype = STATIC_CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
                self._send_bytes(200, target.read_bytes(), ctype, extra_headers={"Cache-Control": "public, max-age=300"})
                return

            # 2. Health check
            if path == "/api/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "status": "ok",
                        "version": "1.0.0",
                        "dingtalk_stream": app.dispatcher.dingtalk.get_stream_status(),
                    },
                )
                return

            # 3. Temporary Media Hosting /m/<token> (AC-7 strict security headers)
            m_media = MEDIA_PATH_RE.fullmatch(path)
            if m_media:
                found = app.media.read_live_media(m_media.group(1))
                if not found:
                    self._send_bytes(
                        404,
                        b"Not Found",
                        "text/plain; charset=utf-8",
                        extra_headers={
                            "Content-Security-Policy": "default-src 'none'",
                            "Referrer-Policy": "no-referrer",
                        },
                    )
                    return
                data, mime, _exp = found
                self._send_bytes(
                    200,
                    data,
                    mime,
                    extra_headers={
                        "Content-Security-Policy": "default-src 'none'",
                        "Referrer-Policy": "no-referrer",
                        "Cache-Control": "no-store",
                    },
                )
                return

            # 4. ServerChan GET /<sendkey>.send
            m_sc = SERVERCHAN_PATH_RE.fullmatch(path)
            if m_sc:
                self._handle_serverchan(m_sc.group(1), q_multi, is_get=True)
                return

            # 5. Provider Callbacks (GET)
            if path == "/callbacks/wecom":
                st, ctype, text = app.dispatcher.wecom.handle_get_callback(q_single)
                self._send_bytes(st, text.encode("utf-8"), ctype)
                return

            if path == "/callbacks/feishu/oauth":
                sess = self._current_session()
                ok, msg = app.dispatcher.feishu.handle_oauth_callback(
                    q_single.get("code", ""), q_single.get("state", ""), sess
                )
                self._send_html(200 if ok else 403, _render_result_html(ok, "飞书授权绑定", msg))
                return

            if path in ("/bind/email/confirm", "/api/email/confirm"):
                cip = self._client_ip() or "unknown"
                fail_bucket = f"ip_email_confirm_fail:{cip}"
                allowed, retry_after = app.limiter.check_and_record(fail_bucket, 20, 600, record=False)
                if not allowed:
                    self._send_html(
                        429,
                        _render_result_html(False, "邮件接收同意确认", f"验证尝试过于频繁，请在 {retry_after} 秒后再试。"),
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return
                ok, msg = app.dispatcher.email.confirm_consent_token(q_single.get("token", ""))
                if not ok:
                    ok_rec, retry_rec = app.limiter.check_and_record(fail_bucket, 20, 600, record=True)
                    if not ok_rec:
                        self._send_html(
                            429,
                            _render_result_html(False, "邮件接收同意确认", f"验证尝试过于频繁，请在 {retry_rec} 秒后再试。"),
                            extra_headers={"Retry-After": str(retry_rec)},
                        )
                        return
                self._send_html(200 if ok else 400, _render_result_html(ok, "邮件接收同意确认", msg))
                return

            # 6. Auth Status
            if path == "/api/auth/status":
                sess = self._current_session()
                settings = app.db.get_all_settings()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "needs_setup": not app.auth.is_setup_completed(),
                        "setup_token_required": app.auth.setup_token_required(),
                        "authenticated": sess is not None,
                        "user": sess["user"] if sess else None,
                        "csrf_token": sess["csrf_token"] if sess else None,
                        "base_url": settings["base_url"],
                        "egress_ip": settings["egress_ip"],
                    },
                )
                return

            # 7. Authenticated User UI GET endpoints
            if path in ("/api/ui/me", "/api/ui/bootstrap"):
                sess = self._require_auth()
                if not sess:
                    return
                uid = int(sess["user"]["id"])
                settings = app.db.get_all_settings()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "user": sess["user"],
                        **({"bindings": app.get_user_bindings_view(uid),
                            "groups": app.db.list_user_groups(uid, include_secrets=False)}
                           if path == "/api/ui/bootstrap" else {}),
                        "base_url": settings["base_url"],
                        "egress_ip": settings["egress_ip"],
                        "usage": {
                            "hourly": app.limiter.get_usage(f"user_hourly:{uid}", 3600),
                            "hourly_limit": settings["rate_limit_hourly"],
                            "daily": app.limiter.get_usage(f"user_daily:{uid}", 86400),
                            "daily_limit": settings["rate_limit_daily"],
                            "email_daily": app.limiter.get_usage(f"user_email_daily:{uid}", 86400),
                            "email_daily_limit": settings["rate_limit_email_daily"],
                        },
                    },
                )
                return

            if path == "/api/ui/send-key":
                sess = self._require_auth()
                if not sess:
                    return
                key = app.auth.reveal_send_key(int(sess["user"]["id"]))
                self._send_json(200, {"ok": True, "send_key": key})
                return

            if path == "/api/ui/bindings":
                sess = self._require_auth()
                if not sess:
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "bindings": app.get_user_bindings_view(int(sess["user"]["id"])),
                    },
                )
                return

            m_poll = UI_BINDING_POLL_RE.fullmatch(path)
            if m_poll:
                sess = self._require_auth()
                if not sess:
                    return
                chal = app.db.get_challenge_for_user(int(m_poll.group(2)), int(sess["user"]["id"]))
                if not chal or chal["channel"] != m_poll.group(1):
                    self._send_json(404, {"ok": False, "error": "绑定任务不存在。"})
                    return
                self._send_json(200, {"ok": True, "challenge": chal})
                return

            m_qr = UI_PROVIDER_QR_RE.fullmatch(path)
            if m_qr:
                sess = self._require_auth()
                if not sess:
                    return
                qr = app.media.read_provider_qr(m_qr.group(1))
                if not qr:
                    self._send_json(404, {"ok": False, "error": "站长尚未上传该渠道邀请二维码。"})
                    return
                data, mime = qr
                self._send_bytes(
                    200,
                    data,
                    mime,
                    extra_headers={
                        "Content-Security-Policy": "default-src 'none'",
                        "Cache-Control": "private, max-age=60",
                    },
                )
                return

            if path == "/api/ui/groups":
                sess = self._require_auth()
                if not sess:
                    return
                groups = app.db.list_user_groups(int(sess["user"]["id"]), include_secrets=False)
                self._send_json(200, {"ok": True, "groups": groups})
                return

            if path == "/api/ui/messages":
                sess = self._require_auth()
                if not sess:
                    return
                ch_f = q_single.get("channel", "").strip()
                st_f = q_single.get("status", "").strip()
                limit = bounded_int(q_single.get("limit", "50"), "历史条数", 1, 100)
                msgs = app.db.list_user_messages(
                    int(sess["user"]["id"]),
                    channel_filter=ch_f,
                    status_filter=st_f,
                    limit=limit,
                )
                self._send_json(200, {"ok": True, "messages": msgs})
                return

            # 8. Admin GET endpoints
            if path == "/api/admin/overview":
                sess = self._require_auth(require_admin=True)
                if not sess:
                    return
                self._send_json(200, {"ok": True, **app.get_admin_overview()})
                return

            if path == "/api/admin/invites":
                sess = self._require_auth(require_admin=True)
                if not sess:
                    return
                self._send_json(200, {"ok": True, "invites": app.auth.list_invites()})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在。"})

        def do_POST(self) -> None:
            self._dispatch_with_slot(self._do_POST_inner)

        def _do_POST_inner(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            q_multi = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            q_single = {k: v[0] for k, v in q_multi.items() if v}

            # 1. Public Push API: POST /api/v1/send
            if path == "/api/v1/send":
                auth_hdr = (self.headers.get("Authorization") or "").strip()
                send_key = ""
                if auth_hdr.lower().startswith("bearer "):
                    send_key = auth_hdr[7:].strip()
                elif self.headers.get("X-Send-Key"):
                    send_key = self.headers.get("X-Send-Key", "").strip()
                user = app.auth.authenticate_send_key(send_key)
                if not user:
                    self._send_json(401, {"ok": False, "error": "推送密钥无效或账号已停用。"})
                    return
                data = self._parse_send_payload(q_multi)
                if data is None:
                    return
                st, res, hdrs = app.execute_send(
                    deadline=self.send_deadline,
                    user=user,
                    source="api_v1",
                    title=data["title"],
                    content=data["content"],
                    requested_channels=data["channels"],
                    requested_groups=data["groups"],
                    uploaded_images=data["uploaded_images"],
                    image_urls=data["image_urls"],
                    idempotency_key=data["idempotency_key"],
                    client_ip=self._client_ip(),
                    image_descriptions=data.get("image_descriptions"),
                )
                self._send_json(st, res, extra_headers=hdrs)
                return

            # 2. ServerChan POST /<sendkey>.send
            m_sc = SERVERCHAN_PATH_RE.fullmatch(path)
            if m_sc:
                self._handle_serverchan(m_sc.group(1), q_multi, is_get=False)
                return

            # 3. Provider Callbacks (POST)
            if path == "/callbacks/wecom":
                raw = self._read_body()
                if raw is None:
                    return
                st, ctype, text = app.dispatcher.wecom.handle_post_callback(q_single, raw.decode("utf-8", errors="replace"))
                self._send_bytes(st, text.encode("utf-8"), ctype)
                return

            if path == "/callbacks/feishu":
                body_dict = self._read_json()
                if body_dict is None:
                    return
                st, res = app.dispatcher.feishu.handle_event_callback(body_dict)
                self._send_json(st, res)
                return

            # 4. Auth Endpoints (strict same-origin Origin + scheme + host check)
            if path == "/api/auth/setup":
                if not self._verify_same_origin():
                    return
                body = self._read_json()
                if body is None:
                    return
                raw_user = body.get("username", "")
                raw_pass = body.get("password", "")
                raw_tok = body.get("setup_token", "")
                if raw_tok is None:
                    raw_tok = ""
                if not isinstance(raw_user, str) or not isinstance(raw_pass, str) or not isinstance(raw_tok, str):
                    self._send_json(400, {"ok": False, "error": "认证请求参数类型无效，必须为字符串。"})
                    return
                try:
                    user, tok, csrf = app.auth.setup_admin(
                        raw_user,
                        raw_pass,
                        setup_token=raw_tok,
                        client_ip=self._client_ip(),
                    )
                except AuthError as exc:
                    hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after else {}
                    self._send_json(exc.status_code, {"ok": False, "error": exc.message}, extra_headers=hdrs)
                    return
                cookie = build_session_cookie(tok, secure=self._is_https())
                self._send_json(
                    200,
                    {"ok": True, "user": user, "csrf_token": csrf},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/auth/login":
                if not self._verify_same_origin():
                    return
                body = self._read_json()
                if body is None:
                    return
                raw_user = body.get("username", "")
                raw_pass = body.get("password", "")
                if not isinstance(raw_user, str) or not isinstance(raw_pass, str):
                    self._send_json(400, {"ok": False, "error": "认证请求参数类型无效，必须为字符串。"})
                    return
                try:
                    user, tok, csrf = app.auth.login(
                        raw_user,
                        raw_pass,
                        client_ip=self._client_ip(),
                    )
                except AuthError as exc:
                    hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after else {}
                    self._send_json(exc.status_code, {"ok": False, "error": exc.message}, extra_headers=hdrs)
                    return
                cookie = build_session_cookie(tok, secure=self._is_https())
                self._send_json(
                    200,
                    {"ok": True, "user": user, "csrf_token": csrf},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/auth/register":
                if not self._verify_same_origin():
                    return
                body = self._read_json()
                if body is None:
                    return
                raw_user = body.get("username", "")
                raw_pass = body.get("password", "")
                raw_inv = body.get("invite_code", "")
                if not isinstance(raw_user, str) or not isinstance(raw_pass, str) or not isinstance(raw_inv, str):
                    self._send_json(400, {"ok": False, "error": "认证请求参数类型无效，必须为字符串。"})
                    return
                try:
                    user, tok, csrf = app.auth.register_with_invite(
                        raw_user,
                        raw_pass,
                        raw_inv,
                        client_ip=self._client_ip(),
                    )
                except AuthError as exc:
                    hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after else {}
                    self._send_json(exc.status_code, {"ok": False, "error": exc.message}, extra_headers=hdrs)
                    return
                cookie = build_session_cookie(tok, secure=self._is_https())
                self._send_json(
                    200,
                    {"ok": True, "user": user, "csrf_token": csrf},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/auth/logout":
                if not self._verify_same_origin():
                    return
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                app.auth.logout(self._get_session_cookie())
                cookie = build_session_cookie("", secure=self._is_https(), clear=True)
                self._send_json(200, {"ok": True}, extra_headers={"Set-Cookie": cookie})
                return

            # 5. Authenticated User UI POST endpoints (all require CSRF!)
            if path == "/api/ui/send-key/reset":
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                rotated = app.auth.reset_send_key(int(sess["user"]["id"]))
                self._send_json(200, {"ok": True, **rotated})
                return

            m_ch = UI_BINDING_CHALLENGE_RE.fullmatch(path)
            if m_ch:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                channel = m_ch.group(1)
                uid = int(sess["user"]["id"])
                if channel == "email":
                    body = self._read_json()
                    if body is None:
                        return
                    try:
                        res = app.dispatcher.email.create_consent_challenge(
                            uid, sess["user"]["username"], str(body.get("email", ""))
                        )
                    except EmailError as exc:
                        hdrs = {"Retry-After": str(exc.retry_after)} if exc.retry_after else {}
                        self._send_json(exc.status_code, {"ok": False, "error": exc.message}, extra_headers=hdrs)
                        return
                    self._send_json(200, {"ok": True, "challenge": res})
                    return
                if channel == "dingtalk":
                    ready = app.dispatcher.dingtalk.readiness()
                    if not ready["bind_ready"]:
                        self._send_json(503, {"ok": False, "error": ready["bind_reason"]})
                        return
                if not app.db.is_provider_ready(channel):
                    self._send_json(400, {"ok": False, "error": "站长尚未配置并启用该平台底座，请先联系站长配置。"})
                    return
                chal = app.db.create_code_challenge(uid, channel, ttl_seconds=600)
                prov = app.db.get_provider_config(channel)
                extra: Dict[str, Any] = {"has_qr": bool(prov["public_meta"].get("has_qr"))}
                if channel == "feishu":
                    extra["oauth_url"] = app.dispatcher.feishu.build_oauth_authorize_url(uid, sess["token_hash"]) or ""
                self._send_json(200, {"ok": True, "challenge": chal, **extra})
                return

            if path == "/api/ui/groups":
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                body = self._read_json()
                if body is None:
                    return
                uid = int(sess["user"]["id"])
                try:
                    platform = validate_group_platform(str(body.get("platform", "")))
                    slug = validate_group_slug(str(body.get("slug", "")))
                    name = str(body.get("name", "")).strip()[:60]
                    if not name:
                        raise GroupValidationError("请输入群组中文显示名称。", 400)
                    webhook_url = validate_group_webhook_url(platform, str(body.get("webhook_url", "")))
                    secret = str(body.get("secret", "") or "").strip()
                    is_default = bool(body.get("is_default", False))
                    masked = mask_group_webhook_url(platform, webhook_url)
                    grp = app.db.create_user_group(
                        user_id=uid,
                        slug=slug,
                        name=name,
                        platform=platform,
                        webhook_url=webhook_url,
                        secret=secret,
                        url_masked=masked,
                        is_default=is_default,
                    )
                except GroupValidationError as exc:
                    self._send_json(exc.status_code, {"ok": False, "error": exc.message})
                    return
                except sqlite3.IntegrityError:
                    self._send_json(409, {"ok": False, "error": "该群英文标识（slug）已存在，请换一个标识。"})
                    return
                self._send_json(200, {"ok": True, "group": grp})
                return

            m_gt = UI_GROUP_TEST_RE.fullmatch(path)
            if m_gt:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                uid = int(sess["user"]["id"])
                gid = int(m_gt.group(1))
                grp = app.db.get_user_group(uid, gid, include_secrets=False)
                if not grp:
                    self._send_json(404, {"ok": False, "error": "群组不存在或无权操作。"})
                    return
                st, res, hdrs = app.execute_send(
                    deadline=self.send_deadline,
                    user=sess["user"],
                    source="group_test",
                    title=f"群组连通测试 · {grp['name']}",
                    content=f"这是一条发往「{grp['name']}」（group:{grp['slug']}）的测试通知，说明群机器人已正常接入 Notify Hub。",
                    requested_channels=[],
                    requested_groups=[grp["slug"]],
                    uploaded_images=[],
                    image_urls=[],
                    idempotency_key="",
                    client_ip=self._client_ip(),
                )
                self._send_json(st, res, extra_headers=hdrs)
                return

            if path == "/api/ui/test-send":
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                data = self._parse_send_payload(q_multi)
                if data is None:
                    return
                st, res, hdrs = app.execute_send(
                    deadline=self.send_deadline,
                    user=sess["user"],
                    source="web_test",
                    title=data["title"],
                    content=data["content"],
                    requested_channels=data["channels"],
                    requested_groups=data["groups"],
                    uploaded_images=data["uploaded_images"],
                    image_urls=data["image_urls"],
                    idempotency_key=data["idempotency_key"],
                    client_ip=self._client_ip(),
                    image_descriptions=data.get("image_descriptions"),
                )
                self._send_json(st, res, extra_headers=hdrs)
                return

            # 6. Admin POST endpoints (all require admin + CSRF!)
            m_pqr = ADMIN_PROVIDER_QR_RE.fullmatch(path)
            if m_pqr:
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                provider = m_pqr.group(1)
                ctype = (self.headers.get("Content-Type") or "").lower()
                if not app.upload_slots.acquire(timeout=app.upload_slot_timeout):
                    self._send_json(
                        503,
                        {"ok": False, "error": "图片上传并发繁忙，请稍后重试。"},
                        extra_headers={"Retry-After": "2"},
                    )
                    return
                try:
                    raw = self._read_body()
                    if raw is None:
                        return
                    img_bytes = b""
                    if ctype.startswith("multipart/form-data"):
                        try:
                            _fields, files = parse_multipart_formdata(self.headers.get("Content-Type", ""), raw)
                        except ValueError as exc:
                            self._send_json(400, {"ok": False, "error": str(exc)})
                            return
                        if files:
                            img_bytes = files[0][3]
                    else:
                        img_bytes = raw
                    try:
                        info = app.media.save_provider_qr(provider, int(sess["user"]["id"]), img_bytes)
                    except MediaError as exc:
                        self._send_json(exc.status_code, {"ok": False, "error": exc.message})
                        return
                finally:
                    app.upload_slots.release()
                self._send_json(200, {"ok": True, **info})
                return

            m_ptest = ADMIN_PROVIDER_TEST_RE.fullmatch(path)
            if m_ptest:
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                provider = m_ptest.group(1)
                try:
                    res = app.dispatcher.self_test_provider(provider)
                except Exception as exc:
                    safe = redact_secrets(str(exc), extra_secrets=app.db.get_provider_secrets(provider))
                    self._send_json(400, {"ok": False, "error": safe})
                    return
                self._send_json(200, res)
                return

            if path == "/api/admin/invites":
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                body = self._read_json()
                if body is None:
                    return
                try:
                    inv = app.auth.create_invite(
                        int(sess["user"]["id"]),
                        max_uses=bounded_int(body.get("max_uses", 5), "可用次数", 1, 100),
                        expires_hours=bounded_int(body.get("expires_hours", 168), "有效小时数", 1, 8760),
                        note=str(body.get("note", "")),
                    )
                except (AuthError, ValueError) as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return
                self._send_json(200, {"ok": True, "invite": inv})
                return

            m_rev = ADMIN_INVITE_REVOKE_RE.fullmatch(path)
            if m_rev:
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                ok = app.auth.revoke_invite(m_rev.group(1))
                if not ok:
                    self._send_json(404, {"ok": False, "error": "邀请码不存在。"})
                    return
                self._send_json(200, {"ok": True})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在。"})

        def do_PUT(self) -> None:
            self._dispatch_with_slot(self._do_PUT_inner)

        def _do_PUT_inner(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            # Admin update provider config (blank secrets preserved!)
            m_prov = ADMIN_PROVIDER_RE.fullmatch(path)
            if m_prov:
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                provider = m_prov.group(1)
                body = self._read_json()
                if body is None:
                    return
                enabled = bool(body.get("enabled", True))
                if provider == "wecom":
                    new_fields = {
                        "corp_id": str(body.get("corp_id", "")).strip(),
                        "agent_id": str(body.get("agent_id", "")).strip(),
                        "corp_secret": body.get("corp_secret", ""),
                        "callback_token": body.get("callback_token", ""),
                        "encoding_aes_key": body.get("encoding_aes_key", ""),
                    }
                    secret_keys = ("corp_secret", "callback_token", "encoding_aes_key")
                    meta_upd = {
                        "corp_id_masked": mask_value(new_fields["corp_id"], 4, 4),
                        "agent_id": new_fields["agent_id"],
                    }
                elif provider == "dingtalk":
                    new_fields = {
                        "client_id": str(body.get("client_id", "")).strip(),
                        "robot_code": str(body.get("robot_code", "")).strip(),
                        "client_secret": body.get("client_secret", ""),
                    }
                    secret_keys = ("client_secret",)
                    meta_upd = {
                        "client_id_masked": mask_value(new_fields["client_id"], 4, 4),
                        "robot_code": new_fields["robot_code"],
                    }
                elif provider == "feishu":
                    new_fields = {
                        "app_id": str(body.get("app_id", "")).strip(),
                        "app_secret": body.get("app_secret", ""),
                        "verification_token": body.get("verification_token", ""),
                        "encrypt_key": body.get("encrypt_key", ""),
                    }
                    secret_keys = ("app_secret", "verification_token", "encrypt_key")
                    meta_upd = {"app_id_masked": mask_value(new_fields["app_id"], 4, 4)}
                else:  # smtp
                    port = bounded_int(body.get("port", 465), "邮箱端口", 1, 65535)
                    mode = str(body.get("mode", "ssl") or "ssl").strip().lower()
                    if mode not in ("ssl", "starttls"):
                        self._send_json(400, {"ok": False, "error": "SMTP 加密方式仅支持 ssl（465）或 starttls（587）。"})
                        return
                    new_fields = {
                        "host": str(body.get("host", "")).strip(),
                        "port": port,
                        "mode": mode,
                        "username": str(body.get("username", "")).strip(),
                        "password": body.get("password", ""),
                        "from_email": str(body.get("from_email", "")).strip(),
                        "from_name": str(body.get("from_name", "Notify Hub 提醒")).strip() or "Notify Hub 提醒",
                        "tls_servername": str(body.get("tls_servername", "") or "").strip(),
                        "reject_unauthorized": bool(body.get("reject_unauthorized", True)),
                    }
                    secret_keys = ("password",)
                    meta_upd = {
                        "host": new_fields["host"],
                        "port": port,
                        "mode": mode,
                        "from_email": new_fields["from_email"],
                        "from_name": new_fields["from_name"],
                    }

                if provider == "dingtalk":
                    dt = app.dispatcher.dingtalk
                    before = dt.config_fingerprint(app.db.get_provider_config(provider))
                saved = app.db.save_provider_config(provider, enabled, new_fields, secret_keys, meta_upd)
                if provider == "dingtalk" and (not enabled or dt.config_fingerprint(saved) != before):
                    dt.on_config_changed()
                elif provider != "smtp":
                    getattr(app.dispatcher, provider).clear_token_cache()
                self._send_json(200, {"ok": True, "provider": provider, "ready": app.db.is_provider_ready(provider)})
                return

            if path == "/api/admin/settings":
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                body = self._read_json()
                if body is None:
                    return
                ranges = {
                    "rate_limit_hourly": ("每小时推送次数", 1, 10000),
                    "rate_limit_daily": ("每日推送次数", 1, 50000),
                    "rate_limit_email_daily": ("每日邮件次数", 1, 5000),
                    "media_ttl_hours": ("图片保留小时数", 6, 72),
                    "media_max_total_bytes": ("全站图片容量", 1, 2**53 - 1),
                    "media_max_user_bytes": ("个人图片容量", 1, 2**53 - 1),
                    "media_min_free_disk_bytes": ("磁盘最低余量", 0, 2**53 - 1),
                }
                updates = {k: bounded_int(body[k], *args) for k, args in ranges.items() if k in body}
                if updates.get("media_ttl_hours", 24) not in (6, 24, 72):
                    raise InputError("图片自动销毁时间仅支持 6、24 或 72 小时。")
                saved = app.db.update_settings(updates)
                self._send_json(200, {"ok": True, "settings": saved})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在。"})

        def do_PATCH(self) -> None:
            self._dispatch_with_slot(self._do_PATCH_inner)

        def _do_PATCH_inner(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            m_b = UI_BINDING_ITEM_RE.fullmatch(path)
            if m_b:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                body = self._read_json()
                if body is None:
                    return
                channel = m_b.group(1)
                is_default = body.get("is_default") if "is_default" in body else None
                status = body.get("status") if "status" in body else None
                if status is not None and status not in ("active", "disabled"):
                    self._send_json(400, {"ok": False, "error": "无效的通道状态。"})
                    return
                ok = app.db.update_user_binding(
                    int(sess["user"]["id"]),
                    channel,
                    is_default=bool(is_default) if is_default is not None else None,
                    status=status,
                )
                if not ok:
                    self._send_json(404, {"ok": False, "error": "尚未绑定该通道。"})
                    return
                self._send_json(200, {"ok": True})
                return

            m_g = UI_GROUP_ITEM_RE.fullmatch(path)
            if m_g:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                body = self._read_json()
                if body is None:
                    return
                uid = int(sess["user"]["id"])
                gid = int(m_g.group(1))
                existing = app.db.get_user_group(uid, gid, include_secrets=False)
                if not existing:
                    self._send_json(404, {"ok": False, "error": "群组不存在或无权修改。"})
                    return
                try:
                    new_platform = validate_group_platform(str(body["platform"])) if "platform" in body else existing["platform"]
                    new_slug = validate_group_slug(str(body["slug"])) if "slug" in body else None
                    new_name = str(body["name"]).strip()[:60] if "name" in body else None
                    if new_name is not None and not new_name:
                        raise GroupValidationError("群名称不能为空。", 400)
                    new_url: Optional[str] = None
                    new_masked: Optional[str] = None
                    if "webhook_url" in body and str(body.get("webhook_url") or "").strip():
                        new_url = validate_group_webhook_url(new_platform, str(body["webhook_url"]))
                        new_masked = mask_group_webhook_url(new_platform, new_url)
                    elif "platform" in body and new_platform != existing["platform"]:
                        raise GroupValidationError("切换群平台时请同时填写对应平台的新群机器人地址。", 400)
                    new_secret = str(body.get("secret") or "").strip() if "secret" in body else None
                    clear_secret = bool(body.get("clear_secret", False))
                    new_default = bool(body["is_default"]) if "is_default" in body else None
                    new_status = str(body["status"]) if "status" in body else None
                    if new_status is not None and new_status not in ("active", "disabled"):
                        raise GroupValidationError("群状态仅支持 active 或 disabled。", 400)
                    updated = app.db.update_user_group(
                        uid,
                        gid,
                        slug=new_slug,
                        name=new_name,
                        platform=new_platform if "platform" in body else None,
                        webhook_url=new_url,
                        url_masked=new_masked,
                        secret=new_secret,
                        clear_secret=clear_secret,
                        is_default=new_default,
                        status=new_status,
                    )
                except GroupValidationError as exc:
                    self._send_json(exc.status_code, {"ok": False, "error": exc.message})
                    return
                except sqlite3.IntegrityError:
                    self._send_json(409, {"ok": False, "error": "该群英文标识（slug）已被使用。"})
                    return
                self._send_json(200, {"ok": True, "group": updated})
                return

            m_u = ADMIN_USER_TOGGLE_RE.fullmatch(path)
            if m_u:
                sess = self._require_auth(require_csrf=True, require_admin=True)
                if not sess:
                    return
                body = self._read_json()
                if body is None:
                    return
                try:
                    ok = app.auth.set_user_disabled(
                        int(m_u.group(1)), bool(body.get("disabled", False)), int(sess["user"]["id"])
                    )
                except AuthError as exc:
                    self._send_json(exc.status_code, {"ok": False, "error": exc.message})
                    return
                if not ok:
                    self._send_json(404, {"ok": False, "error": "用户不存在。"})
                    return
                self._send_json(200, {"ok": True})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在。"})

        def do_DELETE(self) -> None:
            self._dispatch_with_slot(self._do_DELETE_inner)

        def _do_DELETE_inner(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            m_b = UI_BINDING_ITEM_RE.fullmatch(path)
            if m_b:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                ok = app.db.delete_user_binding(int(sess["user"]["id"]), m_b.group(1))
                if not ok:
                    self._send_json(404, {"ok": False, "error": "该通道尚未绑定。"})
                    return
                self._send_json(200, {"ok": True})
                return

            m_g = UI_GROUP_ITEM_RE.fullmatch(path)
            if m_g:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                ok = app.db.delete_user_group(int(sess["user"]["id"]), int(m_g.group(1)))
                if not ok:
                    self._send_json(404, {"ok": False, "error": "群组不存在或无权删除。"})
                    return
                self._send_json(200, {"ok": True})
                return

            m_m = UI_MEDIA_DELETE_RE.fullmatch(path)
            if m_m:
                sess = self._require_auth(require_csrf=True)
                if not sess:
                    return
                ok = app.media.destroy_user_media(m_m.group(1), int(sess["user"]["id"]))
                if not ok:
                    self._send_json(404, {"ok": False, "error": "图片不存在或无权销毁。"})
                    return
                self._send_json(200, {"ok": True, **ok})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在。"})

    return NotifyHubHandler


class NotifyHubHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    # Close the listener immediately. In-progress handlers still get to flush their replies.
    daemon_threads = False
    block_on_close = False


def create_server(
    app: NotifyHubApp,
    host: str = "127.0.0.1",
    port: int = 18085,
) -> NotifyHubHTTPServer:
    safe_host = validate_loopback_host(host)
    handler_cls = make_handler_class(app)
    if safe_host == "::1":
        class IPv6Server(NotifyHubHTTPServer):
            address_family = socket.AF_INET6
        return IPv6Server((safe_host, port), handler_cls)
    return NotifyHubHTTPServer((safe_host, port), handler_cls)


def main(argv: Optional[Sequence[str]] = None) -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Notify Hub HTTP server")
    parser.add_argument("--host", default=os.environ.get("NOTIFY_HUB_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("NOTIFY_HUB_PORT", "18085")))
    parser.add_argument("--db", default=os.environ.get("NOTIFY_HUB_DB", "/var/lib/notify-hub/notify.db"))
    parser.add_argument("--media-dir", default=os.environ.get("NOTIFY_HUB_MEDIA_DIR", ""))
    parser.add_argument(
        "--master-key-file",
        default=os.environ.get("NOTIFY_HUB_MASTER_KEY_FILE", "/etc/notify-hub/master.key"),
    )
    parser.add_argument(
        "--setup-token-file",
        default=os.environ.get("NOTIFY_HUB_SETUP_TOKEN_FILE", ""),
    )
    parser.add_argument("--base-url", default=os.environ.get("NOTIFY_HUB_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument(
        "--create-admin",
        action="store_true",
        help="Create the initial admin account locally (reads password from NOTIFY_HUB_ADMIN_PASSWORD or stdin) and exit.",
    )
    parser.add_argument("--username", default="", help="Admin username for --create-admin.")
    args = parser.parse_args(argv)

    if not args.create_admin:
        try:
            safe_host = validate_loopback_host(args.host)
        except ValueError as exc:
            sys.stderr.write(f"[notify-hub] {exc}\n")
            return 2
    else:
        safe_host = "127.0.0.1"

    auto_key = os.environ.get("NOTIFY_HUB_AUTO_KEY", "") == "1"
    master_key = load_or_create_master_key(key_file=args.master_key_file, auto_create=auto_key)
    db = Database(
        args.db,
        SecretBox(master_key),
        media_dir=args.media_dir or None,
        base_url=args.base_url,
    )

    if args.create_admin:
        uname = (args.username or "").strip()
        pw = os.environ.get("NOTIFY_HUB_ADMIN_PASSWORD", "")
        if not pw and not sys.stdin.isatty():
            pw = sys.stdin.readline().rstrip("\r\n")
        if not uname or not pw:
            sys.stderr.write("[notify-hub] --create-admin 需要指定 --username 并通过 NOTIFY_HUB_ADMIN_PASSWORD 或 stdin 提供至少 10 位密码。\n")
            return 2
        app_cli = NotifyHubApp(db)
        try:
            user, _tok, _csrf = app_cli.auth.setup_admin(
                uname,
                pw,
                bypass_setup_token=True,
                create_session=False,
            )
        except AuthError as exc:
            sys.stderr.write(f"[notify-hub] {exc.message}\n")
            return 1
        finally:
            app_cli.shutdown()
        sys.stdout.write(f"admin created: {user['username']} (setup_completed=1)\n")
        return 0

    setup_token = load_setup_token(token_file=args.setup_token_file or None)
    temp_auth = AuthService(db, RateLimiter(db))
    setup_token_notice = ""
    if not temp_auth.is_setup_completed() and not setup_token:
        fallback_token_path = str(Path(args.db).resolve().parent / "setup.token")
        setup_token = ensure_setup_token_file(fallback_token_path)
        setup_token_notice = f", setup_token_file={fallback_token_path}"

    app = NotifyHubApp(db, setup_token=setup_token)
    recovered = app.recover_on_startup()
    app.start_background_workers()
    httpd = create_server(app, host=safe_host, port=args.port)

    def _shutdown(_signum: int, _frame: Any) -> None:
        app.stop_background_workers()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    sys.stderr.write(
        f"[notify-hub] listening on http://{safe_host}:{args.port} "
        f"(crypto={db.secret_box.backend_name}, egress_ip={DEFAULT_EGRESS_IP}, "
        f"recovered={recovered['messages_recovered']}, "
        f"setup_token_required={app.auth.setup_token_required()}{setup_token_notice})\n"
    )
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
        app.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
