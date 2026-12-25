"""DingTalk channel: Stream protocol frame handler, optional WebSocket worker, and 1:1 original image delivery."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from crypto_util import mask_value, redact_secrets
from db import Database
from channels.http_client import (
    HttpClient, DeliveryBudget, media_bytes, require_success, track_delivery,
    TokenCache, require_id, compose_text_with_reserved_links,
)

try:
    import websockets as _websockets  # type: ignore[import-not-found]

    HAS_WEBSOCKETS = True
except Exception:  # pragma: no cover - runtime dependent
    _websockets = None
    HAS_WEBSOCKETS = False

DINGTALK_API_BASE = "https://api.dingtalk.com"
DINGTALK_OAPI_BASE = "https://oapi.dingtalk.com"
BIND_CODE_RE = re.compile(r"(?:绑定\s*)?(\d{6})(?!\d)")


def _silence_websockets_logger() -> None:
    """Prevent websockets debug logs from leaking WSS URLs containing ?ticket= secrets."""
    for name in ("websockets", "websockets.client", "websockets.protocol"):
        lg = logging.getLogger(name)
        lg.setLevel(logging.WARNING)
        lg.propagate = False
        if not lg.handlers:
            lg.addHandler(logging.NullHandler())


class DingTalkChannel(TokenCache):
    """DingTalk enterprise internal app bot: Stream binding + 1:1 original image delivery."""

    def __init__(self, db: Database, http_client: Optional[HttpClient] = None) -> None:
        self.db = db
        self.http = http_client or HttpClient()
        self._lock = threading.Lock()
        self._token_cache: Dict[str, Tuple[str, float]] = {}
        self._stream_state: Dict[str, Any] = {
            "websockets_installed": HAS_WEBSOCKETS,
            "status": "idle" if HAS_WEBSOCKETS else "degraded",
            "reason": "" if HAS_WEBSOCKETS else "websockets_missing",
            "connected_since": 0,
            "config_fingerprint": "",
            "last_error": "",
        }
        self._stop_event = threading.Event()
        self._stream_changed = threading.Event()
        self._stream_task: Optional[asyncio.Task] = None
        self._worker_thread: Optional[threading.Thread] = None

    @staticmethod
    def config_fingerprint(provider):
        cfg = provider["config"]
        if not provider["enabled"] or not cfg.get("client_id") or not cfg.get("client_secret"):
            return ""
        return hashlib.sha256((cfg["client_id"] + "\n" + cfg["client_secret"]).encode()).hexdigest()

    def get_stream_status(self) -> Dict[str, Any]:
        with self._lock:
            return {k: v for k, v in self._stream_state.items() if k != "config_fingerprint"}

    def readiness(self):
        fingerprint = self.config_fingerprint(self.db.get_provider_config("dingtalk"))
        send_ready = bool(fingerprint)
        with self._lock:
            stream = self._stream_state
            bind_ready = (send_ready and stream["websockets_installed"]
                          and stream["status"] in ("online", "connected")
                          and stream["config_fingerprint"] == fingerprint)
        reason = ""
        if not bind_ready:
            reason = ("钉钉单聊监听尚未连接，请使用下方钉钉群推送，或联系站长检查长连接组件。"
                      if send_ready else "站长尚未配置钉钉单聊。")
        return {"send_ready": send_ready, "bind_ready": bind_ready, "bind_reason": reason}

    def _set_stream_state(self, status: str, reason: str = "", last_error: str = "",
                          fingerprint: str = "") -> None:
        with self._lock:
            if status == "online" and self._stream_changed.is_set():
                return
            self._stream_state["config_fingerprint"] = fingerprint if status == "online" else ""
            self._stream_state["status"] = status
            self._stream_state["reason"] = reason
            self._stream_state["last_error"] = redact_secrets(last_error)
            if status == "online":
                self._stream_state["connected_since"] = int(time.time())
            else:
                self._stream_state["connected_since"] = 0

    @staticmethod
    def _check_response_codes(data):
        for key in ("code", "errcode"):
            if key in data:
                if isinstance(data[key], str) and data[key] not in ("", "0"):
                    raise RuntimeError("钉钉明确拒绝了请求。")
                require_success(data, key)

    def get_access_token(self, cfg: Dict[str, Any], force_refresh: bool = False, *, budget: Optional[DeliveryBudget] = None) -> str:
        client_id = str(cfg.get("client_id", "")).strip()
        client_secret = str(cfg.get("client_secret", "")).strip()
        if not client_id or not client_secret:
            raise RuntimeError("钉钉底座尚未配置 Client ID 或 Client Secret。")
        cache_key = f"{client_id}:{hashlib.sha256(client_secret.encode('utf-8')).hexdigest()[:12]}"
        now = time.time()
        cache, cached = self.lookup_token(cache_key, now)
        if not force_refresh and cached:
            return cached[0]

        _, data = self.http.request_json(
            "POST",
            f"{DINGTALK_API_BASE}/v1.0/oauth2/accessToken",
            json_body={"appKey": client_id, "appSecret": client_secret},
            timeout=10.0, budget=budget,
        )
        self._check_response_codes(data)
        token = require_id(data, "accessToken")
        expire_in = int(data.get("expireIn", 7200))
        self.store_token(cache, cache_key, token, now + expire_in)
        return token

    def self_test(self) -> Dict[str, Any]:
        prov = self.db.get_provider_config("dingtalk")
        cfg = prov["config"]
        t0 = time.monotonic()
        self.get_access_token(cfg, force_refresh=True)
        ms = int((time.monotonic() - t0) * 1000)
        st = self.get_stream_status()
        note = "Stream 长连接模块就绪" if HAS_WEBSOCKETS else "未安装 websockets，长连接处于优雅降级状态"
        return {
            "ok": True,
            "latency_ms": ms,
            "stream_status": st["status"],
            "message": f"钉钉底座鉴权通过（耗时 {ms}ms，{note}）。",
        }

    # ------------------------------------------------------------------
    # DingTalk Stream Protocol Frame Processing (100% offline testable)
    # ------------------------------------------------------------------

    @staticmethod
    def _is_valid_session_webhook(url: str) -> bool:
        try:
            p = urllib.parse.urlsplit(url.strip())
            return (
                p.scheme == "https"
                and (p.hostname or "").lower() == "oapi.dingtalk.com"
                and p.username is None
                and p.password is None
                and (p.port in (None, 443))
                and p.path.startswith("/robot/sendBySession")
            )
        except Exception:
            return False

    def _send_stream_reply(self, session_webhook: str, staff_id: str, text: str) -> None:
        if session_webhook and self._is_valid_session_webhook(session_webhook):
            try:
                self.http.request_json(
                    "POST",
                    session_webhook,
                    json_body={"msgtype": "text", "text": {"content": text}},
                    timeout=8.0,
                )
                return
            except Exception:
                return  # An uncertain reply must never trigger a second send.
        # Fallback: direct 1:1 reply if configured
        prov = self.db.get_provider_config("dingtalk")
        if prov["enabled"] and staff_id:
            try:
                self.send_message(staff_id, "绑定结果通知", text, [])
            except Exception:
                pass

    def handle_stream_frame(self, frame: Dict[str, Any]) -> Dict[str, Any]:
        """Process a single DingTalk Stream JSON frame and return response payload."""
        ftype = str(frame.get("type", "")).upper()
        headers = frame.get("headers") if isinstance(frame.get("headers"), dict) else {}
        topic = str(headers.get("topic", ""))
        message_id = str(headers.get("messageId", ""))
        raw_data = frame.get("data", "")

        if isinstance(raw_data, str):
            try:
                data_obj = json.loads(raw_data) if raw_data.strip() else {}
            except Exception:
                data_obj = {}
        elif isinstance(raw_data, dict):
            data_obj = raw_data
        else:
            data_obj = {}

        if ftype == "SYSTEM":
            if topic == "ping":
                opaque = data_obj.get("opaque", "")
                return {
                    "code": 200,
                    "headers": {
                        "contentType": "application/json",
                        "messageId": message_id,
                    },
                    "message": "OK",
                    "data": json.dumps({"opaque": opaque}, ensure_ascii=False),
                }
            if topic == "disconnect":
                return {"disconnect": True}
            return {
                "code": 200,
                "headers": {"contentType": "application/json", "messageId": message_id},
                "message": "OK",
                "data": "{}",
            }

        if ftype == "CALLBACK" and topic == "/v1.0/im/bot/messages/get":
            raw_conv = data_obj.get("conversationType")
            if not isinstance(raw_conv, str) or raw_conv.strip() != "1":
                return {
                    "code": 200,
                    "headers": {"contentType": "application/json", "messageId": message_id},
                    "message": "OK",
                    "data": json.dumps({"status": "IGNORED", "reason": "non_p2p"}),
                }
            event_id = str(
                data_obj.get("msgId")
                or data_obj.get("eventId")
                or data_obj.get("event_id")
                or data_obj.get("messageId")
                or message_id
                or ""
            ).strip()
            if not event_id:
                return {
                    "code": 200,
                    "headers": {"contentType": "application/json", "messageId": message_id},
                    "message": "OK",
                    "data": json.dumps({"status": "IGNORED", "reason": "missing_event_id"}),
                }
            if not self.db.claim_callback_event("dingtalk", event_id):
                return {
                    "code": 200,
                    "headers": {"contentType": "application/json", "messageId": message_id},
                    "message": "OK",
                    "data": json.dumps({"status": "SUCCESS", "deduplicated": True}),
                }

            text_obj = data_obj.get("text") if isinstance(data_obj.get("text"), dict) else {}
            content = str(text_obj.get("content", "")).strip()
            staff_id = str(data_obj.get("senderStaffId") or "").strip()
            sender_nick = str(data_obj.get("senderNick") or "").strip()
            session_webhook = str(data_obj.get("sessionWebhook") or "").strip()

            reply_text = "请发送网页端生成的 6 位绑定确认码（例如：绑定 482913）。"
            bound_info: Optional[Dict[str, Any]] = None
            rate_limited = False
            if staff_id:
                m = BIND_CODE_RE.search(content)
                if m:
                    code = m.group(1)
                    display = sender_nick or mask_value(staff_id, head=3, tail=3)
                    bind_status, bound_info = self.db.consume_code_challenge_guarded(
                        "dingtalk", staff_id, code, staff_id, f"钉钉单聊 · {display}"
                    )
                    if bind_status == "ok" and bound_info:
                        reply_text = (
                            f"绑定成功！账号 {bound_info['username']} 已开启钉钉单聊通知，"
                            "后续将直接在此窗口接收文字与原图。"
                        )
                    elif bind_status == "rate_limited":
                        rate_limited = True
                        reply_text = "确认码尝试次数过多，请 10 分钟后再试。"
                    else:
                        reply_text = "确认码无效或已过期，请回到网页端重新生成 6 位确认码后再发一次。"

            self._send_stream_reply(session_webhook, staff_id, reply_text)
            ack_payload: Dict[str, Any] = {"status": "SUCCESS", "bound": bound_info is not None}
            if rate_limited:
                ack_payload["rate_limited"] = True
            return {
                "code": 200,
                "headers": {"contentType": "application/json", "messageId": message_id},
                "message": "OK",
                "data": json.dumps(ack_payload),
            }

        return {
            "code": 200,
            "headers": {"contentType": "application/json", "messageId": message_id},
            "message": "OK",
            "data": json.dumps({"status": "IGNORED"}),
        }

    # ------------------------------------------------------------------
    # Optional Background WebSocket Stream Worker (Graceful Degradation)
    # ------------------------------------------------------------------

    def start_stream_worker(self) -> bool:
        _silence_websockets_logger()
        if os.environ.get("NOTIFY_HUB_DISABLE_WORKERS", "") == "1":
            self._set_stream_state("disabled", reason="workers_disabled")
            return False
        if not HAS_WEBSOCKETS:
            self._set_stream_state("degraded", reason="websockets_missing")
            return False
        if self._worker_thread is not None and self._worker_thread.is_alive():
            return True
        self._stop_event.clear()
        self._worker_thread = threading.Thread(target=self._run_worker_loop, name="dingtalk-stream", daemon=True)
        self._worker_thread.start()
        return True

    def stop_stream_worker(self) -> None:
        self._stop_event.set()
        self.on_config_changed()

    def on_config_changed(self) -> None:
        with self._lock:
            self._token_cache = {}
            self._stream_changed.set()
            self._stream_state.update(status="disconnected", connected_since=0, config_fingerprint="",
                                      reason="configuration_changed", last_error="")
            task = self._stream_task
            if task is not None and not task.done():
                task.get_loop().call_soon_threadsafe(task.cancel)

    def _run_worker_loop(self) -> None:  # pragma: no cover - live network loop
        backoff = 2
        while not self._stop_event.is_set():
            self._stream_changed.clear()
            if self._stop_event.is_set():
                return
            prov = self.db.get_provider_config("dingtalk")
            cfg = prov["config"]
            fingerprint = self.config_fingerprint(prov)
            if not fingerprint:
                self._set_stream_state("idle", reason="provider_not_configured")
                self._stream_changed.wait(10)
                continue
            try:
                status, data = self.http.request_json(
                    "POST",
                    f"{DINGTALK_API_BASE}/v1.0/gateway/connections/open",
                    json_body={
                        "clientId": cfg["client_id"],
                        "clientSecret": cfg["client_secret"],
                        "subscriptions": [{"type": "CALLBACK", "topic": "/v1.0/im/bot/messages/get"}],
                        "ua": "notify-hub/1.0",
                    },
                    timeout=10.0,
                )
                endpoint = str(data.get("endpoint") or "")
                ticket = str(data.get("ticket") or "")
                if status != 200 or not endpoint or not ticket:
                    raise RuntimeError(f"gateway open failed (HTTP {status})")
                ws_url = f"{endpoint}?ticket={urllib.parse.quote(ticket)}"
                backoff = 2
                asyncio.run(self._stream_session(ws_url, fingerprint))
            except asyncio.CancelledError:
                continue
            except Exception as exc:
                self._set_stream_state("reconnecting", reason="connection_error", last_error=str(exc))
                self._stream_changed.wait(min(backoff, 60))
                backoff = min(backoff * 2, 60)

    async def _stream_session(self, ws_url: str, fingerprint: str) -> None:
        with self._lock:
            if self._stream_changed.is_set():
                return
            self._stream_task = asyncio.current_task()
        try:
            await self._consume_ws(ws_url, fingerprint)
        finally:
            with self._lock:
                self._stream_task = None

    async def _consume_ws(self, ws_url: str, fingerprint: str = "") -> None:
        assert _websockets is not None
        _silence_websockets_logger()
        async with _websockets.connect(ws_url, ping_interval=None) as ws:
            self._set_stream_state("online", fingerprint=fingerprint)
            while not self._stop_event.is_set() and not self._stream_changed.is_set():
                try:
                    raw = await asyncio.wait_for(ws.recv(), timeout=30.0)
                except asyncio.TimeoutError:
                    continue
                if isinstance(raw, bytes):
                    raw_text = raw.decode("utf-8", errors="replace")
                elif isinstance(raw, str):
                    raw_text = raw
                else:
                    continue
                if not raw_text.strip():
                    continue
                try:
                    frame = json.loads(raw_text)
                except Exception:
                    continue
                if not isinstance(frame, dict):
                    continue
                if self._stream_changed.is_set():
                    break
                resp = self.handle_stream_frame(frame)
                if resp.get("disconnect"):
                    break
                await ws.send(json.dumps(resp, ensure_ascii=False))
        self._set_stream_state("idle", reason="closed")

    # ------------------------------------------------------------------
    # Outbound 1:1 Original Image + Markdown Delivery
    # ------------------------------------------------------------------

    @track_delivery
    def send_message(
        self,
        target_id: str,
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        prov = self.db.get_provider_config("dingtalk")
        if not prov["enabled"]:
            raise RuntimeError("站长尚未启用钉钉底座配置。")
        cfg = prov["config"]
        robot_code = str(cfg.get("robot_code") or cfg.get("client_id") or "").strip()
        token = self.get_access_token(cfg, budget=budget)
        auth_headers = {"x-acs-dingtalk-access-token": token}
        def confirm(data):
            if data.get("invalidStaffIdList") or data.get("flowControlledStaffIdList"):
                raise RuntimeError("钉钉拒收该接收人或已触发流控。")
            self._check_response_codes(data)
            budget.confirmed_receipts.append(require_id(data, "processQueryKey"))

        # 1. Upload and send each native original image via sampleImageMsg
        for idx, item in enumerate(media_items):
            budget.step = f"上传第 {idx + 1} 张图"
            budget.timeout()
            ext = item.get("ext", ".png")
            mime = item.get("mime_type", "image/png")
            up_url = f"{DINGTALK_OAPI_BASE}/media/upload?{urllib.parse.urlencode({'access_token': token, 'type': 'image'})}"
            st_u, res_u = self.http.post_multipart_json(
                up_url,
                files=[("media", f"image_{idx}{ext}", mime, media_bytes(item))],
                timeout=15.0, budget=budget,
            )
            if "errcode" in res_u:
                require_success(res_u, "errcode")
            media_id = require_id(res_u, "media_id")
            budget.step = f"发送第 {idx + 1} 张图"
            st_i, res_i = self.http.request_json(
                "POST",
                f"{DINGTALK_API_BASE}/v1.0/robot/oToMessages/batchSend",
                headers=auth_headers,
                json_body={
                    "robotCode": robot_code,
                    "userIds": [target_id],
                    "msgKey": "sampleImageMsg",
                    "msgParam": json.dumps({"photoURL": media_id}, ensure_ascii=False),
                },
                timeout=10.0, budget=budget,
            )
            confirm(res_i)

        budget.step = "发送文字"
        # 2. Send markdown body
        md_text = f"### {title}\n\n{content}".strip() if content else f"### {title}"
        st_m, res_m = self.http.request_json(
            "POST",
            f"{DINGTALK_API_BASE}/v1.0/robot/oToMessages/batchSend",
            headers=auth_headers,
            json_body={
                "robotCode": robot_code,
                "userIds": [target_id],
                "msgKey": "sampleMarkdown",
                "msgParam": json.dumps({"title": title, "text": compose_text_with_reserved_links(md_text, [], 4096, 12000)}, ensure_ascii=False),
            },
            timeout=10.0, budget=budget,
        )
        confirm(res_m)
        return {"provider_msg_id": ",".join(budget.confirmed_receipts)}
