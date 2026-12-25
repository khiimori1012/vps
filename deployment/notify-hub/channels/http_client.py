"""Minimal stdlib HTTP client with multipart encoding and test-friendly injection."""

from __future__ import annotations

import functools
import http.client
import json
import logging
import socket
import threading
import time
from pathlib import Path
import secrets
import ssl
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

HTTPResponseTuple = Tuple[int, Dict[str, str], bytes]
HTTPTransport = Callable[
    [str, str, Dict[str, str], Optional[bytes], float],
    HTTPResponseTuple,
]


class UnconfirmedDeliveryError(RuntimeError):
    """No positive receipt. Never retry or disable the destination automatically."""


class BudgetExpiredError(UnconfirmedDeliveryError):
    pass


def is_unconfirmed(exc: Exception) -> bool:
    return isinstance(exc, (UnconfirmedDeliveryError, TimeoutError, socket.timeout)) or (
        isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, (TimeoutError, socket.timeout))
    )


class PartialDeliveryError(RuntimeError):
    def __init__(self, receipts: List[str], failed_step: str, cause: Exception):
        self.confirmed_receipts = list(receipts)
        self.failed_step = failed_step
        self.is_unconfirmed = is_unconfirmed(cause)
        self.reason = str(cause)
        state = "待核实" if self.is_unconfirmed else "失败"
        super().__init__(f"已确认 {len(receipts)} 步，{failed_step}{state}，请勿重复发送。")


class DeliveryBudget:
    def __init__(self, deadline: float, cancelled: Optional[threading.Event] = None):
        self.deadline = deadline
        self.cancelled = cancelled or threading.Event()
        self.confirmed_receipts: List[str] = []
        self.step = "发送"
        self.final_result = None

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def is_expired(self) -> bool:
        return self.cancelled.is_set() or self.remaining() <= 0.05

    def timeout(self, cap: float = 12.0) -> float:
        remaining = self.remaining()
        if self.cancelled.is_set() or remaining <= 0.05:
            raise BudgetExpiredError("投递时间已到，接收情况待核实。")
        return min(remaining, cap)


def track_delivery(fn):
    @functools.wraps(fn)
    def tracked(*args, budget=None, **kwargs):
        budget = budget or DeliveryBudget(time.monotonic() + 12)
        budget.timeout()
        try:
            return fn(*args, budget=budget, **kwargs)
        except Exception as exc:
            if budget.confirmed_receipts:
                raise PartialDeliveryError(budget.confirmed_receipts, budget.step, exc) from exc
            raise
    return tracked


def auxiliary_write(fn, *args):
    try:
        fn(*args)
    except Exception:
        logging.warning("通知附属状态保存失败，已保留原投递结果。")


def require_success(data: Dict[str, Any], *fields: str) -> None:
    if not isinstance(data, dict):
        raise UnconfirmedDeliveryError("无法确认平台回执。")
    values = [data[k] for k in fields if k in data]
    if any(type(v) is int and v != 0 for v in values):
        raise RuntimeError("平台明确拒收了消息。")
    if not any(type(v) is int and v == 0 for v in values):
        raise UnconfirmedDeliveryError("缺少平台成功回执，接收情况待核实。")


def require_id(data: Any, field: str) -> str:
    value = data.get(field) if isinstance(data, dict) else None
    if not isinstance(value, str) or not value.strip():
        raise UnconfirmedDeliveryError("缺少平台回执编号，接收情况待核实。")
    return value.strip()


def media_bytes(item: Dict[str, Any]) -> bytes:
    return Path(item["file_path"]).read_bytes() if item.get("file_path") else item["data"]


def compose_text_with_reserved_links(body: str, link_lines: List[str], max_chars: int,
                                     max_utf8_bytes: Optional[int] = None) -> str:
    suffix = "\n\n" + "\n".join(link_lines) if link_lines else ""
    chars = max_chars - len(suffix)
    byte_limit = (max_utf8_bytes if max_utf8_bytes is not None else max_chars * 4) - len(suffix.encode())
    if chars < 0 or byte_limit < 0:
        raise ValueError("图片链接超过平台长度限制。")
    if len(body) > chars or len(body.encode()) > byte_limit:
        if chars < 1 or byte_limit < 3:
            return suffix.lstrip("\n")
        body = body[:chars - 1].encode()[:byte_limit - 3].decode("utf-8", "ignore") + "…"
    return body + suffix


class TokenCache:
    """Invalidate even in-flight refreshes by replacing the backing dict on a config change."""
    def clear_token_cache(self):
        with self._lock:
            self._token_cache = {}

    def lookup_token(self, key, now):
        with self._lock:
            cache = self._token_cache
            for k in list(cache):
                if cache[k][1] <= now + 120:
                    del cache[k]
            return cache, cache.get(key)

    def store_token(self, cache, key, token, until):
        with self._lock:
            if cache is self._token_cache and until > time.time() + 120:
                if key not in cache and len(cache) >= 8:
                    del cache[min(cache, key=lambda k: cache[k][1])]
                cache[key] = (token, until)


def _reject_constant(value: str):
    raise ValueError("非法数字")


def encode_multipart_formdata(
    fields: Dict[str, str],
    files: List[Tuple[str, str, str, bytes]],
) -> Tuple[str, bytes]:
    """Encode multipart/form-data payload.

    ``files`` items are ``(field_name, filename, content_type, data_bytes)``.
    """
    boundary = "----NotifyHubBoundary" + secrets.token_hex(12)
    lines: List[bytes] = []
    for k, v in fields.items():
        lines.append(f"--{boundary}\r\n".encode("ascii"))
        lines.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode("utf-8"))
        lines.append(str(v).encode("utf-8") + b"\r\n")
    for field_name, filename, content_type, data in files:
        safe_name = filename.replace('"', "_").replace("\r", "").replace("\n", "")
        lines.append(f"--{boundary}\r\n".encode("ascii"))
        lines.append(
            f'Content-Disposition: form-data; name="{field_name}"; filename="{safe_name}"\r\n'.encode("utf-8")
        )
        lines.append(f"Content-Type: {content_type}\r\n\r\n".encode("utf-8"))
        lines.extend((data, b"\r\n"))
    lines.append(f"--{boundary}--\r\n".encode("ascii"))
    return f"multipart/form-data; boundary={boundary}", b"".join(lines)


MAX_UPSTREAM_RESPONSE_BYTES = 2 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse all 3xx HTTP redirects to prevent webhook / callback SSRF hopping."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


def _read_bounded(stream: Any, max_bytes: int = MAX_UPSTREAM_RESPONSE_BYTES) -> bytes:
    if not hasattr(stream, "read"):
        return b""
    chunks = bytearray()
    remaining = max_bytes + 1
    while remaining > 0:
        chunk = stream.read(min(65536, remaining))
        if not chunk:
            break
        chunks.extend(chunk)
        remaining -= len(chunk)
        if len(chunks) > max_bytes:
            raise UnconfirmedDeliveryError("上游响应体积超过 2 MB 安全限制，已中止读取。")
    return bytes(chunks)


def default_http_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout: float,
    *,
    max_response_bytes: int = MAX_UPSTREAM_RESPONSE_BYTES,
) -> HTTPResponseTuple:
    req = urllib.request.Request(url=url, data=body, headers=headers, method=method)
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, _read_bounded(resp, max_response_bytes)
    except urllib.error.HTTPError as err:
        try:
            raw = _read_bounded(err, max_response_bytes)
        finally:
            try:
                err.close()
            except Exception:
                pass
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        return int(err.code), resp_headers, raw


class HttpClient:
    """Thin wrapper supporting JSON GET/POST and multipart uploads."""

    def __init__(self, transport: Optional[HTTPTransport] = None) -> None:
        self._transport: HTTPTransport = transport or default_http_transport

    def _exchange(self, method, url, headers, body, timeout, budget):
        if budget is not None:
            timeout = budget.timeout(timeout)
        try:
            status, _, raw = self._transport(method, url, headers, body, timeout)
        except (http.client.IncompleteRead, ConnectionError) as exc:
            raise UnconfirmedDeliveryError("平台回执中断，接收情况待核实。") from exc
        except (TimeoutError, socket.timeout, urllib.error.URLError) as exc:
            if not is_unconfirmed(exc):
                raise
            raise UnconfirmedDeliveryError("等待平台回执超时，接收情况待核实。") from exc
        if 400 <= status < 500:
            raise RuntimeError(f"平台拒绝了请求（{status}）。")
        try:
            parsed = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        except (ValueError, RecursionError) as exc:
            raise UnconfirmedDeliveryError("平台回执无法解析，接收情况待核实。") from exc
        if not isinstance(parsed, dict):
            raise UnconfirmedDeliveryError("平台回执格式错误，接收情况待核实。")
        if status != 200:
            if any(type(parsed.get(k)) is int and parsed[k] != 0 for k in ("code", "errcode", "StatusCode")):
                raise RuntimeError("平台明确拒绝了请求。")
            raise UnconfirmedDeliveryError("平台未返回明确确认，接收情况待核实。")
        return status, parsed

    def request_json(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Optional[Any] = None,
        timeout: float = 10.0,
        budget: Optional[DeliveryBudget] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        hdrs = {"User-Agent": "NotifyHub/1.0"}
        if headers:
            hdrs.update(headers)
        raw_body: Optional[bytes] = None
        if json_body is not None:
            raw_body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json; charset=utf-8")
        return self._exchange(method, url, hdrs, raw_body, timeout, budget)

    def post_multipart_json(
        self,
        url: str,
        *,
        fields: Optional[Dict[str, str]] = None,
        files: List[Tuple[str, str, str, bytes]],
        headers: Optional[Dict[str, str]] = None,
        timeout: float = 15.0,
        budget: Optional[DeliveryBudget] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        ctype, body = encode_multipart_formdata(fields or {}, files)
        hdrs = {"User-Agent": "NotifyHub/1.0", "Content-Type": ctype}
        if headers:
            hdrs.update(headers)
        return self._exchange("POST", url, hdrs, body, timeout, budget)
