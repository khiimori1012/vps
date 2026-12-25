"""Unified channel dispatcher with concurrent fan-out and per-channel timeout isolation."""

from __future__ import annotations

import concurrent.futures
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from crypto_util import redact_secrets
from db import VALID_PERSONAL_CHANNELS, Database
from channels.dingtalk import DingTalkChannel
from channels.email_smtp import EmailChannel, EmailError, SMTPProbeHook, SMTPSenderHook
from channels.feishu import FeishuChannel
from channels.groups import PLATFORM_LABELS, GroupChannel, GroupValidationError
from channels.http_client import (
    HttpClient, DeliveryBudget, PartialDeliveryError, auxiliary_write, is_unconfirmed,
)
from channels.wecom import WeComChannel

PERSONAL_CHANNEL_LABELS = {
    "wecom": "微信",
    "dingtalk": "钉钉",
    "feishu": "飞书",
    "email": "邮件",
}

DEFAULT_CHANNEL_TIMEOUT_SECONDS = 12.0
HEAVY_DELIVERY_SLOTS = threading.BoundedSemaphore(2)
MAX_INFLIGHT_MEDIA_BYTES = 30 * 1024**2
# Limit simultaneous multipart/base64 encodings even when a user selects many groups.
_ENCODING_SLOTS = threading.BoundedSemaphore(2)


class MediaLease:
    """One owner per request plus one reference per future, including late workers."""
    _lock = threading.Lock()
    _bytes = 0

    def __init__(self, size):
        self.size = size
        self.refs = 0

    def acquire(self):
        with self._lock:
            if MediaLease._bytes + self.size > MAX_INFLIGHT_MEDIA_BYTES or not HEAVY_DELIVERY_SLOTS.acquire(False):
                return False
            MediaLease._bytes += self.size
            self.refs = 1
            return True

    def track(self, future):
        with self._lock:
            self.refs += 1
        future.add_done_callback(self.release)

    def release(self, future=None):
        with self._lock:
            self.refs -= 1
            if not self.refs:
                MediaLease._bytes -= self.size
                HEAVY_DELIVERY_SLOTS.release()


FANOUT_POOL_MAX_WORKERS = 16


class TargetNotFoundError(Exception):
    """Raised before quota charging when an explicit group or channel target does not exist."""

    def __init__(self, message: str, status_code: int = 404) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class ChannelDispatcher:
    """Routes notifications concurrently across personal channels and user_groups with fault isolation."""

    def __init__(
        self,
        db: Database,
        *,
        http_client: Optional[HttpClient] = None,
        smtp_sender: Optional[SMTPSenderHook] = None,
        smtp_probe: Optional[SMTPProbeHook] = None,
        channel_timeout: float = DEFAULT_CHANNEL_TIMEOUT_SECONDS,
    ) -> None:
        self.db = db
        self.http = http_client or HttpClient()
        self.channel_timeout = channel_timeout
        self.wecom = WeComChannel(db, http_client=self.http)
        self.dingtalk = DingTalkChannel(db, http_client=self.http)
        self.feishu = FeishuChannel(db, http_client=self.http)
        self.email = EmailChannel(db, smtp_sender=smtp_sender, smtp_probe=smtp_probe)
        self.groups = GroupChannel(db, feishu_channel=self.feishu, http_client=self.http)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=FANOUT_POOL_MAX_WORKERS,
            thread_name_prefix="notify-fanout",
        )

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True)  # Let completion callbacks enqueue before closing the receipt writer.

    def resolve_targets(
        self,
        user_id: int,
        requested_channels: Optional[List[str]] = None,
        requested_groups: Optional[List[str]] = None,
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Resolve explicit or default personal bindings and user_groups strictly for ``user_id``.

        Returns ``(runnable_targets, pre_failed_deliveries)``.
        """
        bindings = self.db.list_user_bindings(user_id)
        all_groups = self.db.list_user_groups(user_id, include_secrets=True)
        group_by_slug = {g["slug"]: g for g in all_groups}

        explicit_personal: List[str] = []
        explicit_group_slugs: List[str] = []

        for ch in (requested_channels or []):
            token = str(ch).strip().lower()
            if not token:
                continue
            if token.startswith("group:"):
                slug = token[6:].strip()
                if slug and slug not in explicit_group_slugs:
                    explicit_group_slugs.append(slug)
            elif token not in explicit_personal:
                explicit_personal.append(token)

        for slug_raw in (requested_groups or []):
            slug = str(slug_raw).strip().lower()
            if slug.startswith("group:"):
                slug = slug[6:].strip()
            if slug and slug not in explicit_group_slugs:
                explicit_group_slugs.append(slug)

        explicit_mode = requested_channels is not None or requested_groups is not None
        if explicit_mode and not (explicit_personal or explicit_group_slugs):
            raise TargetNotFoundError("已指定空目标列表，请至少选择一个接收渠道或群组，或省略目标字段以使用默认配置", 400)
        runnable: List[Dict[str, Any]] = []
        pre_failed: List[Dict[str, Any]] = []

        if not explicit_mode:
            # Default fan-out: strictly active & is_default=1 personal bindings AND default active groups
            for ch in VALID_PERSONAL_CHANNELS:
                b = bindings.get(ch)
                if b and b["status"] == "active" and b["is_default"]:
                    runnable.append(
                        {
                            "kind": "personal",
                            "channel": ch,
                            "label": PERSONAL_CHANNEL_LABELS[ch],
                            "binding": b,
                        }
                    )
            for g in all_groups:
                if g["status"] == "active" and g["is_default"]:
                    runnable.append(
                        {
                            "kind": "group",
                            "channel": f"group:{g['slug']}",
                            "label": f"{PLATFORM_LABELS.get(g['platform'], '群组')} · {g['name']}",
                            "group": g,
                        }
                    )
        else:
            for ch in explicit_personal:
                if ch not in VALID_PERSONAL_CHANNELS:
                    pre_failed.append(
                        {
                            "channel": ch,
                            "channel_label": ch,
                            "status": "failed",
                            "latency_ms": 0,
                            "provider_msg_id": "",
                            "error_summary": "不支持的通道名称。",
                        }
                    )
                    continue
                b = bindings.get(ch)
                if not b:
                    pre_failed.append(
                        {
                            "channel": ch,
                            "channel_label": PERSONAL_CHANNEL_LABELS[ch],
                            "status": "failed",
                            "latency_ms": 0,
                            "provider_msg_id": "",
                            "error_summary": "尚未绑定该渠道，请先在「通道绑定」完成绑定。",
                        }
                    )
                    continue
                if b["status"] == "disabled":
                    pre_failed.append(
                        {
                            "channel": ch,
                            "channel_label": PERSONAL_CHANNEL_LABELS[ch],
                            "status": "skipped",
                            "latency_ms": 0,
                            "provider_msg_id": "",
                            "error_summary": "该渠道当前已暂停接收。",
                        }
                    )
                    continue
                runnable.append(
                    {
                        "kind": "personal",
                        "channel": ch,
                        "label": PERSONAL_CHANNEL_LABELS[ch],
                        "binding": b,
                    }
                )

            for slug in explicit_group_slugs:
                g = group_by_slug.get(slug)
                if not g:
                    # Strictly tenant-isolated: unknown or unauthorized group fails with 404 BEFORE quota deduction
                    raise TargetNotFoundError(
                        "未找到指定的群组（请确认群英文标识存在且属于当前账号）。",
                        404,
                    )
                if g["status"] == "disabled":
                    pre_failed.append(
                        {
                            "channel": f"group:{slug}",
                            "channel_label": f"{PLATFORM_LABELS.get(g['platform'], '群组')} · {g['name']}",
                            "status": "skipped",
                            "latency_ms": 0,
                            "provider_msg_id": "",
                            "error_summary": "该群组推送当前已暂停。",
                        }
                    )
                    continue
                runnable.append(
                    {
                        "kind": "group",
                        "channel": f"group:{slug}",
                        "label": f"{PLATFORM_LABELS.get(g['platform'], '群组')} · {g['name']}",
                        "group": g,
                    }
                )

        return runnable, pre_failed

    def _target_secrets(self, target: Dict[str, Any]) -> List[str]:
        """Collect only the credentials relevant to this single delivery target (zero cross-tenant scan)."""
        secrets_list: List[str] = []
        if target["kind"] == "personal":
            ch = str(target["channel"])
            prov = "smtp" if ch == "email" else ch
            secrets_list.extend(self.db.get_provider_secrets(prov))
        else:
            grp = target["group"]
            for field in ("webhook_url", "secret"):
                val = str(grp.get(field) or "")
                if len(val) >= 8:
                    secrets_list.append(val)
            if grp.get("platform") == "feishu_group":
                secrets_list.extend(self.db.get_provider_secrets("feishu"))
        return secrets_list

    def _deliver_single(
        self,
        user_id: int,
        target: Dict[str, Any],
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        start = time.monotonic()
        key = target["channel"]
        personal = target["kind"] == "personal"
        redact = self._target_secrets(target)
        error = receipt = ""
        try:
            budget.timeout()
            if personal:
                channel = {"wecom": self.wecom, "dingtalk": self.dingtalk,
                           "feishu": self.feishu, "email": self.email}[key]
                fn, dest = channel.send_message, str(target["binding"]["target_id"])
            else:
                fn, dest = self.groups.send_to_group, target["group"]
            needs_encoding = bool(media_items and key != "email")
            if needs_encoding and not _ENCODING_SLOTS.acquire(timeout=budget.timeout()):
                raise TimeoutError()
            try:
                result = fn(dest, title, content, media_items, budget=budget)
            finally:
                if needs_encoding:
                    _ENCODING_SLOTS.release()
            receipt = str(result["provider_msg_id"])
            status = "sent"
        except PartialDeliveryError as exc:
            status, receipt, error = "partial", ",".join(exc.confirmed_receipts), str(exc)
        except Exception as exc:
            if is_unconfirmed(exc):
                status, error = "unconfirmed", "平台未返回明确确认，接收情况待核实，请勿重复发送。"
            else:
                status, error = "failed", redact_secrets(str(exc), extra_secrets=redact)[:280]

        # A slow auxiliary write must not obscure a completed delivery.
        budget.final_result = {"channel": key, "channel_label": target["label"], "status": status,
                               "latency_ms": int((time.monotonic() - start) * 1000),
                               "provider_msg_id": receipt, "error_summary": error}
        if status in ("sent", "failed") and not budget.is_expired():
            wait_ms = min(50, int(budget.remaining() * 1000))
            if personal:
                auxiliary_write(self.db.record_binding_result, user_id, key, status == "sent", error, wait_ms)
            else:
                auxiliary_write(self.db.record_group_result, user_id, int(target["group"]["id"]), status == "sent", error, wait_ms)
        return budget.final_result

    def retain_late_receipts(self, message_id, futures, enqueue):
        # Attach only after finalization has replaced pending rows. Do not change the
        # reported status or binding, even if the last transmission returned late.
        def capture(future):
            if future.cancelled() or future.exception() is not None:
                return
            result = future.result()
            if result["provider_msg_id"]:
                # Already-finished futures run this callback inline, including in the HTTP thread.
                enqueue(message_id, result["channel"], result["provider_msg_id"])
        for future in futures:
            future.add_done_callback(capture)

    def fanout(
        self,
        user_id: int,
        runnable: List[Dict[str, Any]],
        pre_failed: List[Dict[str, Any]],
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, deadline: Optional[float] = None, lease: Optional[MediaLease] = None,
        late_futures: Optional[List] = None,
    ) -> Tuple[str, List[Dict[str, Any]]]:
        deliveries = list(pre_failed)
        start = time.monotonic()
        end = min(start + min(self.channel_timeout, DEFAULT_CHANNEL_TIMEOUT_SECONDS), deadline or float("inf"))
        work = {}
        for target in runnable:
            budget = DeliveryBudget(end)
            fut = self._executor.submit(self._deliver_single, user_id, target, title, content, media_items, budget)
            if lease:
                lease.track(fut)
            work[fut] = (target, budget)
        done, pending = concurrent.futures.wait(work, timeout=max(0, end - time.monotonic()))
        for fut in pending:
            if work[fut][1].final_result is not None:
                continue
            work[fut][1].cancelled.set()
            fut.cancel()
        for fut, (target, budget) in work.items():
            if fut in done:
                try:
                    deliveries.append(fut.result())
                    continue
                except Exception:
                    pass
            if budget.final_result is not None and not budget.cancelled.is_set():
                deliveries.append(budget.final_result)
                continue
            if late_futures is not None:
                late_futures.append(fut)
            ids = list(budget.confirmed_receipts)
            deliveries.append({
                "channel": target["channel"], "channel_label": target["label"],
                "status": "partial" if ids else "unconfirmed",
                "latency_ms": int((time.monotonic() - start) * 1000),
                "provider_msg_id": ",".join(ids),
                "error_summary": "未能及时取得完整回执，接收情况待核实，请勿重发。",
            })

        states = {d["status"] for d in deliveries}
        if states == {"sent"}:
            overall = "sent"
        elif states & {"sent", "partial"}:
            overall = "partial"
        elif "unconfirmed" in states:
            overall = "unconfirmed"
        else:
            overall = "failed"
        return overall, deliveries

    def self_test_provider(self, provider: str) -> Dict[str, Any]:
        if provider == "wecom":
            return self.wecom.self_test()
        if provider == "dingtalk":
            return self.dingtalk.self_test()
        if provider == "feishu":
            return self.feishu.self_test()
        if provider == "smtp":
            return self.email.self_test()
        raise ValueError(f"未知底座类型：{provider}")


__all__ = [
    "ChannelDispatcher",
    "EmailError",
    "GroupValidationError",
    "PERSONAL_CHANNEL_LABELS",
    "TargetNotFoundError",
]
