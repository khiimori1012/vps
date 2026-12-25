"""Multi-group push channel (AC-11): DingTalk group, Feishu group, WeCom internal group."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from db import VALID_GROUP_PLATFORMS, Database
from channels.feishu import FeishuChannel
from channels.http_client import (
    HttpClient, DeliveryBudget, media_bytes, require_success, track_delivery,
    compose_text_with_reserved_links, UnconfirmedDeliveryError,
)

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
FEISHU_HOOK_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{6,128}$")
WECOM_GROUP_NATIVE_IMAGE_MAX_BYTES = 2 * 1024 * 1024

PLATFORM_LABELS = {
    "dingtalk_group": "钉钉群",
    "feishu_group": "飞书群",
    "wecom_group": "企业微信内部群",
}


class GroupValidationError(Exception):
    """Raised when group slug, platform, or webhook URL fails strict validation."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def validate_group_slug(slug: str) -> str:
    s = (slug or "").strip().lower()
    if not SLUG_RE.fullmatch(s):
        raise GroupValidationError("群英文标识（slug）需为 2~32 位小写字母、数字或短横线，且以字母或数字开头。", 400)
    return s


def validate_group_platform(platform: str) -> str:
    p = (platform or "").strip().lower()
    if p not in VALID_GROUP_PLATFORMS:
        raise GroupValidationError("不支持的群平台，仅支持钉钉群、飞书群或企业微信内部群（不支持普通个人微信群）。", 400)
    return p


def validate_group_webhook_url(platform: str, webhook_url: str) -> str:
    """Strictly enforce official HTTPS webhook allowlist (SSRF defense, AC-11)."""
    plat = validate_group_platform(platform)
    raw = (webhook_url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", " ", "\t")):
        raise GroupValidationError("群机器人 Webhook 地址不能为空且不能包含空白字符。", 400)

    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise GroupValidationError("安全限制：群机器人地址必须使用 HTTPS 协议。", 400)
    if parsed.username is not None or parsed.password is not None:
        raise GroupValidationError("安全限制：群机器人地址不允许包含认证凭据。", 400)
    try:
        port = parsed.port
    except ValueError as exc:
        raise GroupValidationError("群机器人地址端口无效。", 400) from exc
    if port not in (None, 443):
        raise GroupValidationError("安全限制：群机器人地址仅允许标准 443 端口。", 400)
    if parsed.fragment:
        raise GroupValidationError("群机器人地址不允许包含锚点片段。", 400)

    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    if ".." in path or "//" in path:
        raise GroupValidationError("群机器人地址路径非法。", 400)
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)

    if plat == "dingtalk_group":
        token_vals = qs.get("access_token", [])
        if host != "oapi.dingtalk.com" or path != "/robot/send" or not token_vals or len(token_vals[0]) < 8:
            raise GroupValidationError(
                "钉钉群机器人地址仅允许官方 https://oapi.dingtalk.com/robot/send?access_token=... 链接。",
                400,
            )
    elif plat == "feishu_group":
        prefix = "/open-apis/bot/v2/hook/"
        suffix = path[len(prefix) :] if path.startswith(prefix) else ""
        if (
            host not in ("open.feishu.cn", "open.larksuite.com")
            or not path.startswith(prefix)
            or not FEISHU_HOOK_TOKEN_RE.fullmatch(suffix)
        ):
            raise GroupValidationError(
                "飞书群机器人地址仅允许官方 https://open.feishu.cn/open-apis/bot/v2/hook/... 或 larksuite 官方链接。",
                400,
            )
    elif plat == "wecom_group":
        key_vals = qs.get("key", [])
        if host != "qyapi.weixin.qq.com" or path != "/cgi-bin/webhook/send" or not key_vals or len(key_vals[0]) < 8:
            raise GroupValidationError(
                "企业微信内部群机器人地址仅允许官方 https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=... 链接。",
                400,
            )

    return raw


def mask_group_webhook_url(platform: str, webhook_url: str) -> str:
    parsed = urllib.parse.urlsplit(webhook_url.strip())
    host = (parsed.hostname or "").lower()
    qs = urllib.parse.parse_qs(parsed.query)
    if platform == "dingtalk_group":
        tok = (qs.get("access_token") or [""])[0]
        return f"https://{host}/robot/send?access_token=••••{tok[-4:]}"
    if platform == "feishu_group":
        tail = parsed.path.rsplit("/", 1)[-1]
        return f"https://{host}/open-apis/bot/v2/hook/••••{tail[-4:]}"
    if platform == "wecom_group":
        key = (qs.get("key") or [""])[0]
        return f"https://{host}/cgi-bin/webhook/send?key=••••{key[-4:]}"
    return f"https://{host}/••••"


def compute_dingtalk_group_sign(secret: str, timestamp_ms: Optional[int] = None) -> Tuple[str, str]:
    ts = str(int(time.time() * 1000) if timestamp_ms is None else timestamp_ms)
    string_to_sign = f"{ts}\n{secret}".encode("utf-8")
    digest = hmac.new(secret.encode("utf-8"), string_to_sign, hashlib.sha256).digest()
    sign = urllib.parse.quote_plus(base64.b64encode(digest))
    return ts, sign


def compute_feishu_group_sign(secret: str, timestamp_sec: Optional[int] = None) -> Tuple[str, str]:
    ts = str(int(time.time()) if timestamp_sec is None else timestamp_sec)
    string_to_sign = f"{ts}\n{secret}".encode("utf-8")
    digest = hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
    sign = base64.b64encode(digest).decode("utf-8")
    return ts, sign


class GroupChannel:
    """Delivers text & images to user-configured DingTalk, Feishu, and WeCom internal groups."""

    def __init__(
        self,
        db: Database,
        feishu_channel: FeishuChannel,
        http_client: Optional[HttpClient] = None,
    ) -> None:
        self.db = db
        self.feishu = feishu_channel
        self.http = http_client or HttpClient()

    @track_delivery
    def send_to_group(
        self,
        group: Dict[str, Any],
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        platform = str(group["platform"])
        webhook_url = str(group["webhook_url"])
        secret = str(group.get("secret") or "")
        # Re-validate stored URL right before outbound request (defense in depth)
        validate_group_webhook_url(platform, webhook_url)

        if platform == "dingtalk_group":
            return self._send_dingtalk_group(webhook_url, secret, title, content, media_items, budget=budget)
        if platform == "feishu_group":
            return self._send_feishu_group(webhook_url, secret, title, content, media_items, budget=budget)
        if platform == "wecom_group":
            return self._send_wecom_group(webhook_url, title, content, media_items, budget=budget)
        raise RuntimeError(f"不支持的群平台：{platform}")

    def _send_dingtalk_group(
        self,
        webhook_url: str,
        secret: str,
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        target_url = webhook_url
        if secret:
            ts, sign = compute_dingtalk_group_sign(secret)
            sep = "&" if "?" in target_url else "?"
            target_url = f"{target_url}{sep}timestamp={ts}&sign={sign}"

        links = []
        parts = [f"### {title}"]
        if content:
            parts.append(content)
        for idx, item in enumerate(media_items):
            murl = item["url"]
            alt_text = str(item.get("description") or f"通知附图 {idx + 1}")
            links.append(f"![{alt_text[:100]}]({murl})\n[查看原图 {idx + 1}（限时安全链接）]({murl})")

        st, res = self.http.request_json(
            "POST",
            target_url,
            json_body={
                "msgtype": "markdown",
                "markdown": {"title": title[:120], "text": compose_text_with_reserved_links("\n\n".join(parts), links, 6000, 12000)},
            },
            timeout=10.0, budget=budget,
        )
        require_success(res, "errcode")
        return {"provider_msg_id": "dingtalk_group_ok", "mode": "signed_media_link" if media_items else "markdown"}

    def _send_feishu_group(
        self,
        webhook_url: str,
        secret: str,
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        elements: List[Dict[str, Any]] = []
        if content:
            elements.append({"tag": "markdown", "content": content})

        native_uploaded = False
        feishu_ready = self.db.is_provider_ready("feishu")
        fallback_links: List[str] = []

        for idx, item in enumerate(media_items):
            img_key = ""
            if feishu_ready:
                try:
                    img_key = self.feishu.upload_image_key(
                        media_bytes(item), item.get("mime_type", "image/png"), item.get("ext", ".png"), budget=budget
                    )
                    native_uploaded = True
                except (UnconfirmedDeliveryError, TimeoutError):
                    raise
                except Exception:
                    img_key = ""
            if img_key:
                alt_text = str(item.get("description") or f"通知附图 {idx + 1}")
                elements.append(
                    {
                        "tag": "img",
                        "img_key": img_key,
                        "alt": {"tag": "plain_text", "content": alt_text[:100]},
                    }
                )
            else:
                fallback_links.append(f"[查看原图 {idx + 1}（限时加密链接）]({item['url']})")

        if fallback_links:
            elements.append({"tag": "markdown", "content": "\n".join(fallback_links)})
        if not elements:
            elements.append({"tag": "markdown", "content": title})

        body: Dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "config": {"wide_screen_mode": True},
                "header": {
                    "title": {"tag": "plain_text", "content": title[:120]},
                    "template": "blue",
                },
                "elements": elements,
            },
        }
        if secret:
            ts, sign = compute_feishu_group_sign(secret)
            body["timestamp"] = ts
            body["sign"] = sign

        st, res = self.http.request_json("POST", webhook_url, json_body=body, timeout=10.0, budget=budget)
        require_success(res, "code", "StatusCode")
        mode = "native_image_key" if native_uploaded else ("safe_link_fallback" if media_items else "card")
        return {"provider_msg_id": "feishu_group_ok", "mode": mode}

    def _send_wecom_group(
        self,
        webhook_url: str,
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        oversize_links: List[str] = []
        sent_native_images = 0

        for idx, item in enumerate(media_items):
            budget.step = f"发送第 {idx + 1} 张图"
            budget.timeout()
            if item.get("size_bytes", len(item.get("data", b""))) <= WECOM_GROUP_NATIVE_IMAGE_MAX_BYTES:
                data = media_bytes(item)
                b64 = base64.b64encode(data).decode("ascii")
                md5_hex = hashlib.md5(data).hexdigest()
                st_i, res_i = self.http.request_json(
                    "POST",
                    webhook_url,
                    json_body={
                        "msgtype": "image",
                        "image": {"base64": b64, "md5": md5_hex},
                    },
                    timeout=12.0, budget=budget,
                )
                require_success(res_i, "errcode")
                budget.confirmed_receipts.append(str(res_i.get("msgid") or f"wecom_group_image_{idx+1}_ok"))
                sent_native_images += 1
            else:
                oversize_links.append(f"- [查看高清原图 {idx + 1}（超过 2MB，限时安全链接）]({item['url']})")

        md_parts = [f"**{title}**"]
        if content:
            md_parts.append(content)
        budget.step = "发送正文"
        st_m, res_m = self.http.request_json(
            "POST",
            webhook_url,
            json_body={
                "msgtype": "markdown",
                "markdown": {"content": compose_text_with_reserved_links("\n\n".join(md_parts), oversize_links, 4096, 4096)},
            },
            timeout=10.0, budget=budget,
        )
        require_success(res_m, "errcode")
        budget.confirmed_receipts.append(str(res_m.get("msgid") or "wecom_group_ok"))
        mode = (
            "native_base64_and_fallback"
            if (sent_native_images and oversize_links)
            else ("native_base64" if sent_native_images else ("safe_link_fallback" if oversize_links else "markdown"))
        )
        return {"provider_msg_id": ",".join(budget.confirmed_receipts), "mode": mode}
