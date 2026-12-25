"""Feishu channel: Event v2.0 callback (with optional AES-256-CBC), OAuth bind, native image cards & quota tracking."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from crypto_util import (
    InvalidToken,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    mask_value,
    pkcs7_pad,
    pkcs7_unpad,
    redact_secrets,
)
from db import DEFAULT_BASE_URL, Database
from channels.http_client import (
    HttpClient, DeliveryBudget, media_bytes, require_success, track_delivery,
    TokenCache, require_id, auxiliary_write,
)

FEISHU_API_BASE = "https://open.feishu.cn"
BIND_CODE_RE = re.compile(r"(?:绑定\s*)?(\d{6})(?!\d)")


class FeishuCryptoError(Exception):
    """Raised on Feishu callback decryption or verification token mismatch."""


def encrypt_feishu_event(encrypt_key: str, payload: Dict[str, Any], iv: Optional[bytes] = None) -> str:
    """Encrypt a Feishu event payload using SHA256(encrypt_key) + AES-256-CBC (16-byte PKCS#7)."""
    key = hashlib.sha256(encrypt_key.encode("utf-8")).digest()
    use_iv = iv if (iv is not None and len(iv) == 16) else os.urandom(16)
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = aes_cbc_encrypt(key, use_iv, pkcs7_pad(raw, block_size=16))
    return base64.b64encode(use_iv + ct).decode("ascii")


def decrypt_feishu_event(encrypt_key: str, encrypt_b64: str) -> Dict[str, Any]:
    """Decrypt Feishu AES-256-CBC event body."""
    if not encrypt_key:
        raise FeishuCryptoError("missing encrypt_key")
    key = hashlib.sha256(encrypt_key.encode("utf-8")).digest()
    try:
        raw = base64.b64decode(encrypt_b64)
        if len(raw) < 32:
            raise FeishuCryptoError("ciphertext too short")
        iv, ct = raw[:16], raw[16:]
        plain = pkcs7_unpad(aes_cbc_decrypt(key, iv, ct), block_size=16)
        data = json.loads(plain.decode("utf-8"))
        if not isinstance(data, dict):
            raise FeishuCryptoError("decrypted event must be JSON object")
        return data
    except (InvalidToken, ValueError, json.JSONDecodeError) as exc:
        raise FeishuCryptoError("failed to decrypt Feishu event") from exc


class FeishuChannel(TokenCache):
    """Handles Feishu tenant tokens, callbacks, OAuth consent, image uploads, and monthly quota tracking."""

    def __init__(self, db: Database, http_client: Optional[HttpClient] = None) -> None:
        self.db = db
        self.http = http_client or HttpClient()
        self._lock = threading.Lock()
        self._token_cache: Dict[str, Tuple[str, float]] = {}

    def get_tenant_access_token(self, cfg: Dict[str, Any], force_refresh: bool = False, *, budget: Optional[DeliveryBudget] = None) -> str:
        app_id = str(cfg.get("app_id", "")).strip()
        app_secret = str(cfg.get("app_secret", "")).strip()
        if not app_id or not app_secret:
            raise RuntimeError("飞书底座尚未配置 App ID 或 App Secret。")
        cache_key = f"{app_id}:{hashlib.sha256(app_secret.encode('utf-8')).hexdigest()[:12]}"
        now = time.time()
        cache, cached = self.lookup_token(cache_key, now)
        if not force_refresh and cached:
            return cached[0]

        _, data = self.http.request_json(
            "POST",
            f"{FEISHU_API_BASE}/open-apis/auth/v3/tenant_access_token/internal",
            json_body={"app_id": app_id, "app_secret": app_secret},
            timeout=10.0, budget=budget,
        )
        auxiliary_write(self.db.increment_monthly_quota, "feishu_calls", 1)
        require_success(data, "code")
        token = require_id(data, "tenant_access_token")
        expire = int(data.get("expire", 7200))
        self.store_token(cache, cache_key, token, now + expire)
        return token

    def upload_image_key(self, data_bytes: bytes, mime_type: str, ext: str, *, budget: Optional[DeliveryBudget] = None) -> str:
        """Upload an image to Feishu im/v1/images and return image_key (also reused by Feishu groups)."""
        prov = self.db.get_provider_config("feishu")
        if not prov["enabled"]:
            raise RuntimeError("站长尚未启用飞书底座配置。")
        cfg = prov["config"]
        token = self.get_tenant_access_token(cfg, budget=budget)
        st, res = self.http.post_multipart_json(
            f"{FEISHU_API_BASE}/open-apis/im/v1/images",
            fields={"image_type": "message"},
            files=[("image", f"notify{ext}", mime_type, data_bytes)],
            headers={"Authorization": f"Bearer {token}"},
            timeout=15.0, budget=budget,
        )
        auxiliary_write(self.db.increment_monthly_quota, "feishu_calls", 1)
        require_success(res, "code")
        return require_id(res.get("data"), "image_key")

    def self_test(self) -> Dict[str, Any]:
        prov = self.db.get_provider_config("feishu")
        cfg = prov["config"]
        t0 = time.monotonic()
        self.get_tenant_access_token(cfg, force_refresh=True)
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": True, "latency_ms": ms, "message": f"飞书底座鉴权通过（耗时 {ms}ms）。"}

    # ------------------------------------------------------------------
    # Event v2.0 Callback + url_verification
    # ------------------------------------------------------------------

    def handle_event_callback(self, body_dict: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
        prov = self.db.get_provider_config("feishu")
        if not prov["enabled"]:
            return 403, {"ok": False, "error": "飞书底座尚未启用"}
        cfg = prov["config"]
        expected_vtoken = str(cfg.get("verification_token", "")).strip()
        encrypt_key = str(cfg.get("encrypt_key", "")).strip()
        if not expected_vtoken:
            return 403, {"ok": False, "error": "飞书底座未配置 Verification Token"}

        payload = body_dict
        if encrypt_key:
            enc_val = body_dict.get("encrypt")
            if not isinstance(enc_val, str) or not enc_val.strip():
                return 403, {"ok": False, "error": "已配置 Encrypt Key，拒绝明文飞书回调"}
            try:
                payload = decrypt_feishu_event(encrypt_key, enc_val)
            except FeishuCryptoError:
                return 403, {"ok": False, "error": "飞书回调解密失败"}
        elif "encrypt" in body_dict:
            return 403, {"ok": False, "error": "未配置 Encrypt Key，拒绝解密"}

        # 1. URL verification challenge (fail-closed verification_token check)
        if payload.get("type") == "url_verification":
            provided_token = str(payload.get("token") or "")
            if not provided_token or not hmac.compare_digest(provided_token, expected_vtoken):
                return 403, {"ok": False, "error": "verification_token 校验失败"}
            return 200, {"challenge": str(payload.get("challenge", ""))}

        # 2. Event v2.0 verification token check (unconditional fail-closed)
        header = payload.get("header") if isinstance(payload.get("header"), dict) else {}
        provided_token = str(header.get("token") or payload.get("token") or "")
        if not provided_token or not hmac.compare_digest(provided_token, expected_vtoken):
            return 403, {"ok": False, "error": "verification_token 校验失败"}

        event_id = str(header.get("event_id") or "").strip()
        if not event_id:
            return 400, {"ok": False, "error": "缺少飞书事件 event_id"}
        if not self.db.claim_callback_event("feishu", event_id):
            return 200, {"ok": True, "deduplicated": True}

        event_type = str(header.get("event_type") or "")
        if event_type == "im.message.receive_v1":
            event = payload.get("event") if isinstance(payload.get("event"), dict) else {}
            sender = event.get("sender") if isinstance(event.get("sender"), dict) else {}
            sender_id = sender.get("sender_id") if isinstance(sender.get("sender_id"), dict) else {}
            open_id = str(sender_id.get("open_id") or "").strip()
            message = event.get("message") if isinstance(event.get("message"), dict) else {}
            chat_type = str(message.get("chat_type") or "").strip().lower()
            message_type = str(message.get("message_type") or "text").strip().lower()
            if chat_type != "p2p" or message_type != "text":
                return 200, {"ok": True, "ignored": True}
            raw_content = str(message.get("content") or "")
            text = raw_content
            try:
                parsed_content = json.loads(raw_content)
                if isinstance(parsed_content, dict):
                    text = str(parsed_content.get("text") or "")
            except Exception:
                pass
            # Strip Feishu @mention placeholders like @_user_1
            clean_text = re.sub(r"@_user_\d+\s*", "", text).strip()

            if open_id:
                m = BIND_CODE_RE.search(clean_text)
                if m:
                    code = m.group(1)
                    label = f"飞书单聊 · {mask_value(open_id, head=5, tail=4)}"
                    bind_status, bound = self.db.consume_code_challenge_guarded(
                        "feishu", open_id, code, open_id, label
                    )
                    if bind_status == "ok" and bound:
                        self._send_text_best_effort(
                            open_id,
                            f"绑定成功！账号 {bound['username']} 已开启飞书单聊通知，后续将直接收到图文卡片与原图。",
                        )
                        return 200, {"ok": True, "bound": True}
                    if bind_status == "rate_limited":
                        self._send_text_best_effort(
                            open_id,
                            "确认码尝试次数过多，请 10 分钟后再试。",
                        )
                        return 200, {"ok": True, "bound": False, "rate_limited": True}
                    self._send_text_best_effort(
                        open_id,
                        "确认码无效或已过期，请回到网页端重新生成 6 位确认码后再发一次。",
                    )
                    return 200, {"ok": True, "bound": False}

        return 200, {"ok": True}

    def _send_text_best_effort(self, open_id: str, text: str) -> None:
        prov = self.db.get_provider_config("feishu")
        if not prov["enabled"]:
            return
        try:
            token = self.get_tenant_access_token(prov["config"])
            self.http.request_json(
                "POST",
                f"{FEISHU_API_BASE}/open-apis/im/v1/messages?receive_id_type=open_id",
                headers={"Authorization": f"Bearer {token}"},
                json_body={
                    "receive_id": open_id,
                    "msg_type": "text",
                    "content": json.dumps({"text": text}, ensure_ascii=False),
                },
                timeout=8.0,
            )
            auxiliary_write(self.db.increment_monthly_quota, "feishu_calls", 1)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Feishu OAuth Consent Binding (CSRF-Bound Signed State)
    # ------------------------------------------------------------------

    def build_oauth_authorize_url(self, user_id: int, session_id: str) -> Optional[str]:
        prov = self.db.get_provider_config("feishu")
        if not prov["enabled"]:
            return None
        app_id = str(prov["config"].get("app_id", "")).strip()
        if not app_id or not session_id:
            return None
        base_url = self.db.get_setting("base_url", DEFAULT_BASE_URL).rstrip("/")
        redirect_uri = f"{base_url}/callbacks/feishu/oauth"
        state = self.db.secret_box.sign_payload(
            {
                "kind": "feishu_oauth",
                "uid": user_id,
                "sid": session_id,
                "exp": int(time.time()) + 900,
                "nonce": secrets.token_urlsafe(12),
            }
        )
        self.db.create_token_challenge(user_id, "feishu_oauth", state, target_hint=session_id, ttl_seconds=900)
        params = urllib.parse.urlencode(
            {
                "app_id": app_id,
                "redirect_uri": redirect_uri,
                "state": state,
                "response_type": "code",
            }
        )
        return f"{FEISHU_API_BASE}/open-apis/authen/v1/authorize?{params}"

    def handle_oauth_callback(
        self, code: str, state: str, current_session: Optional[Dict[str, Any]]
    ) -> Tuple[bool, str]:
        if not code or not state:
            return False, "缺少飞书授权参数（code 或 state）。"
        if not current_session or not isinstance(current_session.get("user"), dict):
            return False, "请先在当前浏览器登录账号后再完成飞书授权。"
        try:
            payload = self.db.secret_box.verify_signed_payload(state)
        except InvalidToken:
            return False, "飞书授权链接已过期或签名无效，请回到页面重新发起授权。"
        if payload.get("kind") != "feishu_oauth":
            return False, "授权状态类型不匹配。"
        uid = int(payload.get("uid", 0))
        expected_sid = str(payload.get("sid") or "")
        current_uid = int(current_session["user"].get("id", 0))
        current_sid = str(current_session.get("token_hash") or "")
        if uid != current_uid or not expected_sid or not current_sid or not hmac.compare_digest(expected_sid, current_sid):
            return False, "授权状态与当前登录会话不一致，请在本浏览器重新发起飞书授权。"

        prov = self.db.get_provider_config("feishu")
        if not prov["enabled"]:
            return False, "站长尚未启用飞书底座配置。"

        # Atomically consume single-use state challenge BEFORE calling any external Feishu OAuth API
        consumed = self.db.consume_oauth_state_challenge(
            "feishu_oauth",
            state,
            expected_user_id=uid,
        )
        if not consumed:
            return False, "该授权链接已被使用或已过期，请返回通知站重新发起。"

        cfg = prov["config"]
        secret = str(cfg.get("app_secret", ""))
        try:
            budget = DeliveryBudget(time.monotonic() + 15.0)
            tenant_token = self.get_tenant_access_token(cfg, budget=budget)
            st, res = self.http.request_json(
                "POST",
                f"{FEISHU_API_BASE}/open-apis/authen/v1/oidc/access_token",
                headers={"Authorization": f"Bearer {tenant_token}"},
                json_body={"grant_type": "authorization_code", "code": code},
                timeout=10.0, budget=budget,
            )
            auxiliary_write(self.db.increment_monthly_quota, "feishu_calls", 1)
            data = res.get("data") if isinstance(res.get("data"), dict) else {}
            user_access_token = str(data.get("access_token") or "")
            open_id = str(data.get("open_id") or "")
            name = str(data.get("name") or "")
            if not open_id and user_access_token:
                st2, res2 = self.http.request_json(
                    "GET",
                    f"{FEISHU_API_BASE}/open-apis/authen/v1/user_info",
                    headers={"Authorization": f"Bearer {user_access_token}"},
                    timeout=10.0, budget=budget,
                )
                auxiliary_write(self.db.increment_monthly_quota, "feishu_calls", 1)
                if st2 == 200 and int(res2.get("code", -1)) == 0:
                    uinfo = res2.get("data") if isinstance(res2.get("data"), dict) else {}
                    open_id = str(uinfo.get("open_id") or "")
                    name = str(uinfo.get("name") or "")
            budget.timeout()
            if st != 200 or int(res.get("code", -1)) != 0 or not open_id:
                err = redact_secrets(res.get("msg", f"HTTP {st}"), extra_secrets=(secret, tenant_token))
                return False, f"换取飞书用户身份失败：{err}"
        except Exception as exc:
            return False, f"飞书授权校验失败：{redact_secrets(str(exc), extra_secrets=(secret,))}"

        label = f"飞书单聊 · {name or mask_value(open_id, head=5, tail=4)}"
        self.db.upsert_user_binding(uid, "feishu", open_id, label)
        return True, f"飞书账号（{label}）已完成同意绑定，可直接返回页面测试推送。"

    # ------------------------------------------------------------------
    # Outbound Native Image Interactive Card Delivery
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
        prov = self.db.get_provider_config("feishu")
        if not prov["enabled"]:
            raise RuntimeError("站长尚未启用飞书底座配置。")
        cfg = prov["config"]
        token = self.get_tenant_access_token(cfg, budget=budget)

        img_keys: List[str] = []
        for item in media_items:
            img_keys.append(
                self.upload_image_key(
                    media_bytes(item),
                    item.get("mime_type", "image/png"),
                    item.get("ext", ".png"), budget=budget,
                )
            )

        elements: List[Dict[str, Any]] = []
        if content:
            elements.append({"tag": "markdown", "content": content})
        for idx, img_key in enumerate(img_keys):
            alt_text = str(media_items[idx].get("description") or f"通知附图 {idx + 1}")
            elements.append(
                {
                    "tag": "img",
                    "img_key": img_key,
                    "alt": {"tag": "plain_text", "content": alt_text[:100]},
                }
            )
        if not elements:
            elements.append({"tag": "markdown", "content": title})

        card = {
            "config": {"wide_screen_mode": True},
            "header": {
                "title": {"tag": "plain_text", "content": title[:120]},
                "template": "blue",
            },
            "elements": elements,
        }

        st, res = self.http.request_json(
            "POST",
            f"{FEISHU_API_BASE}/open-apis/im/v1/messages?receive_id_type=open_id",
            headers={"Authorization": f"Bearer {token}"},
            json_body={
                "receive_id": target_id,
                "msg_type": "interactive",
                "content": json.dumps(card, ensure_ascii=False),
            },
            timeout=10.0, budget=budget,
        )
        require_success(res, "code")
        msg_id = require_id(res.get("data"), "message_id")
        budget.confirmed_receipts.append(msg_id)
        auxiliary_write(self.db.increment_monthly_quota, "feishu_calls", 1)
        return {"provider_msg_id": msg_id, "image_keys": img_keys}
