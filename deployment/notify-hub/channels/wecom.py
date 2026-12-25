"""WeCom (Personal WeChat Plugin) channel: WXBizMsgCrypt + native image upload & send."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import struct
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from crypto_util import (
    InvalidToken,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    mask_value,
    pkcs7_pad,
    pkcs7_unpad,
)
from db import Database
from channels.http_client import (
    HttpClient, DeliveryBudget, media_bytes, require_success, track_delivery,
    TokenCache, require_id, compose_text_with_reserved_links,
)

WECOM_API_BASE = "https://qyapi.weixin.qq.com"
BIND_CODE_RE = re.compile(r"(?:绑定\s*)?(\d{6})(?!\d)")


class WeComCryptoError(Exception):
    """Raised when WXBizMsgCrypt signature, decryption, or corp_id validation fails."""


class WXBizMsgCrypt:
    """Exact WeCom callback signature & AES-256-CBC (32-byte PKCS#7) implementation."""

    def __init__(self, token: str, encoding_aes_key: str, corp_id: str) -> None:
        self.token = (token or "").strip()
        self.corp_id = (corp_id or "").strip()
        aes_b64 = (encoding_aes_key or "").strip()
        if not self.token or not self.corp_id or len(aes_b64) != 43:
            raise WeComCryptoError("invalid WeCom callback crypto configuration")
        try:
            self.aes_key = base64.b64decode(aes_b64 + "=")
        except Exception as exc:
            raise WeComCryptoError("invalid encoding_aes_key base64") from exc
        if len(self.aes_key) != 32:
            raise WeComCryptoError("decoded encoding_aes_key must be 32 bytes")
        self.iv = self.aes_key[:16]

    def compute_signature(self, timestamp: str, nonce: str, encrypt: str) -> str:
        parts = sorted([self.token, str(timestamp), str(nonce), str(encrypt)])
        return hashlib.sha1("".join(parts).encode("utf-8")).hexdigest()

    def verify_signature(self, msg_signature: str, timestamp: str, nonce: str, encrypt: str) -> bool:
        expected = self.compute_signature(timestamp, nonce, encrypt)
        return hmac.compare_digest(expected, (msg_signature or "").strip())

    def decrypt_str(self, encrypt_b64: str) -> str:
        try:
            cipher_bytes = base64.b64decode(encrypt_b64)
            padded = aes_cbc_decrypt(self.aes_key, self.iv, cipher_bytes)
            plain = pkcs7_unpad(padded, block_size=32)
        except (InvalidToken, ValueError) as exc:
            raise WeComCryptoError("failed to decrypt WeCom payload") from exc
        if len(plain) < 20:
            raise WeComCryptoError("decrypted payload too short")
        msg_len = struct.unpack("!I", plain[16:20])[0]
        if 20 + msg_len > len(plain):
            raise WeComCryptoError("invalid embedded message length")
        xml_bytes = plain[20 : 20 + msg_len]
        received_corp_id = plain[20 + msg_len :].decode("utf-8", errors="strict")
        if not hmac.compare_digest(received_corp_id, self.corp_id):
            raise WeComCryptoError("corp_id mismatch")
        return xml_bytes.decode("utf-8")

    def encrypt_str(self, plaintext: str, random16: Optional[bytes] = None) -> str:
        msg_bytes = plaintext.encode("utf-8")
        corp_bytes = self.corp_id.encode("utf-8")
        prefix = random16 if (random16 is not None and len(random16) == 16) else os.urandom(16)
        raw = prefix + struct.pack("!I", len(msg_bytes)) + msg_bytes + corp_bytes
        padded = pkcs7_pad(raw, block_size=32)
        cipher_bytes = aes_cbc_encrypt(self.aes_key, self.iv, padded)
        return base64.b64encode(cipher_bytes).decode("ascii")

    def verify_url(self, msg_signature: str, timestamp: str, nonce: str, echostr: str) -> str:
        if not self.verify_signature(msg_signature, timestamp, nonce, echostr):
            raise WeComCryptoError("signature verification failed")
        return self.decrypt_str(echostr)

    def decrypt_xml(self, post_xml: str, msg_signature: str, timestamp: str, nonce: str) -> str:
        root = _safe_parse_xml(post_xml)
        enc_el = root.find("Encrypt")
        if enc_el is None or not enc_el.text:
            raise WeComCryptoError("missing Encrypt element")
        encrypt_b64 = enc_el.text.strip()
        if not self.verify_signature(msg_signature, timestamp, nonce, encrypt_b64):
            raise WeComCryptoError("signature verification failed")
        return self.decrypt_str(encrypt_b64)

    def encrypt_reply_xml(self, reply_xml: str, timestamp: str, nonce: str) -> str:
        enc_b64 = self.encrypt_str(reply_xml)
        sig = self.compute_signature(timestamp, nonce, enc_b64)
        return (
            "<xml>"
            f"<Encrypt><![CDATA[{enc_b64}]]></Encrypt>"
            f"<MsgSignature><![CDATA[{sig}]]></MsgSignature>"
            f"<TimeStamp>{timestamp}</TimeStamp>"
            f"<Nonce><![CDATA[{nonce}]]></Nonce>"
            "</xml>"
        )


def _safe_parse_xml(xml_text: str) -> ET.Element:
    upper = xml_text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise WeComCryptoError("XML DOCTYPE/ENTITY declarations are forbidden")
    try:
        return ET.fromstring(xml_text.encode("utf-8"))
    except ET.ParseError as exc:
        raise WeComCryptoError("invalid XML payload") from exc


def _cdata_escape(text: str) -> str:
    return text.replace("]]>", "]]]]><![CDATA[>")


class WeComChannel(TokenCache):
    """Handles WeCom token caching, callbacks, self-test, and native image delivery."""

    def __init__(self, db: Database, http_client: Optional[HttpClient] = None) -> None:
        self.db = db
        self.http = http_client or HttpClient()
        self._lock = threading.Lock()
        self._token_cache: Dict[str, Tuple[str, float]] = {}

    def _get_crypt(self) -> WXBizMsgCrypt:
        prov = self.db.get_provider_config("wecom")
        cfg = prov["config"]
        return WXBizMsgCrypt(
            token=str(cfg.get("callback_token", "")),
            encoding_aes_key=str(cfg.get("encoding_aes_key", "")),
            corp_id=str(cfg.get("corp_id", "")),
        )

    def get_access_token(self, cfg: Dict[str, Any], force_refresh: bool = False, *, budget: Optional[DeliveryBudget] = None) -> str:
        corp_id = str(cfg.get("corp_id", "")).strip()
        secret = str(cfg.get("corp_secret", "")).strip()
        if not corp_id or not secret:
            raise RuntimeError("企业微信底座尚未配置 CorpID 或 Secret。")
        cache_key = f"{corp_id}:{hashlib.sha256(secret.encode('utf-8')).hexdigest()[:12]}"
        now = time.time()
        cache, cached = self.lookup_token(cache_key, now)
        if not force_refresh and cached:
            return cached[0]

        query = urllib.parse.urlencode({"corpid": corp_id, "corpsecret": secret})
        _, data = self.http.request_json("GET", f"{WECOM_API_BASE}/cgi-bin/gettoken?{query}", timeout=10.0, budget=budget)
        require_success(data, "errcode")
        token = require_id(data, "access_token")
        expires_in = int(data.get("expires_in", 7200))
        self.store_token(cache, cache_key, token, now + expires_in)
        return token

    def self_test(self) -> Dict[str, Any]:
        prov = self.db.get_provider_config("wecom")
        cfg = prov["config"]
        t0 = time.monotonic()
        self.get_access_token(cfg, force_refresh=True)
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": True, "latency_ms": ms, "message": f"企业微信底座鉴权通过（耗时 {ms}ms）。"}

    def handle_get_callback(self, query: Dict[str, str]) -> Tuple[int, str, str]:
        try:
            crypt = self._get_crypt()
            plain = crypt.verify_url(
                query.get("msg_signature", ""),
                query.get("timestamp", ""),
                query.get("nonce", ""),
                query.get("echostr", ""),
            )
            return 200, "text/plain; charset=utf-8", plain
        except WeComCryptoError:
            return 403, "text/plain; charset=utf-8", "invalid signature"

    def handle_post_callback(self, query: Dict[str, str], body_text: str) -> Tuple[int, str, str]:
        try:
            crypt = self._get_crypt()
            timestamp = query.get("timestamp", str(int(time.time())))
            nonce = query.get("nonce", "0")
            inner_xml = crypt.decrypt_xml(body_text, query.get("msg_signature", ""), timestamp, nonce)
            root = _safe_parse_xml(inner_xml)
        except WeComCryptoError:
            return 403, "text/plain; charset=utf-8", "invalid signature"

        from_user = (root.findtext("FromUserName") or "").strip()
        to_user = (root.findtext("ToUserName") or "").strip()
        msg_type = (root.findtext("MsgType") or "").strip().lower()
        content = (root.findtext("Content") or "").strip()
        msg_id = (root.findtext("MsgId") or "").strip()
        create_time = (root.findtext("CreateTime") or "").strip()
        event_id = msg_id or f"{from_user}:{create_time}:{msg_type}"

        if not self.db.claim_callback_event("wecom", event_id):
            return 200, "text/plain; charset=utf-8", "success"

        reply_text = "请发送网页端生成的 6 位绑定确认码（例如：绑定 482913）。"
        if msg_type == "text" and from_user:
            match = BIND_CODE_RE.search(content)
            if match:
                code = match.group(1)
                label = f"个人微信 · {mask_value(from_user, head=3, tail=3)}"
                bind_status, bound = self.db.consume_code_challenge_guarded(
                    "wecom", from_user, code, from_user, label
                )
                if bind_status == "ok" and bound:
                    reply_text = f"绑定成功！账号 {bound['username']} 已开启微信通知，后续将直接在此窗口接收文字与原图。"
                elif bind_status == "rate_limited":
                    reply_text = "确认码尝试次数过多，请 10 分钟后再试。"
                else:
                    reply_text = "确认码无效或已过期，请回到网页端重新生成 6 位确认码后再发一次。"

        reply_xml = (
            "<xml>"
            f"<ToUserName><![CDATA[{_cdata_escape(from_user)}]]></ToUserName>"
            f"<FromUserName><![CDATA[{_cdata_escape(to_user)}]]></FromUserName>"
            f"<CreateTime>{int(time.time())}</CreateTime>"
            "<MsgType><![CDATA[text]]></MsgType>"
            f"<Content><![CDATA[{_cdata_escape(reply_text)}]]></Content>"
            "</xml>"
        )
        encrypted_reply = crypt.encrypt_reply_xml(reply_xml, str(int(time.time())), nonce)
        return 200, "application/xml; charset=utf-8", encrypted_reply

    @track_delivery
    def send_message(
        self,
        target_id: str,
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        prov = self.db.get_provider_config("wecom")
        if not prov["enabled"]:
            raise RuntimeError("站长尚未启用微信底座配置。")
        cfg = prov["config"]
        agent_id_raw = cfg.get("agent_id", "")
        try:
            agent_id = int(str(agent_id_raw).strip())
        except ValueError as exc:
            raise RuntimeError("企业微信 AgentID 配置无效。") from exc

        token = self.get_access_token(cfg, budget=budget)
        def confirm(data):
            require_success(data, "errcode")
            if data.get("invaliduser") or data.get("unlicenseduser"):
                raise RuntimeError("企业微信拒收该接收人。")
            budget.confirmed_receipts.append(require_id(data, "msgid"))

        # 1. Upload and send each native original image first
        for idx, item in enumerate(media_items):
            budget.step = f"上传第 {idx + 1} 张图"
            budget.timeout()
            ext = item.get("ext", ".png")
            mime = item.get("mime_type", "image/png")
            upload_url = f"{WECOM_API_BASE}/cgi-bin/media/upload?{urllib.parse.urlencode({'access_token': token, 'type': 'image'})}"
            st_u, res_u = self.http.post_multipart_json(
                upload_url,
                files=[("media", f"image_{idx}{ext}", mime, media_bytes(item))],
                timeout=15.0, budget=budget,
            )
            if "errcode" in res_u:
                require_success(res_u, "errcode")
            media_id = require_id(res_u, "media_id")
            budget.step = f"发送第 {idx + 1} 张图"
            send_url = f"{WECOM_API_BASE}/cgi-bin/message/send?{urllib.parse.urlencode({'access_token': token})}"
            st_i, res_i = self.http.request_json(
                "POST",
                send_url,
                json_body={
                    "touser": target_id,
                    "msgtype": "image",
                    "agentid": agent_id,
                    "image": {"media_id": media_id},
                },
                timeout=10.0, budget=budget,
            )
            confirm(res_i)

        budget.step = "发送文字"
        # 2. Send text summary (renders natively inside personal WeChat Plugin)
        text_body = f"{title}\n\n{content}".strip() if content else title
        reserved = []
        if len(text_body.encode()) > 2048:
            pattern = re.compile(r"https?://[^/\s]+/m/[A-Za-z0-9_-]+")
            links = list(dict.fromkeys(pattern.findall(text_body)))
            if links:
                text_body = pattern.sub("", text_body).strip()
                reserved = ["…（正文已截断）", *links]
        send_url = f"{WECOM_API_BASE}/cgi-bin/message/send?{urllib.parse.urlencode({'access_token': token})}"
        st_t, res_t = self.http.request_json(
            "POST",
            send_url,
            json_body={
                "touser": target_id,
                "msgtype": "text",
                "agentid": agent_id,
                "text": {"content": compose_text_with_reserved_links(text_body, reserved, 2048, 2048)},
            },
            timeout=10.0, budget=budget,
        )
        confirm(res_t)
        return {"provider_msg_id": ",".join(budget.confirmed_receipts)}
