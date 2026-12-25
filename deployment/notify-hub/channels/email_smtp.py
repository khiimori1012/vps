"""Email SMTP channel: HMAC one-click consent link, SNI/TLS flexibility, and MIME cid inline images."""

from __future__ import annotations

import base64
import contextlib
import email.policy
import email.utils
import io
import os
import tempfile
from pathlib import Path
from email.generator import BytesGenerator
import html
import re
import secrets
import smtplib
import socket
import ssl
import time
import urllib.parse
from email.header import Header
from email.mime.image import MIMEImage
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Callable, Dict, List, Optional, Tuple

from channels.http_client import DeliveryBudget, UnconfirmedDeliveryError, media_bytes, track_delivery
from crypto_util import InvalidToken, redact_secrets
from db import DEFAULT_BASE_URL, Database

EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,190}\.[a-zA-Z]{2,24}$")
EMAIL_RESEND_COOLDOWN_SECONDS = 60
EMAIL_CONFIRM_TTL_SECONDS = 900  # 15 minutes

SMTPSenderHook = Callable[[Dict[str, Any], str, str, Any], None]
SMTPProbeHook = Callable[[Dict[str, Any]], None]


class EmailError(Exception):
    """Domain error for email validation, cooldown, or SMTP operations."""

    def __init__(self, message: str, status_code: int = 400, retry_after: int = 0) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retry_after = retry_after


def validate_email_address(address: str) -> str:
    addr = (address or "").strip()
    if not addr or "\r" in addr or "\n" in addr or not EMAIL_RE.fullmatch(addr):
        raise EmailError("请输入有效的电子邮箱地址。", 400)
    return addr


def mask_email(address: str) -> str:
    addr = (address or "").strip()
    if "@" not in addr:
        return addr
    local, domain = addr.split("@", 1)
    if len(local) <= 2:
        masked_local = local[:1] + "***"
    elif len(local) <= 4:
        masked_local = local[:2] + "****"
    else:
        masked_local = local[:4] + "****"
    return f"{masked_local}@{domain}"


def _clean_header_value(text: str) -> str:
    return re.sub(r"[\r\n]+", " ", (text or "")).strip()


def _build_ssl_context(reject_unauthorized: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not reject_unauthorized:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _SNISMTP_SSL(smtplib.SMTP_SSL):
    """SMTP_SSL subclass supporting explicit TLS SNI servername override."""

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
        tls_servername: str = "",
    ) -> None:
        self._tls_servername = tls_servername or host
        super().__init__(host=host, port=port, timeout=timeout, context=context)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        new_socket = socket.create_connection((host, port), timeout, self.source_address)
        try:
            return self.context.wrap_socket(new_socket, server_hostname=self._tls_servername)
        except Exception:
            new_socket.close()
            raise


class _SNISMTP(smtplib.SMTP):
    """SMTP subclass supporting STARTTLS with explicit TLS SNI servername override."""

    def starttls_with_sni(self, context: ssl.SSLContext, tls_servername: str = "") -> Tuple[int, bytes]:
        self.ehlo_or_helo_if_needed()
        if not self.has_extn("starttls"):
            raise smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server.")
        resp, reply = self.docmd("STARTTLS")
        if resp != 220:
            raise smtplib.SMTPResponseException(resp, reply)
        server_host = tls_servername or self._host
        self.sock = context.wrap_socket(self.sock, server_hostname=server_host)
        self.file = None  # type: ignore[assignment]
        self.helo_resp = None
        self.ehlo_resp = None
        self.esmtp_features = {}
        self.does_esmtp = 0
        return resp, reply


def _check_smtp(server, budget):
    remaining = budget.timeout()
    if getattr(server, "sock", None) is not None:
        server.sock.settimeout(remaining)


def _open_smtp_connection(cfg: Dict[str, Any], timeout: float = 12.0,
                          budget: Optional[DeliveryBudget] = None) -> smtplib.SMTP:
    budget = budget or DeliveryBudget(time.monotonic() + timeout)
    host = str(cfg.get("host", "")).strip()
    port = int(cfg.get("port", 465))
    mode = str(cfg.get("mode", "ssl")).strip().lower()
    tls_servername = str(cfg.get("tls_servername", "") or "").strip()
    reject_unauthorized = bool(cfg.get("reject_unauthorized", True))
    username = str(cfg.get("username", "") or "").strip()
    password = str(cfg.get("password", "") or "")

    if not host:
        raise RuntimeError("SMTP 发信服务器地址未配置。")

    ctx = _build_ssl_context(reject_unauthorized)
    timeout = budget.timeout(timeout)
    if mode == "ssl":
        server: smtplib.SMTP = _SNISMTP_SSL(
            host=host,
            port=port,
            timeout=timeout,
            context=ctx,
            tls_servername=tls_servername,
        )
    elif mode == "starttls":
        server = _SNISMTP(host=host, port=port, timeout=timeout)
    else:
        raise RuntimeError(f"不支持的 SMTP 加密模式（仅支持 ssl 或 starttls）：{mode}")
    try:
        if mode == "starttls":
            _check_smtp(server, budget)
            server.ehlo()
            _check_smtp(server, budget)
            server.starttls_with_sni(context=ctx, tls_servername=tls_servername)
        _check_smtp(server, budget)
        server.ehlo_or_helo_if_needed()
        if username and password:
            _check_smtp(server, budget)
            server.login(username, password)
        return server
    except Exception:
        server.close()
        raise


def build_notification_mime(
    *,
    from_name: str,
    from_email: str,
    to_email: str,
    title: str,
    content: str,
    media_items: List[Dict[str, Any]],
    action_url: str = "",
    action_label: str = "",
    stream_images: bool = False,
) -> MIMEMultipart:
    """Build RFC 2387 MIME multipart/related email with inline cid: original images."""
    clean_title = _clean_header_value(title) or "Notify Hub 通知"
    clean_from_name = _clean_header_value(from_name) or "Notify Hub"
    clean_from_email = _clean_header_value(from_email)
    clean_to_email = _clean_header_value(to_email)

    root = MIMEMultipart("related", boundary="nh-" + secrets.token_hex(20), type="multipart/alternative")
    root["Subject"] = str(Header(clean_title, "utf-8"))
    root["From"] = email.utils.formataddr((str(Header(clean_from_name, "utf-8")), clean_from_email))
    root["To"] = clean_to_email
    root["Date"] = email.utils.formatdate(localtime=True)
    domain = os.getenv("NOTIFY_HUB_DOMAIN", "notify.example.com")
    if not re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", domain):
        raise ValueError("通知站域名无效")
    root["Message-ID"] = email.utils.make_msgid(domain=domain)

    alt = MIMEMultipart("alternative")
    plain_text = f"{clean_title}\n\n{content}".strip()
    alt.attach(MIMEText(plain_text, "plain", "utf-8"))

    escaped_title = html.escape(clean_title)
    escaped_body = html.escape(content or "").replace("\n", "<br />")
    action_html = ""
    if action_url and action_label:
        safe_href = html.escape(action_url, quote=True)
        safe_lbl = html.escape(action_label)
        action_html = (
            f'<div style="margin:16px 0 8px;">'
            f'<a href="{safe_href}" style="display:inline-block;background:#1d4ed8;color:#ffffff;'
            f'text-decoration:none;padding:10px 18px;border-radius:8px;font-size:14px;font-weight:600;">'
            f"{safe_lbl}</a></div>"
        )
    image_cids = [f"img-{idx}-{secrets.token_hex(8)}@{domain}" for idx in range(len(media_items))]
    img_blocks: List[str] = []
    for idx, item in enumerate(media_items):
        cid = image_cids[idx]
        alt_text = html.escape(str(item.get("description") or f"通知附图 {idx + 1}"))
        img_blocks.append(
            f'<div style="margin-top:12px;">'
            f'<img src="cid:{cid}" alt="{alt_text}" '
            f'style="max-width:100%;height:auto;border-radius:8px;border:1px solid #e5e7eb;" />'
            f"</div>"
        )

    html_doc = (
        "<!doctype html><html><body style=\"margin:0;padding:20px;background:#f6f7f9;"
        "font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Helvetica Neue',Arial,sans-serif;color:#111827;\">"
        "<div style=\"max-width:640px;margin:0 auto;background:#ffffff;border:1px solid #e5e7eb;"
        "border-top:3px solid #1d4ed8;border-radius:12px;padding:20px;\">"
        f"<h2 style=\"margin:0 0 12px;font-size:18px;color:#111827;\">{escaped_title}</h2>"
        f"<div style=\"font-size:14px;line-height:1.65;color:#374151;\">{escaped_body}</div>"
        f"{action_html}"
        f"{''.join(img_blocks)}"
        "<div style=\"margin-top:18px;padding-top:10px;border-top:1px solid #f3f4f6;font-size:12px;color:#6b7280;\">"
        f"由 Notify Hub（https://{domain}）直发"
        "</div></div></body></html>"
    )
    alt.attach(MIMEText(html_doc, "html", "utf-8"))
    root.attach(alt)

    for idx, item in enumerate(media_items):
        mime_type = str(item.get("mime_type", "image/png"))
        subtype = mime_type.split("/", 1)[1] if "/" in mime_type else "png"
        ext = str(item.get("ext", ".png"))
        cid = image_cids[idx]
        img_part = MIMEImage(b"" if stream_images else media_bytes(item), _subtype=subtype)
        img_part.add_header("Content-ID", f"<{cid}>")
        img_part.add_header("Content-Disposition", "inline", filename=f"image_{idx}{ext}")
        root.attach(img_part)

    return root


def _write_mime_spool(out, msg, media_items, budget):
    """Generate only the small text alternative in memory; images go directly to disk."""
    policy = email.policy.compat32.clone(linesep="\r\n")

    def headers(part):
        for key, value in part.raw_items():
            out.write(policy.fold_binary(key, value))
        out.write(b"\r\n")

    boundary = b"--" + msg.get_boundary().encode("ascii")
    headers(msg)
    out.write(boundary + b"\r\n")
    parts = msg.get_payload()
    BytesGenerator(out, policy=policy).flatten(parts[0])
    if len(parts) != len(media_items) + 1:
        raise ValueError("邮件图片数量不一致。")
    for part, item in zip(parts[1:], media_items):
        budget.timeout()
        out.write(b"\r\n" + boundary + b"\r\n")
        headers(part)
        source = open(item["file_path"], "rb") if item.get("file_path") else io.BytesIO(item["data"])
        size = 0
        with source:
            while True:
                budget.timeout()
                raw = source.read(57 * 1024)
                if not raw:
                    break
                size += len(raw)
                encoded = base64.b64encode(raw)
                out.write(b"\r\n".join(encoded[i:i + 76] for i in range(0, len(encoded), 76)))
                out.write(b"\r\n")
        if not size or size != item.get("size_bytes", size):
            raise OSError("邮件图片读取不完整。")
    out.write(b"\r\n" + boundary + b"--\r\n")
    out.seek(0)


@contextlib.contextmanager
def mime_spool(media_dir, msg, media_items, budget):
    directory = Path(media_dir) / ".spool"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    # mkstemp uses O_EXCL and 0600. No retained encoded copy of the full message.
    fd, path = tempfile.mkstemp(dir=str(directory))
    try:
        with os.fdopen(fd, "w+b") as fp:
            _write_mime_spool(fp, msg, media_items, budget)
            yield fp
    finally:
        Path(path).unlink(missing_ok=True)


def stream_smtp_data(server, from_email, to_email, fp, budget):
    _check_smtp(server, budget)
    code, reply = server.mail(from_email)
    if code != 250:
        raise smtplib.SMTPSenderRefused(code, reply, from_email)
    _check_smtp(server, budget)
    code, reply = server.rcpt(to_email)
    if code not in (250, 251):
        raise smtplib.SMTPRecipientsRefused({to_email: (code, reply)})
    _check_smtp(server, budget)
    code, reply = server.docmd("DATA")
    if code != 354:
        raise smtplib.SMTPDataError(code, reply)
    buf = bytearray()
    for line in fp:
        if line.startswith(b"."):
            buf.extend(b".")
        buf.extend(line.rstrip(b"\r\n"))
        buf.extend(b"\r\n")
        if len(buf) >= 64 * 1024:
            _check_smtp(server, budget)
            server.send(bytes(buf))
            buf.clear()
    if buf:
        _check_smtp(server, budget)
        server.send(bytes(buf))
    _check_smtp(server, budget)
    server.send(b".\r\n")
    _check_smtp(server, budget)
    code, reply = server.getreply()
    if code != 250:
        if 400 <= code < 600:
            raise smtplib.SMTPDataError(code, reply)
        raise UnconfirmedDeliveryError("邮件接收情况待核实。")


class EmailChannel:
    """Manages email consent challenges, confirmation verification, SMTP self-test, and inline image emails."""

    def __init__(
        self,
        db: Database,
        smtp_sender: Optional[SMTPSenderHook] = None,
        smtp_probe: Optional[SMTPProbeHook] = None,
    ) -> None:
        self.db = db
        self._smtp_sender = smtp_sender
        self._smtp_probe = smtp_probe

    def _get_smtp_cfg(self) -> Dict[str, Any]:
        prov = self.db.get_provider_config("smtp")
        if not prov["enabled"]:
            raise EmailError("站长尚未启用发信邮箱底座配置。", 400)
        cfg = prov["config"]
        if not cfg.get("host") or not cfg.get("from_email"):
            raise EmailError("发信邮箱底座配置不完整，请联系站长检查。", 400)
        return cfg

    def _deliver_mime(self, cfg, to_email, msg, media_items=None, budget=None) -> None:
        budget = budget or DeliveryBudget(time.monotonic() + 12.0)
        from_email = str(cfg.get("from_email", "")).strip()
        budget.timeout()
        if self._smtp_sender is not None:
            self._smtp_sender(cfg, from_email, to_email, msg)
            return
        try:
            with mime_spool(self.db.media_dir, msg, media_items or [], budget) as fp:
                server = _open_smtp_connection(cfg, timeout=budget.timeout(), budget=budget)
                try:
                    stream_smtp_data(server, from_email, to_email, fp, budget)
                    budget.confirmed_receipts.append(str(msg["Message-ID"]))
                finally:
                    with contextlib.suppress(Exception):
                        server.close()
        except (smtplib.SMTPServerDisconnected, TimeoutError, socket.timeout) as exc:
            raise UnconfirmedDeliveryError("邮件发送超时或连接中断，接收情况待核实。") from exc
        except smtplib.SMTPResponseException as exc:
            raise RuntimeError(f"邮件服务器拒绝了请求（{exc.smtp_code}）。") from exc

    def self_test(self) -> Dict[str, Any]:
        prov = self.db.get_provider_config("smtp")
        cfg = prov["config"]
        if not cfg.get("host") or not cfg.get("from_email"):
            raise RuntimeError("发信服务器地址或发件邮箱尚未填写。")
        password = str(cfg.get("password", "") or "")
        t0 = time.monotonic()
        if self._smtp_probe is not None:
            self._smtp_probe(cfg)
        else:
            try:
                server = _open_smtp_connection(cfg, timeout=10.0)
                try:
                    server.noop()
                finally:
                    try:
                        server.quit()
                    except Exception:
                        pass
            except Exception as exc:
                err = redact_secrets(str(exc), extra_secrets=(password,))
                raise RuntimeError(f"SMTP 握手或鉴权失败：{err}") from exc
        ms = int((time.monotonic() - t0) * 1000)
        mode = str(cfg.get("mode", "ssl")).upper()
        port = cfg.get("port", 465)
        return {
            "ok": True,
            "latency_ms": ms,
            "message": f"SMTP {port}（{mode}）握手与鉴权通过（耗时 {ms}ms）。",
        }

    def create_consent_challenge(self, user_id: int, username: str, email_address: str) -> Dict[str, Any]:
        clean_email = validate_email_address(email_address)
        cfg = self._get_smtp_cfg()

        now_ts = int(time.time())
        exp = now_ts + EMAIL_CONFIRM_TTL_SECONDS
        token = self.db.secret_box.sign_payload(
            {
                "kind": "email_bind",
                "uid": user_id,
                "email": clean_email,
                "exp": exp,
                "nonce": secrets.token_urlsafe(12),
            }
        )
        base_url = self.db.get_setting("base_url", DEFAULT_BASE_URL).rstrip("/")
        confirm_url = f"{base_url}/bind/email/confirm?token={urllib.parse.quote(token, safe='')}"

        from_name = str(cfg.get("from_name", "") or "Notify Hub 提醒")
        from_email = str(cfg["from_email"])

        content = (
            f"你好，{username}：\n\n"
            "你正在 Notify Hub 绑定接收通知的电子邮箱。如确认同意接收通知，请点击下方链接完成绑定（15 分钟内有效，仅限单次使用）：\n\n"
            f"{confirm_url}\n\n"
            "如果这不是你本人操作，直接忽略本邮件即可。"
        )
        mime_msg = build_notification_mime(
            from_name=from_name,
            from_email=from_email,
            to_email=clean_email,
            title="Notify Hub · 请点击确认绑定通知邮箱",
            content=content,
            media_items=[],
            action_url=confirm_url,
            action_label="点击同意并完成邮箱绑定",
        )

        # Atomically check 60s resend cooldown + daily email quota + persist challenge in ONE transaction
        email_daily_limit = self.db.get_setting_int("rate_limit_email_daily", 30)
        challenge, wait_sec, reason = self.db.reserve_email_consent_challenge(
            user_id,
            clean_email,
            token,
            cooldown_seconds=EMAIL_RESEND_COOLDOWN_SECONDS,
            ttl_seconds=EMAIL_CONFIRM_TTL_SECONDS,
            daily_limit=email_daily_limit,
        )
        if challenge is None:
            raise EmailError(reason or "发送验证邮件过于频繁，请稍后再试。", 429, retry_after=wait_sec)

        try:
            self._deliver_mime(cfg, clean_email, mime_msg)
        except Exception as exc:
            raise EmailError(f"发送同意确认邮件失败：{redact_secrets(str(exc), extra_secrets=(str(cfg.get('password', '')),))}", 502) from exc

        return {
            "challenge_id": challenge["challenge_id"],
            "channel": "email",
            "email_masked": mask_email(clean_email),
            "expires_in": EMAIL_CONFIRM_TTL_SECONDS,
            "cooldown_seconds": EMAIL_RESEND_COOLDOWN_SECONDS,
            "status": "pending",
        }

    def confirm_consent_token(self, token: str, now: Optional[int] = None) -> Tuple[bool, str]:
        if not token:
            return False, "缺少确认令牌，请从验证邮件中重新打开完整链接。"
        try:
            payload = self.db.secret_box.verify_signed_payload(token, now=now)
        except InvalidToken:
            return False, "该确认链接签名无效或已超过 15 分钟有效期，请回到网页端重新发送确认邮件。"
        if payload.get("kind") != "email_bind":
            return False, "确认链接类型无效。"
        uid = int(payload.get("uid", 0))
        email_addr = str(payload.get("email", "")).strip()
        if not uid or not EMAIL_RE.fullmatch(email_addr):
            return False, "确认链接中的邮箱信息无效。"

        label = mask_email(email_addr)
        consumed = self.db.consume_token_challenge(
            "email", token, email_addr, label, expected_user_id=uid
        )
        if not consumed:
            return False, "该确认链接已被使用或已过期，无需重复点击。"
        return True, f"邮箱 {label} 已同意并绑定成功，现在可以回到通知站直接测试图文推送。"

    @track_delivery
    def send_message(
        self,
        target_email: str,
        title: str,
        content: str,
        media_items: List[Dict[str, Any]],
        *, budget: DeliveryBudget,
    ) -> Dict[str, Any]:
        cfg = self._get_smtp_cfg()
        from_name = str(cfg.get("from_name", "") or "Notify Hub 提醒")
        from_email = str(cfg["from_email"])
        mime_msg = build_notification_mime(
            from_name=from_name,
            from_email=from_email,
            to_email=target_email,
            title=title,
            content=content,
            media_items=media_items,
            stream_images=self._smtp_sender is None,
        )
        self._deliver_mime(cfg, target_email, mime_msg, media_items, budget)
        return {"provider_msg_id": str(mime_msg.get("Message-ID", ""))}
