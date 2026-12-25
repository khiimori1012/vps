#!/usr/bin/env python3
"""Comprehensive offline test suite for Notify Hub (AC-1 ~ AC-11).

Runs with ZERO failures and ZERO skips under both Python 3.9 (.venv without
cryptography/websockets/OpenSSL scrypt) and Python 3.12 (with native
cryptography, websockets, and OpenSSL scrypt).
"""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import email
import hashlib
import hmac
import http.client
import io
import json
import logging
import os
import re
import shutil
import smtplib
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

ROOT = Path(__file__).resolve().parent
APP_DIR = ROOT / "deployment" / "notify-hub"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import app as nh_app  # noqa: E402
import auth as nh_auth  # noqa: E402
import crypto_util  # noqa: E402
import db as nh_db  # noqa: E402
import media as nh_media  # noqa: E402
from channels import dingtalk as nh_dingtalk  # noqa: E402
from channels import email_smtp as nh_email  # noqa: E402
from channels import feishu as nh_feishu  # noqa: E402
from channels import groups as nh_groups  # noqa: E402
from channels import wecom as nh_wecom  # noqa: E402
from channels.http_client import HttpClient, encode_multipart_formdata  # noqa: E402

# Complete, independently decoded 2x2 samples
VALID_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAEklEQVR4nGMUCNjHwMDAxAAGAAzkASJwZsluAAAA"
    "AElFTkSuQmCC"
)
VALID_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIs"
    "IxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIy"
    "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAACAAIDASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAA"
    "AAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAk"
    "M2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKT"
    "lJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QA"
    "HwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdh"
    "cRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hp"
    "anN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk"
    "5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDiKKKK+7Pmz//Z"
)
VALID_GIF = base64.b64decode(
    "R0lGODlhAgACAIEAABBQvgAAAAAAAAAAACH5BAAKAAAALAAAAAACAAIAAAgGAAEIBBAQADs="
)
VALID_WEBP = base64.b64decode(
    "UklGRjoAAABXRUJQVlA4IC4AAADQAQCdASoCAAIAAUAmJaACdLoB+AADsAD+9Bi3/sHf0rH0rH7JH/zBK/IN1yAA"
)

WECOM_AES_KEY_43 = base64.b64encode(b"0123456789abcdef0123456789abcdef").decode("ascii").rstrip("=")

# Unicode emoji regex covering standard Apple Emoji ranges (excluding CJK/punctuation/bullets)
EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F5FF"
    "\U0001F600-\U0001F64F"
    "\U0001F680-\U0001F6FF"
    "\U0001F700-\U0001F77F"
    "\U0001F780-\U0001F7FF"
    "\U0001F800-\U0001F8FF"
    "\U0001F900-\U0001F9FF"
    "\U0001FA00-\U0001FA6F"
    "\U0001FA70-\U0001FAFF"
    "\U00002600-\U000026FF"
    "\U00002700-\U000027BF"
    "\U0001F1E6-\U0001F1FF"
    "\uFE0F"
    "]"
)


class MockExternalTransport:
    """In-memory mock HTTP transport for WeCom, DingTalk, Feishu, and Group Webhooks."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.lock = threading.Lock()
        self.delay_hosts: Dict[str, float] = {}
        self.fail_hosts: Dict[str, Tuple[int, Dict[str, Any]]] = {}
        self._seq = 0

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> Tuple[int, Dict[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        host = (parsed.hostname or "").lower()
        body_json: Any = None
        if body and "json" in headers.get("Content-Type", "").lower():
            try:
                body_json = json.loads(body.decode("utf-8"))
            except Exception:
                body_json = None

        with self.lock:
            self._seq += 1
            seq = self._seq
            self.calls.append(
                {
                    "method": method,
                    "url": url,
                    "host": host,
                    "path": parsed.path,
                    "query": parsed.query,
                    "headers": dict(headers),
                    "body": body,
                    "json": body_json,
                }
            )
            delay = self.delay_hosts.get(host, 0.0)
            forced_fail = self.fail_hosts.get(host)

        if delay > 0:
            time.sleep(delay)
        if forced_fail is not None:
            st, payload = forced_fail
            return st, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8")

        # WeCom APIs
        if host == "qyapi.weixin.qq.com":
            if parsed.path == "/cgi-bin/gettoken":
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok", "access_token": f"wc_tok_{seq}", "expires_in": 7200}).encode()
            if parsed.path == "/cgi-bin/media/upload":
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok", "media_id": f"wc_media_{seq}"}).encode()
            if parsed.path == "/cgi-bin/message/send":
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok", "msgid": f"wc_msg_{seq}"}).encode()
            if parsed.path == "/cgi-bin/webhook/send":
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok"}).encode()

        # DingTalk APIs
        if host == "api.dingtalk.com":
            if parsed.path == "/v1.0/oauth2/accessToken":
                return 200, {}, json.dumps({"accessToken": f"dt_tok_{seq}", "expireIn": 7200}).encode()
            if parsed.path == "/v1.0/robot/oToMessages/batchSend":
                return 200, {}, json.dumps({"processQueryKey": f"dt_pqk_{seq}"}).encode()
        if host == "oapi.dingtalk.com":
            if parsed.path == "/media/upload":
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok", "media_id": f"@lADP_dt_{seq}"}).encode()
            if parsed.path in ("/robot/send", "/robot/sendBySession"):
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok"}).encode()

        # Feishu APIs
        if host in ("open.feishu.cn", "open.larksuite.com"):
            if parsed.path == "/open-apis/auth/v3/tenant_access_token/internal":
                return 200, {}, json.dumps({"code": 0, "msg": "ok", "tenant_access_token": f"fs_tok_{seq}", "expire": 7200}).encode()
            if parsed.path == "/open-apis/im/v1/images":
                return 200, {}, json.dumps({"code": 0, "msg": "ok", "data": {"image_key": f"img_v2_{seq}"}}).encode()
            if parsed.path == "/open-apis/im/v1/messages":
                return 200, {}, json.dumps({"code": 0, "msg": "ok", "data": {"message_id": f"om_fs_{seq}"}}).encode()
            if parsed.path == "/open-apis/authen/v1/oidc/access_token":
                return 200, {}, json.dumps(
                    {"code": 0, "msg": "ok", "data": {"access_token": "u_tok_1", "open_id": "ou_oauth_user_99", "name": "测试飞书用户"}}
                ).encode()
            if parsed.path.startswith("/open-apis/bot/v2/hook/"):
                return 200, {}, json.dumps({"code": 0, "msg": "success"}).encode()

        return 404, {}, json.dumps({"error": f"unmocked {url}"}).encode()


class LiveServerTestBase(unittest.TestCase):
    """Spins up a real ThreadingHTTPServer bound to 127.0.0.1:0 with isolated temp DB/media."""

    channel_timeout: float = 5.0
    setup_token: Optional[str] = None

    def setUp(self) -> None:
        self._old_disable = os.environ.get("NOTIFY_HUB_DISABLE_WORKERS")
        os.environ["NOTIFY_HUB_DISABLE_WORKERS"] = "1"
        self.tmpdir = tempfile.TemporaryDirectory(prefix="nh-test-")
        self.db_path = Path(self.tmpdir.name) / "notify.db"
        self.media_dir = Path(self.tmpdir.name) / "media"
        self.master_key = crypto_util.generate_master_key()
        self.box = crypto_util.SecretBox(self.master_key)
        self.db = nh_db.Database(
            self.db_path,
            self.box,
            media_dir=self.media_dir,
            base_url="https://notify.example.com",
        )
        self.transport = MockExternalTransport()
        self.sent_emails: List[Dict[str, Any]] = []
        self.smtp_probes: List[Dict[str, Any]] = []

        def mock_smtp_send(cfg: Dict[str, Any], from_addr: str, to_addr: str, mime_msg: Any) -> None:
            self.sent_emails.append({"cfg": dict(cfg), "from": from_addr, "to": to_addr, "msg": mime_msg})

        def mock_smtp_probe(cfg: Dict[str, Any]) -> None:
            self.smtp_probes.append(dict(cfg))

        self.app = nh_app.NotifyHubApp(
            self.db,
            http_client=HttpClient(transport=self.transport),
            smtp_sender=mock_smtp_send,
            smtp_probe=mock_smtp_probe,
            channel_timeout=self.channel_timeout,
            setup_token=self.setup_token,
        )
        self.server = nh_app.create_server(self.app, host="127.0.0.1", port=0)
        self.port = int(self.server.server_address[1])
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.shutdown()
        self.tmpdir.cleanup()
        if self._old_disable is None:
            os.environ.pop("NOTIFY_HUB_DISABLE_WORKERS", None)
        else:
            os.environ["NOTIFY_HUB_DISABLE_WORKERS"] = self._old_disable

    def allow_mock_cdn(self):
        original = nh_media.is_ip_public_allowed
        check = mock.patch.object(nh_media, "is_ip_public_allowed",
                                  side_effect=lambda value: value == "192.0.2.85" or original(value))
        check.start()
        self.addCleanup(check.stop)

    def req(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        cookie: Optional[str] = None,
        csrf: Optional[str] = None,
        omit_origin: bool = False,
    ) -> Tuple[int, Dict[str, str], bytes]:
        hdrs = dict(headers or {})
        lower_keys = {k.lower() for k in hdrs}
        if (
            not omit_origin
            and method.upper() == "POST"
            and path in ("/api/auth/setup", "/api/auth/login", "/api/auth/register", "/api/auth/logout")
            and "origin" not in lower_keys
        ):
            xfp = next((v for k, v in hdrs.items() if k.lower() == "x-forwarded-proto"), "")
            scheme = "https" if xfp.strip().lower() == "https" else "http"
            host = next((v for k, v in hdrs.items() if k.lower() == "host"), f"127.0.0.1:{self.port}")
            hdrs["Origin"] = f"{scheme}://{host}"
        if cookie:
            hdrs["Cookie"] = cookie
        if csrf:
            hdrs["X-CSRF-Token"] = csrf
        body = raw_body
        if json_body is not None:
            body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            conn.request(method, path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, data
        finally:
            conn.close()

    def req_json(self, method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        st, hdrs, raw = self.req(method, path, **kwargs)
        return st, hdrs, json.loads(raw.decode("utf-8")) if raw else {}

    @staticmethod
    def _extract_cookie(hdrs: Dict[str, str]) -> str:
        sc = hdrs.get("set-cookie", "")
        return sc.split(";", 1)[0] if sc else ""

    def bootstrap_admin(self, username: str = "admin", password: str = "AdminPass12345!") -> Dict[str, Any]:
        st, hdrs, data = self.req_json("POST", "/api/auth/setup", json_body={"username": username, "password": password})
        self.assertEqual(st, 200, data)
        return {
            "user": data["user"],
            "cookie": self._extract_cookie(hdrs),
            "csrf": data["csrf_token"],
            "set_cookie": hdrs.get("set-cookie", ""),
        }

    def create_member(self, admin: Dict[str, Any], username: str, password: str = "MemberPass1234!") -> Dict[str, Any]:
        st, _, inv_res = self.req_json(
            "POST",
            "/api/admin/invites",
            json_body={"max_uses": 5, "expires_hours": 24, "note": "test"},
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        self.assertEqual(st, 200, inv_res)
        code = inv_res["invite"]["code"]
        st2, hdrs2, data2 = self.req_json(
            "POST",
            "/api/auth/register",
            json_body={"username": username, "password": password, "invite_code": code},
        )
        self.assertEqual(st2, 200, data2)
        return {
            "user": data2["user"],
            "cookie": self._extract_cookie(hdrs2),
            "csrf": data2["csrf_token"],
        }

    def configure_all_providers(self, admin: Dict[str, Any]) -> None:
        configs = {
            "wecom": {
                "enabled": True,
                "corp_id": "ww_test_corp_01",
                "agent_id": "1000002",
                "corp_secret": "wecom_super_secret_xyz987",
                "callback_token": "wecom_cb_token_abc",
                "encoding_aes_key": WECOM_AES_KEY_43,
            },
            "dingtalk": {
                "enabled": True,
                "client_id": "ding_client_01",
                "robot_code": "ding_robot_01",
                "client_secret": "ding_super_secret_abc654",
            },
            "feishu": {
                "enabled": True,
                "app_id": "cli_feishu_01",
                "app_secret": "feishu_super_secret_def321",
                "verification_token": "fs_verify_tok_888",
                "encrypt_key": "fs_encrypt_key_secret_999",
            },
            "smtp": {
                "enabled": True,
                "host": "smtp.example.com",
                "port": 465,
                "mode": "ssl",
                "username": "bot@example.com",
                "password": "smtp_super_password_777",
                "from_email": "bot@example.com",
                "from_name": "Notify Hub Test",
                "tls_servername": "mail.example.com",
                "reject_unauthorized": True,
            },
        }
        for prov, body in configs.items():
            st, _, res = self.req_json(
                "PUT",
                f"/api/admin/providers/{prov}",
                json_body=body,
                cookie=admin["cookie"],
                csrf=admin["csrf"],
            )
            self.assertEqual(st, 200, res)
            self.assertTrue(res["ready"])


# ===========================================================================
# 1. Dual-Runtime Crypto & Cross-Compatibility Tests
# ===========================================================================


class OfflineSMTP:
    """Only the network peer is simulated; never buffer an entire message."""
    def __init__(self, barrier=None):
        self.barrier = barrier
        self.written = 0
        self.end = b""
        self.confirmed = False

    def mail(self, addr):
        return 250, b"ok"

    rcpt = mail

    def docmd(self, command):
        assert command == "DATA"
        if self.barrier:
            self.barrier.wait(timeout=10)
        return 354, b"start"

    def send(self, chunk):
        assert len(chunk) <= 65536 + 1000
        self.written += len(chunk)
        self.end = (self.end + chunk)[-5:]

    def getreply(self):
        assert self.end == b"\r\n.\r\n"
        self.confirmed = True
        return 250, b"accepted"

    def close(self):
        pass


def write_full_png(path):
    """A complete 2x2 PNG with a valid private ancillary chunk and CRC, exactly 5 MiB."""
    import zlib
    size = nh_media.MAX_IMAGE_BYTES - len(VALID_PNG) - 12
    with path.open("wb") as fp:
        fp.write(VALID_PNG[:-12])
        fp.write(size.to_bytes(4, "big"))
        fp.write(b"npAd")
        crc = zlib.crc32(b"npAd")
        while size:
            block = os.urandom(min(size, 65536))
            crc = zlib.crc32(block, crc)
            fp.write(block)
            size -= len(block)
        fp.write(crc.to_bytes(4, "big"))
        fp.write(VALID_PNG[-12:])
    assert path.stat().st_size == nh_media.MAX_IMAGE_BYTES


def receive_mail(peer, barrier):
    # Real SMTP commands over a private socket pair. No network, DNS or external inbox.
    with peer, peer.makefile("rb") as stream:
        for expected in (b"mail from:", b"rcpt to:", b"data"):
            assert stream.readline().lower().startswith(expected)
            if expected == b"data":
                barrier.wait(timeout=10)
                peer.sendall(b"354 start\r\n")
            else:
                peer.sendall(b"250 ok\r\n")
        size, images = 0, 0
        for line in stream:
            assert line.endswith(b"\r\n") and len(line) <= 1000
            if line == b".\r\n":
                assert images == 3 and size > 20 * 1024**2
                peer.sendall(b"250 accepted\r\n")
                return size
            if line.lower().startswith(b"content-type: image/png"):
                images += 1
            size += len(line)
        raise AssertionError("邮件缺少结束行")


def exercise_streaming_mail(count):
    with tempfile.TemporaryDirectory() as tmp:
        db = nh_db.Database(Path(tmp)/"test.db", crypto_util.SecretBox(crypto_util.generate_master_key()))
        db.save_provider_config("smtp", True, {"host": "offline.invalid", "from_email": "me@example.com"}, (), {})
        channel = nh_email.EmailChannel(db)
        barrier = threading.Barrier(count)
        batches = []
        for i in range(count):
            items = []
            for j in range(3):
                path = db.media_dir / f"{i}-{j}.png"
                write_full_png(path)
                items.append({"mime_type":"image/png", "ext":".png", "size_bytes":path.stat().st_size, "file_path": str(path)})
            batches.append(items)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2*count) as pool:
            clients, receivers = [], []
            for _ in range(count):
                client = smtplib.SMTP(local_hostname="localhost")
                client.sock, peer = socket.socketpair()
                peer.settimeout(12)
                clients.append(client)
                receivers.append(pool.submit(receive_mail, peer, barrier))
            with mock.patch.object(nh_email, "_open_smtp_connection", side_effect=clients):
                futures = [pool.submit(channel.send_message, "u@example.com", "图文", "正文", batch) for batch in batches]
                ids = [f.result()["provider_msg_id"] for f in futures]
            assert len(set(ids)) == count
            assert not list((db.media_dir / ".spool").iterdir())
            return [f.result() for f in receivers]


class TestHardening(LiveServerTestBase):
    def test_r374_completed_future_never_writes_in_request(self):
        self.prepare(["email"])
        dispatcher = self.app.dispatcher
        original = self.db.finalize_message
        write_late = self.db.record_late_receipt
        threads = []
        held = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        started = threading.Event()

        def fanout(*args, late_futures, **kwargs):
            done = concurrent.futures.Future()
            done.set_result({"channel": "email", "provider_msg_id": "late-id"})
            late_futures.append(done)
            return "unconfirmed", [{"channel": "email", "status": "unconfirmed"}]

        def finalize(*args, **kwargs):
            original(*args, **kwargs)
            threads.append(threading.get_ident())
            held.execute("BEGIN IMMEDIATE")

        def late(*args, **kwargs):
            threads.append(threading.get_ident())
            started.set()
            return write_late(*args, **kwargs)

        def release():
            if held.in_transaction:
                held.execute("COMMIT")

        timer = threading.Timer(2.5, release)
        try:
            with mock.patch.object(dispatcher, "fanout", side_effect=fanout), \
                    mock.patch.object(self.db, "finalize_message", side_effect=finalize), \
                    mock.patch.object(self.db, "record_late_receipt", side_effect=late):
                timer.start()
                start = time.monotonic()
                st, _, result = self.push(idempotency_key="late-lock")
                self.assertLess(time.monotonic() - start, 1.5)
                self.assertEqual((st, result["status"]), (200, "unconfirmed"))
                self.assertTrue(started.wait(1))
                self.assertNotEqual(threads[0], threads[1])
                self.assertTrue(held.in_transaction)
                time.sleep(1.2)
                release()
                self.app.drain_receipts()
                self.assertGreaterEqual(len(threads), 3)
        finally:
            timer.cancel()
            timer.join()
            held.close()
        lookup = self.push(idempotency_key="late-lock")[2]
        self.assertTrue(lookup["deduplicated"])
        self.assertEqual(lookup["message_id"], result["message_id"])
        self.assertEqual(lookup["status"], "unconfirmed")
        self.assertEqual(lookup["deliveries"][0]["provider_msg_id"], "late-id")

    def test_r374_stop_drains_both_writes_in_order(self):
        self.prepare(["email"])
        finish = threading.Event()
        original = self.db.finalize_message
        calls = []

        def deliver(*args, late_futures, **kwargs):
            done = concurrent.futures.Future()
            done.set_result({"channel": "email", "provider_msg_id": "first,second"})
            late_futures.append(done)
            return "partial", [{"channel": "email", "status": "partial", "provider_msg_id": "first"}]

        def defer(*args, **kwargs):
            calls.append(threading.get_ident())
            if len(calls) == 1:
                raise sqlite3.OperationalError("database is locked")
            finish.wait(3)
            original(*args, **kwargs)

        with mock.patch.object(self.app.dispatcher, "fanout", side_effect=deliver), \
                mock.patch.object(self.db, "finalize_message", side_effect=defer):
            status, _, data = self.push(idempotency_key="defer-then-append")
            self.assertEqual(status, 202)
            with concurrent.futures.ThreadPoolExecutor(1) as pool:
                closing = pool.submit(self.app.shutdown)
                try:
                    with self.assertRaises(concurrent.futures.TimeoutError):
                        closing.result(timeout=.1)
                finally:
                    finish.set()
                closing.result(timeout=3)
        self.assertEqual(len(set(calls)), 2)
        self.assertFalse(self.app._idem_events)
        self.assertEqual(self.app._inflight_sends, 0)
        receipt = self.db.get_message_receipt(data["message_id"], self.uid)
        self.assertEqual(receipt["status"], "partial")
        self.assertEqual(receipt["deliveries"][0]["provider_msg_id"], "first,second")

    def test_r374_signal_and_restart(self):
        # Real main(), handlers, SQLite and shutdown. Replace only outbound SMTP and observe the commit boundary.
        self.prepare(["email"])
        root = Path(self.tmpdir.name)
        child_code = """
from pathlib import Path
import os, time, sys, test_notify_hub as tests
app = tests.nh_app
root = Path(sys.argv[1])
create = app.create_server
def server_with_local_mail(service, **kwargs):
    server = create(service, **kwargs)
    def received(cfg, sender, dest, msg):
        with (root/"mail").open("a") as f:
            print(msg["Message-ID"], file=f)
        while not (root/"release-mail").exists():
            time.sleep(.005)
    service.dispatcher.email._smtp_sender = received
    finalize = service.db.finalize_message
    def observe(*args, **kwargs):
        if not (root/"writing").exists():
            (root/"writing").write_text(str(time.monotonic()))
            while not (root/"release-write").exists():
                time.sleep(.005)
        return finalize(*args, **kwargs)
    service.db.finalize_message = observe
    serve = server.serve_forever
    def ready():
        (root/"port").write_text(str(server.server_port))
        serve()
    server.serve_forever = ready
    return server
app.create_server = server_with_local_mail
sys.exit(app.main(["--port", "0", "--db", str(root/"notify.db"), "--media-dir", str(root/"media")]))
"""
        env = dict(os.environ, NOTIFY_HUB_MASTER_KEY=self.master_key, NOTIFY_HUB_DISABLE_WORKERS="1",
                   PYTHONDONTWRITEBYTECODE="1")

        def read_when_ready(path):
            until = time.monotonic() + 5
            while time.monotonic() < until:
                if path.exists() and path.stat().st_size:
                    return path.read_text().strip()
                time.sleep(.005)
            self.fail("child did not reach " + path.name)

        def start():
            (root/"port").unlink(missing_ok=True)
            child = subprocess.Popen([sys.executable, "-B", "-c", child_code, str(root)], cwd=ROOT,
                                     env=env, stdout=subprocess.DEVNULL)
            self.addCleanup(stop_if_needed, child)
            self.port = int(read_when_ready(root/"port"))
            return child

        def stop_if_needed(child):
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=8)

        for phase in ("A", "B", "C"):
            with self.subTest(phase=phase):
                for name in ("mail", "release-mail", "writing", "release-write"):
                    (root/name).unlink(missing_ok=True)
                key = "signal-" + phase
                child = start()
                lock = sqlite3.connect(str(self.db_path), isolation_level=None)
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    request = pool.submit(self.push, idempotency_key=key)
                    try:
                        identifier = read_when_ready(root/"mail")
                        if phase != "A":
                            lock.execute("BEGIN IMMEDIATE")
                            (root/"release-write").touch()
                        held_at = time.monotonic()
                        (root/"release-mail").touch()
                        read_when_ready(root/"writing")
                        began = time.monotonic()
                        if phase == "B":
                            time.sleep(max(0, began + .11 - time.monotonic()))
                        elif phase == "C":
                            self.assertEqual(request.result(timeout=4)[0], 202)
                        signalled = time.monotonic()
                        child.terminate()  # SIGTERM on POSIX
                        if phase == "A":
                            time.sleep(.65)
                        else:
                            time.sleep(max(0, held_at + 2.2 - time.monotonic()))
                    finally:
                        (root/"release-mail").touch()
                        (root/"release-write").touch()
                        lock.close()
                    self.assertEqual(child.wait(timeout=8), 0)
                    elapsed = time.monotonic()-signalled
                    with self.db.read_conn() as conn:
                        row = conn.execute("SELECT m.status,d.status,d.provider_msg_id FROM messages m "
                                           "JOIN deliveries d ON m.id=d.message_id WHERE m.idempotency_key=?", (key,)).fetchone()
                    self.assertEqual(tuple(row), ("sent", "sent", identifier))
                    self.assertIn(request.result(timeout=3)[0], (200, 202))
                again = start()
                try:
                    st, _, check = self.push(idempotency_key=key)
                    self.assertEqual((st,check["status"],check["deduplicated"]), (200,"sent",True))
                    self.assertEqual(check["deliveries"][0]["provider_msg_id"], identifier)
                    self.assertEqual((root/"mail").read_text().splitlines(), [identifier])
                finally:
                    stop_if_needed(again)
                self.assertEqual(again.returncode, 0)
                print(f"r374 phase={phase} signal_after={signalled-began:.3f}s stop={elapsed:.3f}s "
                      "exit=0 before_restart=sent lookup=sent id_match=True smtp_calls=1", flush=True)

    def test_r374_stopping_rejects_new_sends(self):
        self.prepare(["email"])
        initial = self.counts()
        self.app.stop_background_workers()
        self.assertEqual(self.push()[0], 503)
        self.assertEqual(initial, self.counts())
        self.assertFalse(self.sent_emails)

    def test_r370_late_commit_recheck_does_not_resend(self):
        self.prepare(["email"])
        original = self.app.dispatcher.email._smtp_sender
        joined = []
        blocker = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        def accept(*args):
            original(*args)
            blocker.execute("BEGIN IMMEDIATE")
            joined.append(time.monotonic())
        self.app.dispatcher.email._smtp_sender = accept
        try:
            for mode in ("web", "public", "compat"):
                key = "lock-" + mode
                body = {"title":"test", "channels":["email"], "idempotency_key":key}
                def send():
                    if mode == "web":
                        return self.req_json("POST", "/api/ui/test-send", json_body=body, **self.ui)
                    if mode == "compat":
                        return self.req_json("GET", f"/{self.key}.send?title=test&idempotency_key={key}")
                    return self.push(**body)
                with mock.patch.object(nh_app, "REQUEST_BUDGET_SECONDS", 24 if mode=="web" else 0.6):
                    st, _, result = send()
                elapsed = time.monotonic() - joined[-1]
                self.assertLess(elapsed, 5.5 if mode=="web" else 0.8)
                if mode == "compat":
                    self.assertEqual((st, result["code"]), (200, 202))
                    result = result["data"]
                else:
                    self.assertEqual((st, result["ok"], result["idempotency_key"]), (202, True, key))
                    self.assertIn("正在写入回执", result["message"])
                mid = result["message_id"]
                self.assertEqual(result["status"], "in_progress")
                event = self.app._idem_events[(self.uid, key)]
                self.assertFalse(event.is_set())
                self.assertEqual(self.db.get_message_receipt(mid, self.uid)["status"], "sending")
                with mock.patch.object(nh_app, "IDEMPOTENCY_WAIT_SECONDS", 0.06):
                    self.assertEqual(self.push(idempotency_key=key)[0], 202)
                if mode == "web":
                    time.sleep(max(0, 6.2 - (time.monotonic()-joined[-1])))
                held = time.monotonic()-joined[-1]
                blocker.execute("COMMIT")
                self.assertTrue(event.wait(4))
                st, _, saved = self.push(idempotency_key=key)
                self.assertEqual((st,saved["status"],saved["message_id"],saved["deduplicated"]), (200,"sent",mid,True))
                with self.db.read_conn() as conn:
                    receipt = conn.execute("SELECT provider_msg_id FROM deliveries WHERE message_id=?", (mid,)).fetchone()[0]
                self.assertEqual(receipt, str(self.sent_emails[-1]["msg"]["Message-ID"]))
                self.assertEqual(len(self.sent_emails), len(joined))
                print(f"r370 {mode} hold={held:.3f}s response={elapsed:.3f}s confirmed=sent smtp_calls=1", flush=True)
        finally:
            blocker.close()
            self.app.drain_receipts()

    def test_r370_local_writer_lock_and_partial_receipts(self):
        self.prepare(["email"])
        acquired, release = threading.Event(), threading.Event()
        def hold():
            with self.db.transaction():
                acquired.set()
                release.wait(4)
        def deliver(*args, **kw):
            thread.start()
            self.assertTrue(acquired.wait(2))
            return outcome, [{"status":outcome, "channel":"email", "provider_msg_id":identifier}]
        for outcome, identifier in (("partial", "img-1,img-2"), ("unconfirmed","")):
            acquired.clear()
            release.clear()
            thread = threading.Thread(target=hold)
            try:
                with mock.patch.object(self.app.dispatcher,"fanout",side_effect=deliver), \
                        mock.patch.object(nh_app,"REQUEST_BUDGET_SECONDS",0.4):
                    start = time.monotonic()
                    st, _, response = self.push()
                    self.assertLess(time.monotonic()-start, 1.0)
                self.assertEqual(st,202)
            finally:
                release.set()
                thread.join(2)
            self.assertTrue(response["idempotency_key"])
            data = self.push(idempotency_key=response["idempotency_key"])[2]
            self.assertEqual((data["status"],data["message_id"]), (outcome,response["message_id"]))
            with self.db.read_conn() as conn:
                self.assertEqual(conn.execute("SELECT provider_msg_id FROM deliveries WHERE message_id=?",
                                              (data["message_id"],)).fetchone()[0],identifier)

    def test_r370_ding_stream_switch(self):
        self.prepare(["dingtalk"],["dd"])
        dt = self.app.dispatcher.dingtalk
        opened, closed = [], []
        allow_b = threading.Event()
        def wait_for(predicate):
            deadline = time.monotonic()+3
            while not predicate() and time.monotonic()<deadline:
                time.sleep(0.01)
            self.assertTrue(predicate())
        class Socket:
            def __init__(self, url, **kwargs):
                self.app = url.split("/")[3].split("?")[0]
            async def __aenter__(self):
                opened.append(self.app)
                if self.app=="app-b":
                    while not allow_b.is_set():
                        await asyncio.sleep(0.01)
                return self
            async def __aexit__(self,*args):
                closed.append(self.app)
            async def recv(self):
                await asyncio.Future()
        def gateway(method, url, **kwargs):
            name = kwargs["json_body"]["clientId"]
            return 200, {"endpoint":"wss://offline.invalid/"+name, "ticket":"offline"}
        def save(**kwargs):
            self.assertEqual(self.req_json("PUT","/api/admin/providers/dingtalk",
                                           json_body=kwargs,**self.ui)[0],200)
        def challenge():
            return self.req_json("POST","/api/ui/bindings/dingtalk/challenge", **self.ui)[0]
        dt._stream_state.update(websockets_installed=True)
        dt.http = mock.Mock(request_json=gateway)
        with mock.patch.dict(os.environ, {"NOTIFY_HUB_DISABLE_WORKERS":"0"}), \
                mock.patch.object(nh_dingtalk,"HAS_WEBSOCKETS",True), \
                mock.patch.object(nh_dingtalk,"_websockets",mock.Mock(connect=Socket)):
            try:
                self.assertTrue(dt.start_stream_worker())
                wait_for(lambda: dt.readiness()["bind_ready"])
                self.assertEqual(challenge(),200)
                save(client_id="ding_client_01",client_secret="",robot_code="edited")
                self.assertTrue(dt.readiness()["bind_ready"])
                self.assertFalse(closed)
                save(client_id="app-b",client_secret="second")
                self.assertFalse(dt.readiness()["bind_ready"])
                self.assertEqual(challenge(),503)
                wait_for(lambda: opened==["ding_client_01","app-b"] and closed==["ding_client_01"])
                self.assertFalse(dt.readiness()["bind_ready"])
                self.assertEqual(self.push(groups=["dd"])[2]["status"],"sent")
                allow_b.set()
                wait_for(lambda: dt.readiness()["bind_ready"])
                self.assertEqual(challenge(),200)
                self.assertNotIn("config_fingerprint", dt.get_stream_status())
                save(client_id="app-b",client_secret="third")
                wait_for(lambda: len(opened)==3 and dt.readiness()["bind_ready"])
                save(enabled=False)
                self.assertFalse(dt.readiness()["bind_ready"])
                wait_for(lambda:len(closed)==3)
                self.assertEqual(challenge(),503)
            finally:
                dt.stop_stream_worker()
                dt._worker_thread.join(2)
            self.assertFalse(dt._worker_thread.is_alive())

    def test_r370_wecom_links(self):
        self.prepare(["wecom"])
        links = [self.app.media.save_message_image(self.uid, VALID_PNG)["url"] for _ in range(3)]
        for body in ("图"*2000, "x"*4000, "短文"):
            text = body+"\n"+"\n".join(links)
            self.assertEqual(self.push(channels=["wecom"],content=text)[2]["status"],"sent")
            result = self.transport.calls[-1]["json"]["text"]["content"]
            self.assertLessEqual(len(result.encode()),2048)
            for url in links:
                self.assertEqual(result.count(url),1)
            self.assertEqual("…（正文已截断）" in result,body!="短文")

    def test_r370_renewal_hook_scope_and_web_timeout(self):
        root = Path(self.tmpdir.name)
        hook_dir = root/"renewal-hooks"/"deploy"
        hook_dir.mkdir(parents=True)
        target = hook_dir/"notify-hub-nginx"
        other = hook_dir/"deconnect-example-cert-reload"
        env = dict(os.environ, NOTIFY_HUB_CERTBOT_DIR=str(root), STAGE_DIR=str(root))
        def run(ok=True):
            p = subprocess.run(["bash","-c",'source "$1"; STAGE_DIR="$NOTIFY_HUB_CERTBOT_DIR"; ensure_renewal_hook',
                                "test", str(APP_DIR/"deploy_de.sh")],env=env,capture_output=True)
            self.assertEqual(p.returncode==0,ok,p.stderr)
        for prefix in ("", 'test "$RENEWED_LINEAGE" = /etc/letsencrypt/live/notify.example.com || exit 0\n',
                       'case "$RENEWED_DOMAINS" in *notify.example.com*) ;; *) exit 0 ;; esac\n'):
            other.write_text("#!/bin/sh\n"+prefix+"nginx -t && systemctl reload nginx\n")
            other.chmod(0o755)
            run()
            self.assertFalse(target.exists())
        content = '#!/bin/bash\nset -euo pipefail\ntest "\u0024{RENEWED_LINEAGE:-}" = /etc/letsencrypt/live/deconnect-example || exit 0\n/usr/sbin/nginx -t\n/bin/systemctl reload nginx.service\n'
        other.write_text(content)
        run()
        run()
        self.assertEqual(other.read_text(),content)
        self.assertTrue(os.access(target,os.X_OK))
        for tool in ("nginx","systemctl"):
            exe = root/tool
            exe.write_text('#!/bin/sh\necho "$(basename "$0") $*"\n')
            exe.chmod(0o755)
        for name in ("deconnect.example.com","notify.example.com"):
            output=subprocess.check_output([str(target)],text=True,env={**env,"PATH":str(root)+":"+env["PATH"],
                         "RENEWED_LINEAGE":"/etc/letsencrypt/live/"+name})
            self.assertEqual(output,"nginx -t\nsystemctl reload nginx\n" if name.startswith("notify.") else "")
        target.write_text("custom")
        run(False)
        self.assertEqual(target.read_text(),"custom")
        tpl = (APP_DIR/"notify-hub.nginx.conf.template").read_text()
        for path in ("/api/ui/test-send","/api/v1/send"):
            block = tpl.split("location = "+path+" {",1)[1].split("}",1)[0]
            self.assertIn("proxy_read_timeout 45s;",block)

    def test_qr_rollback_short_write_and_db_error(self):
        import errno
        uid = self.bootstrap_admin()["user"]["id"]
        store = self.app.media
        store.save_provider_qr("wecom", uid, VALID_GIF)
        original = self.db.get_provider_config("wecom")["public_meta"]
        old = Path(original["qr_path"])
        for failure in (mock.patch("os.write", side_effect=OSError(errno.EFBIG, "limit")),
                        mock.patch("os.write", return_value=0),
                        mock.patch("os.fsync", side_effect=OSError("sync")),
                        mock.patch.object(self.db, "update_provider_public_meta", side_effect=sqlite3.Error())):
            with failure, self.assertRaises((OSError, sqlite3.Error)):
                store.save_provider_qr("wecom", uid, VALID_JPEG)
            self.assertEqual(self.db.get_provider_config("wecom")["public_meta"], original)
            self.assertEqual(list(self.db.qr_dir.iterdir()), [old])
            self.assertEqual(store.read_provider_qr("wecom"), (VALID_GIF, "image/gif"))
        write = os.write
        with mock.patch("os.write", side_effect=lambda fd, buf: write(fd, buf[:10])):
            store.save_provider_qr("wecom", uid, VALID_JPEG)
            item = store.save_message_image(uid, VALID_PNG)
        self.assertFalse(old.exists())
        self.assertEqual(store.read_provider_qr("wecom")[0], VALID_JPEG)
        self.assertEqual(Path(item["disk_path"]).read_bytes(), VALID_PNG)
        with mock.patch("os.write", return_value=0), self.assertRaises(OSError):
            store.save_message_image(uid, VALID_PNG)
        self.assertEqual(len(list(self.db.media_dir.iterdir())), 1)


    def test_mime_spool_roundtrip_and_dot_stuffing(self):
        items = [self.app.media.save_message_image(self.bootstrap_admin()["user"]["id"], VALID_GIF)]
        items.append(dict(items[0]))
        msg = nh_email.build_notification_mime(from_name="通知", from_email="me@example.com",
            to_email="u@example.com", title="报告", content="<test>", media_items=items, stream_images=True)
        budget = nh_email.DeliveryBudget(time.monotonic()+10)
        with nh_email.mime_spool(self.media_dir, msg, items, budget) as fp:
            self.assertEqual(os.fstat(fp.fileno()).st_mode & 0o777, 0o600)
            parsed = email.message_from_binary_file(fp)
            self.assertEqual(parsed.get_content_type(), "multipart/related")
            self.assertTrue(parsed["Date"] and parsed["Message-ID"])
            html_doc = next(p for p in parsed.walk() if p.get_content_type()=="text/html").get_payload(decode=True)
            self.assertIn(b"&lt;test&gt;", html_doc)
            images = list(parsed.get_payload())[1:]
            self.assertEqual(len({p["Content-ID"] for p in images}), 2)
            for part in images:
                self.assertEqual(part.get_payload(decode=True), VALID_GIF)
                self.assertIn(b"cid:" + part["Content-ID"].strip("<>").encode(), html_doc)
            server = OfflineSMTP()
            chunks = []
            send = server.send
            server.send = lambda chunk: (chunks.append(chunk), send(chunk))
            nh_email.stream_smtp_data(server, "a@example.com", "b@example.com",
                io.BytesIO(b".first\n.\r\n..after\nlast"), budget)
            self.assertEqual(b"".join(chunks), b"..first\r\n..\r\n...after\r\nlast\r\n.\r\n")
        self.assertFalse(list((self.media_dir / ".spool").iterdir()))

    def test_large_streaming_email(self):
        results = exercise_streaming_mail(1)
        self.assertGreater(results[0], 20 * 1024**2)


    def prepare(self, channels=(), groups=()):
        self.admin = self.bootstrap_admin()
        self.configure_all_providers(self.admin)
        self.uid = self.admin["user"]["id"]
        self.ui = dict(cookie=self.admin["cookie"], csrf=self.admin["csrf"])
        self.key = self.req_json("GET", "/api/ui/send-key", **self.ui)[2]["send_key"]
        for ch in channels:
            target = "to@example.com" if ch == "email" else "dest"
            self.db.upsert_user_binding(self.uid, ch, target, ch, is_default=True)
        urls = {"dd": ("dingtalk", "oapi.dingtalk.com/robot/send?access_token=offline123456"),
                "wx": ("wecom", "qyapi.weixin.qq.com/cgi-bin/webhook/send?key=offline123456"),
                "fs": ("feishu", "open.feishu.cn/open-apis/bot/v2/hook/offline123456")}
        for slug in groups:
            platform, url = urls[slug]
            st, _, data = self.req_json("POST", "/api/ui/groups", **self.ui, json_body={
                "name": slug, "slug": slug, "platform": platform+"_group",
                "webhook_url": "https://" + url, "is_default": slug == "dd"})
            self.assertEqual(st, 200, data)

    def push(self, images=(), **params):
        headers = {"X-Send-Key": self.key}
        fields = {"title": "test", **params}
        if images:
            headers["Content-Type"], body = encode_multipart_formdata(
                fields, [("images", "demo.png", "image/png", b) for b in images])
            return self.req_json("POST", "/api/v1/send", headers=headers, raw_body=body)
        return self.req_json("POST", "/api/v1/send", headers=headers, json_body=fields)

    def counts(self):
        with self.db.read_conn() as conn:
            return tuple(conn.execute("SELECT COUNT(*) FROM "+name).fetchone()[0] for name in
                         ("messages", "deliveries", "rate_events", "media_files", "media_reservations"))

    def test_explicit_vs_omitted_targets(self):
        self.prepare(["email"], ["dd", "wx"])
        initial = self.counts()
        for params in ({"channels":[]}, {"groups":[]}, {"groups":[], "channels":[]}, {"channels":""}):
            st, _, res = self.push(**params)
            self.assertEqual(st, 400, res)
            self.assertIn("空目标", res["error"])
        self.assertEqual(self.req_json("GET", f"/{self.key}.send?title=hi&channel=")[0], 400)
        self.assertEqual(self.req_json("POST", "/api/v1/send?groups=", headers={"X-Send-Key":self.key},
                                       json_body={"title":"hi"})[0], 400)
        self.assertEqual(self.push([VALID_PNG], groups="")[0], 400)
        self.assertEqual(self.counts(), initial)
        self.assertFalse(self.transport.calls or self.sent_emails)
        for params, expected in (({}, ["email","group:dd"]), ({"channels":[], "groups":["wx"]}, ["group:wx"]),
                                 ({"channels":["email"], "groups":[]}, ["email"])):
            self.assertEqual([d["channel"] for d in self.push(**params)[2]["deliveries"]], expected)

    def test_unconfirmed_token_exchange_does_not_disable_binding(self):
        channels = ["wecom", "dingtalk", "feishu"]
        self.prepare(channels)
        dispatcher = self.app.dispatcher
        for channel in channels:
            getattr(dispatcher, channel).clear_token_cache()
        for raw in (b"{}", b'{"code":0,"errcode":0,"accessToken":" "}'):
            with mock.patch.object(dispatcher.http, "_transport", return_value=(200, {}, raw)) as transport:
                response = self.push(channels=channels)[2]
            self.assertEqual(transport.call_count, 3)
            self.assertEqual([d["status"] for d in response["deliveries"]], ["unconfirmed"] * 3)
            self.assertEqual([b["status"] for b in self.db.list_user_bindings(self.uid).values()], ["active"] * 3)

    def test_six_delivery_contracts(self):
        channels = ["wecom","dingtalk","feishu"]
        groups = ["wx","dd","fs"]
        self.prepare(channels, groups)
        def intercept(method, url, *args):
            if "gettoken" in url or "accessToken" in url or "tenant_access_token" in url:
                return self.transport(method, url, *args)
            if raw is None:
                return self.transport(method, url, *args)
            return code, {}, raw
        self.app.dispatcher.http._transport = intercept
        for code, raw, expected in (
            (200, b"", "unconfirmed"), (200, b"<html>maintenance</html>", "unconfirmed"),
            (200, b"{}", "unconfirmed"), (200, b"[]", "unconfirmed"),
            (200, b'{"errcode":false,"code":false}', "unconfirmed"),
            (200, b'{"errcode":"0","code":"0"}', "unconfirmed"),
            (200, b'{"errcode":17,"code":17}', "failed"), (403, b"", "failed"), (200, None, "sent")):
            st, _, result = self.push(channels=channels, groups=groups)
            self.assertEqual((st,result["status"]), (200, expected), result)
            self.assertEqual([d["status"] for d in result["deliveries"]], [expected] * 6, result)
        raw = b'{"code":0,"errcode":0,"data":{},"processQueryKey":" "}'
        self.assertEqual(self.push(channels=channels)[2]["status"], "unconfirmed")
        raw = b'{"StatusCode":0}'
        self.assertEqual(self.push(groups=["fs"])[2]["status"], "sent")

    def test_partial_and_auxiliary_writes(self):
        self.prepare(["wecom", "email", "feishu", "dingtalk"], ["wx"])
        def intercept(method, url, headers, body, timeout):
            if "message/send" in url or "/batchSend" in url or "webhook/send" in url:
                data = json.loads(body)
                if data.get("msgtype") in ("text", "markdown") or data.get("msgKey") == "sampleMarkdown":
                    return 200, {}, b'{"errcode":24,"code":24}'
            return self.transport(method, url, headers, body, timeout)
        self.app.dispatcher.http._transport = intercept
        result = self.push([VALID_PNG], channels="wecom,dingtalk,group:wx")[2]
        self.assertEqual(result["status"], "partial", result)
        self.assertEqual([d["status"] for d in result["deliveries"]], ["partial"]*3)
        with self.db.read_conn() as conn:
            ids = dict(conn.execute("SELECT channel,provider_msg_id FROM deliveries"))
        self.assertTrue(ids["wecom"].startswith("wc_msg_") and ids["dingtalk"].startswith("dt_pqk_") and ids["group:wx"])
        self.app.dispatcher.http._transport = self.transport
        with mock.patch.object(self.db,"record_binding_result",side_effect=sqlite3.Error()), \
             mock.patch.object(self.db,"record_group_result",side_effect=sqlite3.Error()), \
             mock.patch.object(self.db,"increment_monthly_quota",side_effect=sqlite3.Error()):
            result = self.push(channels=["email", "feishu", "group:wx"])[2]
            self.assertEqual(result["status"], "sent", result)
            self.assertEqual([d["status"] for d in result["deliveries"]], ["sent"]*3)
        self.assertEqual(len(self.sent_emails), 1)

    def test_budget_stops_after_upload_and_preserves_binding(self):
        import urllib.error
        self.prepare(["wecom", "email"])
        hold, started = threading.Event(), threading.Event()
        def slow(method, url, *args):
            if "media/upload" in url:
                started.set()
                hold.wait(3)
            return self.transport(method, url, *args)
        dispatcher = self.app.dispatcher
        dispatcher.channel_timeout = 0.15
        dispatcher.http._transport = slow
        try:
            result = self.push([VALID_GIF],channels="wecom")[2]
            self.assertTrue(started.is_set())
            self.assertEqual(result["status"], "unconfirmed")
        finally:
            hold.set()
        for _ in range(100):
            if nh_app.MediaLease._bytes == 0:
                break
            time.sleep(0.01)
        self.assertEqual(nh_app.MediaLease._bytes, 0)
        self.assertFalse(any("message/send" in c["url"] for c in self.transport.calls))
        dispatcher.channel_timeout = 4.0
        for exc in (TimeoutError(), urllib.error.URLError(TimeoutError())):
            dispatcher.http._transport = mock.Mock(side_effect=exc)
            dispatcher.email._smtp_sender = mock.Mock(side_effect=exc)
            result = self.push()[2]
            self.assertEqual(result["status"], "unconfirmed")
            self.assertEqual([d["status"] for d in result["deliveries"]], ["unconfirmed"]*2)
            self.assertEqual([b["status"] for b in self.db.list_user_bindings(self.uid).values()], ["active"]*2)

    def test_processing_lookup_and_one_actual_send(self):
        self.prepare(["email"])
        started, release = threading.Event(), threading.Event()
        def slow(url):
            started.set()
            release.wait(5)
            return VALID_GIF, "image/gif", ".gif"
        self.app._image_fetcher = slow
        with concurrent.futures.ThreadPoolExecutor(1) as pool, mock.patch.object(nh_app,"IDEMPOTENCY_WAIT_SECONDS",0.08):
            f = pool.submit(self.push, image_url="https://example.com/sample", idempotency_key="busy")
            try:
                self.assertTrue(started.wait(2))
                st, _, a = self.push(idempotency_key="busy")
                self.assertEqual((st,a["ok"],a["status"],a["deduplicated"]), (202, True, "in_progress", True))
                st, _, b = self.req_json("GET", f"/{self.key}.send?title=test&idempotency_key=busy")
                self.assertEqual((st,b["code"],b["data"]["status"],b["data"]["deduplicated"]), (200,202,"in_progress",True))
                self.assertEqual(a["message_id"], b["data"]["message_id"])
            finally:
                release.set()
            self.assertEqual(f.result()[2]["status"], "sent")
        self.assertEqual(len(self.sent_emails), 1)

    def test_media_batch_capacity_concurrency_and_reclaim(self):
        self.prepare(["email"])
        size = len(VALID_PNG)
        initial = self.counts()
        for key in ("media_max_total_bytes", "media_max_user_bytes", "media_min_free_disk_bytes"):
            self.db.update_settings({key: 2*size-1 if key != "media_min_free_disk_bytes" else 2**52})
            with mock.patch.object(nh_media,"_write_new_file_full") as write:
                self.assertEqual(self.push([VALID_PNG]*2)[0], 507)
                write.assert_not_called()
            self.db.update_settings({key:nh_db.DEFAULT_SETTINGS[key]})
            self.assertEqual(self.counts(),initial)
        with mock.patch.object(shutil,"disk_usage",return_value=mock.Mock(free=2**31+size-1)):
            self.assertEqual(self.push([VALID_PNG])[0], 507)
        self.db.update_settings({"media_max_total_bytes":size})
        with self.app.media.reserve_images(self.uid,[VALID_PNG]):
            self.assertEqual(self.push([VALID_PNG])[0],507)
            self.assertFalse(list(self.media_dir.iterdir()))
        with mock.patch.object(nh_media, "_write_new_file_full", side_effect=OSError("offline")):
            self.assertEqual(self.push([VALID_PNG])[0],500)
        self.assertEqual(self.counts(),initial)
        self.assertFalse(self.sent_emails)
        # Pause the first real request between reservation and creation. Only it may write or consume quota.
        started, release = threading.Event(), threading.Event()
        original_write = nh_media._write_new_file_full
        def slow_write(*args):
            started.set()
            release.wait(5)
            return original_write(*args)
        with mock.patch.object(nh_media, "_write_new_file_full", side_effect=slow_write) as write, \
                concurrent.futures.ThreadPoolExecutor(1) as pool:
            first = pool.submit(self.push, [VALID_PNG])
            try:
                self.assertTrue(started.wait(3))
                before = self.counts()
                self.assertEqual(before[-1], 1)
                self.assertEqual(self.push([VALID_PNG])[0], 507)
                self.assertEqual(self.counts(), before)
                self.assertEqual(write.call_count, 1)
                self.assertFalse(self.sent_emails)
            finally:
                release.set()
            result = first.result()[2]
        self.assertEqual(len(self.sent_emails), 1)
        token = result["media"][0]["token"]
        self.assertEqual(self.push([VALID_PNG])[0],507)
        with mock.patch.object(Path, "read_bytes", side_effect=FileNotFoundError()):
            self.assertEqual(self.req("GET","/m/"+token)[0],404)
        with mock.patch.object(Path, "unlink",side_effect=PermissionError()):
            st, _, data = self.req_json("DELETE","/api/ui/media/"+token,**self.ui)
            self.assertEqual((st,data["link_revoked"],data["file_deleted"]),(200,True,False))
        self.assertEqual(self.req("GET","/m/"+token)[0],404)
        self.assertEqual(nh_media.cleanup_expired(self.db)["media_files_unlinked"],1)
        self.assertEqual(self.push([VALID_PNG])[0],200)
        view = self.req_json("GET","/api/admin/overview",**self.ui)[2]
        self.assertEqual((view["media_total_bytes"],view["media_max_total_bytes"]),(size,size))
        self.assertGreater(view["disk_free_bytes"],0)

    def test_heavy_slots_held_through_timeout(self):
        self.prepare(["email"])
        running = threading.Barrier(3)
        release = threading.Event()
        def blocked(*args):
            running.wait(4)
            release.wait(4)
        self.app.dispatcher.channel_timeout = 0.4
        self.app.dispatcher.email._smtp_sender = blocked
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            fs = [pool.submit(self.push, [VALID_PNG]) for _ in range(2)]
            try:
                running.wait(4)
                for f in fs:
                    self.assertEqual(f.result()[2]["status"],"unconfirmed")
                before = self.counts()
                st, hdrs, _ = self.push([VALID_PNG])
                self.assertEqual(st,503)
                self.assertIn("retry-after",hdrs)
                self.assertEqual(before,self.counts())
            finally:
                release.set()
        self.app.dispatcher._executor.shutdown(wait=True)
        self.assertEqual(nh_app.MediaLease._bytes, 0)


    def test_migrate_and_preserve_existing_receipts(self):
        self.prepare(["email"])
        mid = self.push()[2]["message_id"]
        with self.db.transaction() as conn:
            conn.execute("ALTER TABLE deliveries RENAME TO newer")
            conn.execute(nh_db.DELIVERY_SCHEMA.replace("'partial', ", ""))
            conn.execute("INSERT INTO deliveries SELECT * FROM newer")
            conn.execute("DROP TABLE newer")
            previous = tuple(conn.execute("SELECT * FROM deliveries").fetchone())
        upgraded = nh_db.Database(self.db_path, self.box)
        with upgraded.transaction() as conn:
            self.assertEqual(tuple(conn.execute("SELECT * FROM deliveries").fetchone()), previous)
            conn.execute("UPDATE deliveries SET status='partial' WHERE message_id=?", (mid,))
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        self.assertEqual(upgraded.get_message_receipt(mid,self.uid)["deliveries"][0]["status"],"partial")

    def test_dingtalk_readiness_and_bounded_cache(self):
        self.prepare(["dingtalk","wecom","feishu"],["dd"])
        dt = self.app.dispatcher.dingtalk
        for installed, status in ((False,"online"),(True,"degraded"),(True,"idle"),(True,"disconnected"),(True,"error"),(True,"online")):
            dt._stream_state.update(websockets_installed=installed, status=status,
                                    config_fingerprint=dt.config_fingerprint(self.db.get_provider_config("dingtalk")))
            bootstrap = self.req_json("GET","/api/ui/bootstrap",**self.ui)[2]
            d = next(x for x in bootstrap["bindings"] if x["channel"] == "dingtalk")
            ready = installed and status=="online"
            self.assertEqual((d["send_ready"],d["bind_ready"]),(True,ready))
            if not ready:
                self.assertTrue(d["bind_reason"])
                self.assertEqual(self.push(channels=["dingtalk"],groups=["dd"])[2]["status"],"sent")
            self.assertEqual(self.req_json("POST","/api/ui/bindings/dingtalk/challenge",**self.ui)[0],200 if ready else 503)
        self.push()
        for name in ("wecom","feishu","dingtalk"):
            ch = getattr(self.app.dispatcher,name)
            self.assertTrue(ch._token_cache)
            cache = ch._token_cache
            cache["expired"] = ("expired", 0)
            ch.lookup_token("missing",time.time())
            self.assertNotIn("expired",cache)
            for i in range(12):
                ch.store_token(cache,str(i),"test",time.time()+600)
            self.assertLessEqual(len(ch._token_cache),8)
            self.assertEqual(self.req_json("PUT","/api/admin/providers/"+name,json_body={"enabled":False},**self.ui)[0],200)
            ch.store_token(cache, "late", "test",time.time()+600)
            self.assertFalse(ch._token_cache)

    def test_long_links_and_utf8(self):
        self.prepare(["wecom"], ["wx","dd"])
        large = VALID_PNG + bytes(2*1024**2)
        for text,n in (("a"*4096,1),("图"*2000,3)):
            self.transport.calls.clear()
            res = self.push([large]*n,content=text,groups="wx,dd")[2]
            self.assertEqual(res["status"],"sent",res)
            self.assertEqual(len(self.transport.calls),2)
            for call in self.transport.calls:
                md = call["json"]["markdown"]
                value = md.get("content") or md["text"]
                self.assertLessEqual(len(value.encode()),4096 if "content" in md else 12000)
                for item in res["media"]:
                    self.assertIn(item["url"],value)
                if "content" in md:
                    self.assertIn("…",value)
        self.push(channels=["wecom"],content="文"*2250)
        body = self.transport.calls[-1]["json"]["text"]["content"]
        self.assertLessEqual(len(body.encode()),2048)
        self.assertTrue(body.endswith("…"))

    def test_numeric_validation_server_and_generic_error(self):
        self.prepare()
        for query in ("abc", "-1", "0", "101", "", "2.5"):
            st, _, err = self.req_json("GET","/api/ui/messages?limit="+query,**self.ui)
            self.assertEqual(st,400)
            self.assertIn("历史条数",err["error"])
        for v in (None, [], {}, True, 1.3, "xyz", 0, 65536):
            for path,key in (("settings","rate_limit_hourly"),("providers/smtp","port")):
                self.assertEqual(self.req_json("PUT","/api/admin/"+path,json_body={key:v},**self.ui)[0],400)
        with mock.patch.object(self.db,"list_user_messages",side_effect=RuntimeError("private-value")):
            st, _, err = self.req_json("GET","/api/ui/messages",**self.ui)
            self.assertEqual(st,500)
            self.assertNotIn("private-value",str(err))
        with nh_app.create_server(self.app,"::1",0) as v6:
            self.assertEqual(v6.address_family,socket.AF_INET6)
            t = threading.Thread(target=v6.handle_request,daemon=True)
            t.start()
            conn = http.client.HTTPConnection("::1",v6.server_port,timeout=3)
            try:
                conn.request("GET","/api/health")
                self.assertEqual(conn.getresponse().status,200)
            finally:
                conn.close()
                t.join(2)

    def test_release_paths_flags_rotation_and_rollback(self):
        root = Path(self.tmpdir.name).resolve()
        src, app = root/"release", root/"live"
        shutil.copytree(APP_DIR,src)
        script = src/"deploy_de.sh"
        env = dict(os.environ, NOTIFY_HUB_APP_DIR=str(app),NOTIFY_HUB_NGINX_CONF=str(root/"site"),
                   NOTIFY_HUB_SYSTEMD_DIR=str(root/"units"),NOTIFY_HUB_BACKUP_ROOT=str(root/"backup"),
                   NOTIFY_HUB_ACME_WEBROOT=str(root/"www"), NOTIFY_HUB_CERTBOT_DIR=str(root/"certbot"))
        (root/"units").mkdir()
        if not shutil.which("sha256sum"):
            (root/"sha256sum").write_text('#!/bin/bash\nexec shasum -a 256 "$@"\n')
            (root/"sha256sum").chmod(0o755)
            env["PATH"] = str(root)+":"+env["PATH"]
        other = root/"other"
        other.symlink_to(src,target_is_directory=True)
        for overlap in (src,root,src/"child",other,other/"new"/"child"):
            bad = subprocess.run(["bash",str(script),"--apply"],env={**env,"NOTIFY_HUB_APP_DIR":str(overlap)},capture_output=True)
            self.assertEqual(bad.returncode,64)
        for flags in ([],["--apply","--rollback"],["--apply","--dry-run"],["--apply","--status"],
                      ["--apply","--render-nginx",str(root/"out")],["--dry-run"],["--status"]):
            r = subprocess.run(["bash",str(script),"--rollback-first",*flags],env=env,capture_output=True)
            self.assertEqual(r.returncode,64)
        def run(command, success=True):
            prefix = ('source "$1"; require_deployment_host(){ return 0; }; nginx(){ return 0; }; '
                      'systemctl(){ case "$1" in is-active) echo inactive; return 3;; is-enabled) echo disabled; return 1;; esac; return 0; }; ')
            r = subprocess.run(["bash","-c",prefix+command,"sandbox",str(script)],env=env,capture_output=True,text=True)
            self.assertEqual(r.returncode==0,success,r.stderr+r.stdout)
        run('ensure_first_snapshot; create_snapshot "$BACKUP_PRIOR"; install_application; echo v1 > "$APP_DIR/app.py"; echo old > "$NGINX_CONF"')
        run("main --rollback --apply", False)
        self.assertTrue((app/"app.py").exists())
        run('create_snapshot "$BACKUP_PRIOR"; create_snapshot "$BACKUP_PRIOR"')
        (src/"app.py").write_text("v2\n")
        run('install_application; echo new > "$NGINX_CONF"')
        prior = root/"backup"/"prior"
        def check_live():
            run("main --rollback --apply", False)
            self.assertEqual((app/"app.py").read_text(),"v2\n")
            self.assertEqual((root/"site").read_text(),"new\n")
        for name in ("had_app_dir","timer_active","service_enabled","backup.tar","sha256sums.txt"):
            marker = prior/name
            old = marker.read_bytes()
            if name == "backup.tar":
                marker.write_bytes(old[:16])
            elif name == "sha256sums.txt":
                marker.write_bytes(b"\n".join(old.splitlines()[1:])+b"\n")
            else:
                marker.unlink()
            check_live()
            marker.write_bytes(old)
        prior.rename(root/"saved")
        check_live()
        (root/"saved").rename(prior)
        run("main --rollback --apply")
        self.assertEqual((app/"app.py").read_text(),"v1\n")
        self.assertEqual((root/"site").read_text(),"old\n")
        run("main --rollback-first --apply")
        self.assertFalse(app.exists() or (root/"site").exists())
        run('render_nginx_conf "$NGINX_CONF" /test/cert /test/key; STAGE_DIR="$BACKUP_ROOT"; ensure_renewal_hook; ensure_renewal_hook')
        self.assertIn("root "+str(root/"www")+";", (root/"site").read_text())
        hook=root/"certbot"/"renewal-hooks"/"deploy"/"notify-hub-nginx"
        self.assertIn("nginx -t && systemctl reload nginx",hook.read_text())
        hook.write_text("custom")
        run('STAGE_DIR="$BACKUP_ROOT"; ensure_renewal_hook',False)
        self.assertEqual(hook.read_text(),"custom")
        other_hook = hook.with_name("other")
        hook.rename(other_hook)
        other_hook.write_text("#!/bin/sh\nnginx -t && systemctl reload nginx\n")
        run('STAGE_DIR="$BACKUP_ROOT"; ensure_renewal_hook')
        self.assertFalse(hook.exists())


    def test_late_confirmation_keeps_id_without_changing_unknown_status(self):
        self.prepare(["email"])
        release = threading.Event()
        started = threading.Event()
        def late(*args):
            started.set()
            release.wait(3)
        dispatcher = self.app.dispatcher
        dispatcher.channel_timeout = 0.18
        dispatcher.email._smtp_sender = late
        try:
            result = self.push(idempotency_key="late")[2]
            self.assertTrue(started.is_set())
            self.assertEqual(result["status"], "unconfirmed")
        finally:
            release.set()
            dispatcher._executor.shutdown(wait=True)
            self.app.drain_receipts()
        with self.db.read_conn() as c:
            status, receipt = c.execute("SELECT status,provider_msg_id FROM deliveries").fetchone()
        self.assertEqual(status,"unconfirmed")
        self.assertTrue(receipt)
        self.assertTrue(self.push(idempotency_key="late")[2]["deduplicated"])

    def test_shared_fetch_and_oauth_deadline(self):
        from channels import http_client
        self.prepare(["email"])
        remaining = []
        fake_time = mock.Mock(wraps=time)
        fake_time.monotonic.return_value = 10.0
        def fetch(url, timeout):
            remaining.append(timeout)
            fake_time.monotonic.return_value += 5.0 if len(remaining) < 3 else 2.1
            return VALID_PNG, "image/png", ".png"
        with mock.patch.object(nh_app,"time",fake_time), mock.patch.object(nh_app,"fetch_image_url",fetch):
            resp = self.push(image_urls=["https://example.org/img"]*3)
        self.assertEqual(resp[0],400)
        self.assertEqual(remaining, [8.0, 7.0, 2.0])
        self.assertFalse(self.sent_emails)
        self.assertFalse(list(self.media_dir.iterdir()))

        feishu = self.app.dispatcher.feishu
        url = feishu.build_oauth_authorize_url(self.uid,"local")
        state = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["state"][0]
        remaining.clear()
        def exchange(method, url, headers, body, timeout):
            remaining.append(timeout)
            fake_time.monotonic.return_value += 6.0 if len(remaining)<3 else 1.0
            if url.endswith("/oidc/access_token"):
                return 200, {}, b'{"code":0,"data":{"access_token":"local"}}'
            if url.endswith("/user_info"):
                return 200, {}, b'{"code":0,"data":{"open_id":"offline"}}'
            return self.transport(method,url,headers,body,timeout)
        feishu.http._transport = exchange
        with mock.patch.object(nh_feishu,"time",fake_time), mock.patch.object(http_client,"time",fake_time):
            ok, note = feishu.handle_oauth_callback("code",state,{"user":{"id":self.uid},"token_hash":"local"})
        self.assertTrue(ok,note)
        self.assertEqual(remaining,[10.0,9.0,3.0])
        self.assertLessEqual(nh_app.REQUEST_BUDGET_SECONDS,24)
        self.assertLessEqual(nh_app.IDEMPOTENCY_WAIT_SECONDS,10)

    def test_smtp_wire_timeout_and_cleanup(self):
        self.prepare(["email"])
        self.app.dispatcher.email._smtp_sender = None
        for error, status in ((smtplib.SMTPServerDisconnected("timed out"),"unconfirmed"),
                              (socket.timeout(), "unconfirmed"), (smtplib.SMTPDataError(550,b"no"), "failed")):
            peer = OfflineSMTP()
            peer.getreply = mock.Mock(side_effect=error)
            with mock.patch.object(nh_email,"_open_smtp_connection",return_value=peer):
                result = self.push([VALID_JPEG],channels="email")[2]
            self.assertEqual(result["status"],status,result)
            if status=="unconfirmed":
                self.assertEqual(self.db.list_user_bindings(self.uid)["email"]["status"],"active")
            self.assertFalse(list((self.media_dir/".spool").iterdir()))


class TestCryptoCompatibility(unittest.TestCase):
    def test_fips_197_aes_128_and_256_vectors(self) -> None:
        # NIST FIPS-197 Appendix C.1 (AES-128)
        key128 = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        expected128 = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
        rk128 = crypto_util._expand_key(key128)
        self.assertEqual(crypto_util._aes_encrypt_block(pt, rk128), expected128)
        self.assertEqual(crypto_util._aes_decrypt_block(expected128, rk128), pt)

        # NIST FIPS-197 Appendix C.3 (AES-256)
        key256 = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        expected256 = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        rk256 = crypto_util._expand_key(key256)
        self.assertEqual(crypto_util._aes_encrypt_block(pt, rk256), expected256)
        self.assertEqual(crypto_util._aes_decrypt_block(expected256, rk256), pt)

    def test_fernet_and_aes_cross_compatibility(self) -> None:
        key = crypto_util.generate_master_key()
        pure_f = crypto_util.PureFernet(key)
        box = crypto_util.SecretBox(key)

        sample = b"hello notify-hub \xe4\xb8\xad\xe6\x96\x87 secret payload!"
        tok_pure = pure_f.encrypt(sample)
        self.assertEqual(box.decrypt_bytes(tok_pure.decode("ascii")), sample)
        tok_box = box.encrypt_bytes(sample)
        self.assertEqual(pure_f.decrypt(tok_box), sample)

        # Tamper detection & TTL expiration
        tampered = tok_pure[:-4] + b"AAAA"
        with self.assertRaises(crypto_util.InvalidToken):
            pure_f.decrypt(tampered)
        old_tok = pure_f.encrypt_at_time(sample, 1000)
        with self.assertRaises(crypto_util.InvalidToken):
            pure_f.decrypt_at_time(old_tok, ttl=60, current_time=2000)

        # AES-256-CBC pure vs active backend (native cryptography on Py3.12)
        k256 = os.urandom(32)
        iv = os.urandom(16)
        padded = crypto_util.pkcs7_pad(sample, 32)
        ct_pure = crypto_util.pure_aes_cbc_encrypt(k256, iv, padded)
        ct_active = crypto_util.aes_cbc_encrypt(k256, iv, padded)
        self.assertEqual(ct_pure, ct_active)
        self.assertEqual(crypto_util.pkcs7_unpad(crypto_util.aes_cbc_decrypt(k256, iv, ct_pure), 32), sample)

        if crypto_util.HAS_CRYPTOGRAPHY:
            from cryptography.fernet import Fernet as NativeFernet

            nf = NativeFernet(key.encode("ascii"))
            self.assertEqual(nf.decrypt(pure_f.encrypt(sample)), sample)
            self.assertEqual(pure_f.decrypt(nf.encrypt(sample)), sample)

    def test_rfc7914_scrypt_vector_and_cross_compat(self) -> None:
        # RFC 7914 Section 12 test vector 1: scrypt("", "", 16, 1, 1, 64)
        expected = bytes.fromhex(
            "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
            "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        )
        self.assertEqual(crypto_util.pure_scrypt(b"", b"", 16, 1, 1, 64), expected)
        self.assertEqual(crypto_util.derive_scrypt(b"", b"", 16, 1, 1, 64), expected)

        pw_hash = nh_auth.hash_password("SuperSecretPassword123!")
        self.assertTrue(
            pw_hash.startswith("scrypt$16384$8$1$") or pw_hash.startswith("pbkdf2_sha256$600000$"),
            f"Unexpected weak default password hash: {pw_hash}",
        )
        self.assertTrue(nh_auth.verify_password("SuperSecretPassword123!", pw_hash))
        self.assertFalse(nh_auth.verify_password("WrongPassword123!", pw_hash))

    def test_redaction_helper(self) -> None:
        raw = (
            "Failed Authorization: Bearer nk_abcdef1234567890 "
            "https://oapi.dingtalk.com/robot/send?access_token=topsecret999&sign=abc "
            "https://open.feishu.cn/open-apis/bot/v2/hook/hookid123456 "
            "https://notify.example.com/nk_abcdef1234567890.send "
            "explicit=MyHiddenPass999"
        )
        redacted = crypto_util.redact_secrets(raw, extra_secrets=("MyHiddenPass999",))
        for leak in ("nk_abcdef1234567890", "topsecret999", "hookid123456", "MyHiddenPass999"):
            self.assertNotIn(leak, redacted)
        self.assertIn("[REDACTED]", redacted)


# ===========================================================================
# 2. AC-1: Auth, Atomic Invite Codes, CSRF, SendKey & Tenant Isolation
# ===========================================================================


class TestAuthIsolationAndCSRF(LiveServerTestBase):
    def test_bootstrap_cookie_flags_and_second_setup_blocked(self) -> None:
        st, _, status_data = self.req_json("GET", "/api/auth/status")
        self.assertEqual(st, 200)
        self.assertTrue(status_data["needs_setup"])

        # Reject short password
        st_bad, _, _ = self.req_json("POST", "/api/auth/setup", json_body={"username": "admin", "password": "short"})
        self.assertEqual(st_bad, 400)

        # HTTPS proxy header triggers Secure flag on cookie
        st_ok, hdrs, data = self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "admin", "password": "StrongPassword123!"},
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(st_ok, 200)
        sc = hdrs.get("set-cookie", "")
        self.assertIn("HttpOnly", sc)
        self.assertIn("SameSite=Lax", sc)
        self.assertIn("Path=/", sc)
        self.assertIn("Secure", sc)

        # Second bootstrap attempt blocked
        st_again, _, _ = self.req_json("POST", "/api/auth/setup", json_body={"username": "admin2", "password": "StrongPassword123!"})
        self.assertEqual(st_again, 403)

    def test_invite_validation_and_concurrent_race_cap(self) -> None:
        admin = self.bootstrap_admin()

        # Missing / invalid invite rejected
        st_no, _, _ = self.req_json("POST", "/api/auth/register", json_body={"username": "u0", "password": "ValidPassword123!", "invite_code": ""})
        self.assertEqual(st_no, 400)
        st_bad, _, _ = self.req_json("POST", "/api/auth/register", json_body={"username": "u0", "password": "ValidPassword123!", "invite_code": "NH-NOPE-0000"})
        self.assertEqual(st_bad, 403)

        # Revoked invite rejected
        _, _, inv1 = self.req_json(
            "POST", "/api/admin/invites", json_body={"max_uses": 5, "expires_hours": 24}, cookie=admin["cookie"], csrf=admin["csrf"]
        )
        code_rev = inv1["invite"]["code"]
        self.req_json("POST", f"/api/admin/invites/{code_rev}/revoke", cookie=admin["cookie"], csrf=admin["csrf"])
        st_rev, _, _ = self.req_json("POST", "/api/auth/register", json_body={"username": "u_rev", "password": "ValidPassword123!", "invite_code": code_rev})
        self.assertEqual(st_rev, 403)

        # Expired invite rejected
        _, _, inv2 = self.req_json(
            "POST", "/api/admin/invites", json_body={"max_uses": 5, "expires_hours": 1}, cookie=admin["cookie"], csrf=admin["csrf"]
        )
        code_exp = inv2["invite"]["code"]
        with self.db.transaction() as conn:
            conn.execute("UPDATE invites SET expires_at = ? WHERE code = ?", (int(time.time()) - 10, code_exp))
        st_exp, _, _ = self.req_json("POST", "/api/auth/register", json_body={"username": "u_exp", "password": "ValidPassword123!", "invite_code": code_exp})
        self.assertEqual(st_exp, 403)

        # Concurrent invite race: max_uses=2 with 6 parallel threads -> EXACTLY 2 succeed!
        _, _, inv3 = self.req_json(
            "POST", "/api/admin/invites", json_body={"max_uses": 2, "expires_hours": 24}, cookie=admin["cookie"], csrf=admin["csrf"]
        )
        race_code = inv3["invite"]["code"]

        def attempt_reg(idx: int) -> int:
            status_code, _, _ = self.req_json(
                "POST",
                "/api/auth/register",
                json_body={"username": f"racer_{idx}", "password": "ValidPassword123!", "invite_code": race_code},
            )
            return status_code

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            results = list(ex.map(attempt_reg, range(6)))

        self.assertEqual(results.count(200), 2, f"Expected exactly 2 winners, got {results}")
        self.assertEqual(results.count(403), 4, f"Expected 4 rejections, got {results}")

    def test_csrf_brute_force_disabled_user_and_tenant_isolation(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        alice = self.create_member(admin, "alice")
        bob = self.create_member(admin, "bob")

        # Missing CSRF rejected on state-changing routes
        st_nocsrf, _, _ = self.req_json("POST", "/api/ui/send-key/reset", cookie=alice["cookie"])
        self.assertEqual(st_nocsrf, 403)
        st_badcsrf, _, _ = self.req_json("POST", "/api/ui/send-key/reset", cookie=alice["cookie"], csrf="wrong_token")
        self.assertEqual(st_badcsrf, 403)

        # Non-admin blocked from admin endpoints
        st_adm, _, _ = self.req_json("GET", "/api/admin/overview", cookie=alice["cookie"])
        self.assertEqual(st_adm, 403)

        # Alice creates group, media, challenge, and sends message
        st_g, _, grp_res = self.req_json(
            "POST",
            "/api/ui/groups",
            json_body={
                "platform": "dingtalk_group",
                "name": "Alice群",
                "slug": "alice-ops",
                "webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=alice_tok_12345678",
                "is_default": True,
            },
            cookie=alice["cookie"],
            csrf=alice["csrf"],
        )
        self.assertEqual(st_g, 200)
        gid = grp_res["group"]["id"]

        _, _, chal_res = self.req_json("POST", "/api/ui/bindings/wecom/challenge", cookie=alice["cookie"], csrf=alice["csrf"])
        cid = chal_res["challenge"]["challenge_id"]

        ctype, body = encode_multipart_formdata(
            {"title": "Alice秘密通知", "content": "仅Alice可见", "groups": "alice-ops"},
            [("images", "a.png", "image/png", VALID_PNG)],
        )
        st_s, _, send_res = self.req_json(
            "POST", "/api/ui/test-send", raw_body=body, headers={"Content-Type": ctype}, cookie=alice["cookie"], csrf=alice["csrf"]
        )
        self.assertEqual(st_s, 200, send_res)
        media_tok = send_res["media"][0]["token"]

        # Bob cannot access, edit, test, or delete Alice's group, challenge, messages, or media
        self.assertEqual(self.req_json("PATCH", f"/api/ui/groups/{gid}", json_body={"name": "hack"}, cookie=bob["cookie"], csrf=bob["csrf"])[0], 404)
        self.assertEqual(self.req_json("DELETE", f"/api/ui/groups/{gid}", cookie=bob["cookie"], csrf=bob["csrf"])[0], 404)
        self.assertEqual(self.req_json("POST", f"/api/ui/groups/{gid}/test", cookie=bob["cookie"], csrf=bob["csrf"])[0], 404)
        self.assertEqual(self.req_json("GET", f"/api/ui/bindings/wecom/challenge/{cid}", cookie=bob["cookie"])[0], 404)
        self.assertEqual(self.req_json("DELETE", f"/api/ui/media/{media_tok}", cookie=bob["cookie"], csrf=bob["csrf"])[0], 404)

        _, _, bob_msgs = self.req_json("GET", "/api/ui/messages", cookie=bob["cookie"])
        self.assertEqual(bob_msgs["messages"], [])

        # Bob sending to Alice's group slug fails with 404 BEFORE charging Bob's quota (R3-11)
        _, _, bob_key_res = self.req_json("GET", "/api/ui/send-key", cookie=bob["cookie"])
        bob_key = bob_key_res["send_key"]
        bob_quota_before = self.app.limiter.get_usage(f"user_hourly:{bob['user']['id']}", 3600)
        st_cross, _, cross_res = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "越权测试", "content": "hi", "groups": ["alice-ops"]},
            headers={"Authorization": f"Bearer {bob_key}"},
        )
        self.assertEqual(st_cross, 404, cross_res)
        self.assertFalse(cross_res["ok"])
        self.assertEqual(self.app.limiter.get_usage(f"user_hourly:{bob['user']['id']}", 3600), bob_quota_before)

        # SendKey reset invalidates old key immediately
        _, _, ak1 = self.req_json("GET", "/api/ui/send-key", cookie=alice["cookie"])
        old_key = ak1["send_key"]
        _, _, rot = self.req_json("POST", "/api/ui/send-key/reset", cookie=alice["cookie"], csrf=alice["csrf"])
        new_key = rot["send_key"]
        self.assertNotEqual(old_key, new_key)
        self.assertEqual(
            self.req_json("POST", "/api/v1/send", json_body={"title": "t"}, headers={"X-Send-Key": old_key})[0],
            401,
        )
        self.assertEqual(
            self.req_json("POST", "/api/v1/send", json_body={"title": "t"}, headers={"X-Send-Key": new_key})[0],
            200,
        )

        # Disabled user rejected on login and SendKey
        self.req_json("PATCH", f"/api/admin/users/{bob['user']['id']}", json_body={"disabled": True}, cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(self.req_json("POST", "/api/auth/login", json_body={"username": "bob", "password": "MemberPass1234!"})[0], 403)
        self.assertEqual(self.req_json("POST", "/api/v1/send", json_body={"title": "t"}, headers={"Authorization": f"Bearer {bob_key}"})[0], 401)

        # Login brute force triggers 429 with Retry-After
        self.db.update_settings({"rate_limit_login_per_15m": 3})
        for _ in range(3):
            self.req_json("POST", "/api/auth/login", json_body={"username": "alice", "password": "WrongPassword!"}, headers={"X-Real-IP": "198.51.100.9"})
        st_429, hdrs_429, _ = self.req_json("POST", "/api/auth/login", json_body={"username": "alice", "password": "WrongPassword!"}, headers={"X-Real-IP": "198.51.100.9"})
        self.assertEqual(st_429, 429)
        self.assertIn("retry-after", hdrs_429)


# ===========================================================================
# 3. AC-2: Public Push API, ServerChan Compatibility & Idempotency
# ===========================================================================


class TestPublicPushAndServerChan(LiveServerTestBase):
    def test_v1_send_serverchan_and_concurrent_idempotency(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        self.db.upsert_user_binding(admin["user"]["id"], "wecom", "wc_u1", "个人微信 · wc_u1", is_default=True)
        _, _, sk_res = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        send_key = sk_res["send_key"]

        # 1. Multipart upload with 2 images via /api/v1/send
        ctype, body = encode_multipart_formdata(
            {"title": "图文测试", "content": "两张原图", "idempotency_key": "idem-key-001"},
            [
                ("images", "one.png", "image/png", VALID_PNG),
                ("image", "two.jpg", "image/jpeg", VALID_JPEG),
            ],
        )
        st, _, res1 = self.req_json(
            "POST",
            "/api/v1/send",
            raw_body=body,
            headers={"Authorization": f"Bearer {send_key}", "Content-Type": ctype},
        )
        self.assertEqual(st, 200, res1)
        self.assertEqual(res1["status"], "sent")
        self.assertFalse(res1["deduplicated"])
        self.assertEqual(len(res1["media"]), 2)
        calls_after_first = len(self.transport.calls)

        # Duplicate idempotency_key -> HTTP 200, deduplicated=True, ZERO extra downstream calls or rate-limit charge!
        hourly_before = self.app.limiter.get_usage(f"user_hourly:{admin['user']['id']}", 3600)
        st_dup, _, res_dup = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "重复提交", "content": "不应重发", "idempotency_key": "idem-key-001"},
            headers={"X-Send-Key": send_key},
        )
        self.assertEqual(st_dup, 200)
        self.assertTrue(res_dup["deduplicated"])
        self.assertEqual(res_dup["message_id"], res1["message_id"])
        self.assertEqual(len(self.transport.calls), calls_after_first)
        self.assertEqual(self.app.limiter.get_usage(f"user_hourly:{admin['user']['id']}", 3600), hourly_before)

        # 2. Concurrent identical idempotency_key race -> downstream called only ONCE
        self.transport.calls.clear()
        self.transport.delay_hosts["qyapi.weixin.qq.com"] = 0.08

        def fire(_i: int) -> Dict[str, Any]:
            _, _, r = self.req_json(
                "POST",
                "/api/v1/send",
                json_body={"title": "并发幂等", "content": "body", "idempotency_key": "idem-concurrent-99"},
                headers={"Authorization": f"Bearer {send_key}"},
            )
            return r

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
            outs = list(ex.map(fire, range(5)))
        self.transport.delay_hosts.clear()
        msg_ids = {o["message_id"] for o in outs}
        self.assertEqual(len(msg_ids), 1)
        self.assertEqual(sum(1 for o in outs if not o["deduplicated"]), 1)
        self.assertEqual(sum(1 for o in outs if o["deduplicated"]), 4)
        send_calls = [c for c in self.transport.calls if c["path"] == "/cgi-bin/message/send"]
        self.assertEqual(len(send_calls), 1)

        # 3. ServerChan POST & GET compatibility
        form_bytes = urllib.parse.urlencode({"title": "Server酱POST", "desp": "正文内容", "idempotency_key": "sc-1"}).encode()
        st_sc1, _, sc1 = self.req_json(
            "POST",
            f"/{send_key}.send",
            raw_body=form_bytes,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st_sc1, 200, sc1)
        self.assertEqual(sc1["code"], 0)
        self.assertEqual(sc1["message"], "success")
        self.assertTrue(sc1["data"]["pushid"].isdigit())

        st_sc2, _, sc2 = self.req_json("GET", f"/{send_key}.send?text=ServerChanGET&content=hello&idempotency_key=sc-1")
        self.assertEqual(st_sc2, 200)
        self.assertEqual(sc2["code"], 0)
        self.assertTrue(sc2["data"]["deduplicated"])
        self.assertEqual(sc2["data"]["message_id"], sc1["data"]["message_id"])

        # Invalid key on ServerChan returns non-zero code
        st_sc_bad, _, sc_bad = self.req_json("GET", "/nk_invalid_key_999999.send?title=x")
        self.assertEqual(st_sc_bad, 401)
        self.assertNotEqual(sc_bad["code"], 0)


# ===========================================================================
# 4. AC-3, AC-4, AC-5, AC-6: All 4 Personal Channels End-to-End
# ===========================================================================


class TestFourPersonalChannels(LiveServerTestBase):
    def test_ac3_wecom_crypt_bind_dedup_and_image_send(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        crypt = nh_wecom.WXBizMsgCrypt("wecom_cb_token_abc", WECOM_AES_KEY_43, "ww_test_corp_01")

        # GET echostr verification
        enc_echo = crypt.encrypt_str("echo_challenge_42")
        ts, nonce = "1700000001", "nonce123"
        sig = crypt.compute_signature(ts, nonce, enc_echo)
        q = urllib.parse.urlencode({"msg_signature": sig, "timestamp": ts, "nonce": nonce, "echostr": enc_echo})
        st, _, raw = self.req("GET", f"/callbacks/wecom?{q}")
        self.assertEqual(st, 200)
        self.assertEqual(raw.decode("utf-8"), "echo_challenge_42")

        # Tampered signature & mismatched corp_id rejected
        q_bad = urllib.parse.urlencode({"msg_signature": "0" * 40, "timestamp": ts, "nonce": nonce, "echostr": enc_echo})
        self.assertEqual(self.req("GET", f"/callbacks/wecom?{q_bad}")[0], 403)
        wrong_crypt = nh_wecom.WXBizMsgCrypt("wecom_cb_token_abc", WECOM_AES_KEY_43, "ww_wrong_corp")
        wrong_echo = wrong_crypt.encrypt_str("hi")
        wrong_sig = wrong_crypt.compute_signature(ts, nonce, wrong_echo)
        q_wrong = urllib.parse.urlencode({"msg_signature": wrong_sig, "timestamp": ts, "nonce": nonce, "echostr": wrong_echo})
        self.assertEqual(self.req("GET", f"/callbacks/wecom?{q_wrong}")[0], 403)

        # Create 6-digit challenge -> POST encrypted XML -> auto-bind & encrypted confirmation reply
        st_c, _, chal = self.req_json("POST", "/api/ui/bindings/wecom/challenge", cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_c, 200)
        code = chal["challenge"]["code"]
        cid = chal["challenge"]["challenge_id"]

        in_xml = (
            "<xml><ToUserName><![CDATA[ww_test_corp_01]]></ToUserName>"
            "<FromUserName><![CDATA[zhangsan_wx]]></FromUserName>"
            "<CreateTime>1700000002</CreateTime><MsgType><![CDATA[text]]></MsgType>"
            f"<Content><![CDATA[绑定 {code}]]></Content><MsgId>90001001</MsgId></xml>"
        )
        enc_post = crypt.encrypt_str(in_xml)
        sig_post = crypt.compute_signature(ts, nonce, enc_post)
        post_xml = f"<xml><Encrypt><![CDATA[{enc_post}]]></Encrypt></xml>"
        qp = urllib.parse.urlencode({"msg_signature": sig_post, "timestamp": ts, "nonce": nonce})

        st_p, _, reply_raw = self.req("POST", f"/callbacks/wecom?{qp}", raw_body=post_xml.encode("utf-8"))
        self.assertEqual(st_p, 200)
        reply_root = ET.fromstring(reply_raw)
        dec_reply = crypt.decrypt_xml(
            reply_raw.decode("utf-8"),
            reply_root.findtext("MsgSignature") or "",
            reply_root.findtext("TimeStamp") or "",
            reply_root.findtext("Nonce") or "",
        )
        self.assertIn("绑定成功", dec_reply)

        # Challenge status now confirmed
        _, _, poll = self.req_json("GET", f"/api/ui/bindings/wecom/challenge/{cid}", cookie=admin["cookie"])
        self.assertEqual(poll["challenge"]["status"], "confirmed")

        # Duplicate MsgId deduplicated cleanly
        st_dup, _, dup_raw = self.req("POST", f"/callbacks/wecom?{qp}", raw_body=post_xml.encode("utf-8"))
        self.assertEqual(st_dup, 200)
        self.assertEqual(dup_raw, b"success")

        # XXE rejected
        self.assertEqual(self.req("POST", f"/callbacks/wecom?{qp}", raw_body=b"<!DOCTYPE x><xml></xml>")[0], 403)

        # Native image upload + send
        self.transport.calls.clear()
        ctype, body = encode_multipart_formdata(
            {"title": "企微原图", "content": "正文", "channels": "wecom"},
            [("images", "pic.png", "image/png", VALID_PNG)],
        )
        st_s, _, res = self.req_json("POST", "/api/ui/test-send", raw_body=body, headers={"Content-Type": ctype}, cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_s, 200, res)
        self.assertEqual(res["status"], "sent")
        paths = [c["path"] for c in self.transport.calls]
        self.assertIn("/cgi-bin/gettoken", paths)
        self.assertIn("/cgi-bin/media/upload", paths)
        send_bodies = [c["json"] for c in self.transport.calls if c["path"] == "/cgi-bin/message/send"]
        self.assertEqual([b["msgtype"] for b in send_bodies], ["image", "text"])
        self.assertEqual(send_bodies[0]["touser"], "zhangsan_wx")

    def test_ac4_dingtalk_stream_frames_degradation_and_image_send(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        # 1. SYSTEM ping/pong preserves opaque
        pong = self.app.dispatcher.dingtalk.handle_stream_frame(
            {
                "type": "SYSTEM",
                "headers": {"topic": "ping", "messageId": "m-ping-1"},
                "data": json.dumps({"opaque": "opaque-xyz-789"}),
            }
        )
        self.assertEqual(pong["code"], 200)
        self.assertEqual(json.loads(pong["data"])["opaque"], "opaque-xyz-789")

        # 2. CALLBACK 6-digit bind + dedup
        dt = self.app.dispatcher.dingtalk
        dt._stream_state.update(websockets_installed=True, status="online",
                                config_fingerprint=dt.config_fingerprint(self.db.get_provider_config("dingtalk")))
        _, _, chal = self.req_json("POST", "/api/ui/bindings/dingtalk/challenge", cookie=admin["cookie"], csrf=admin["csrf"])
        code = chal["challenge"]["code"]
        cb_frame = {
            "type": "CALLBACK",
            "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": "m-cb-1"},
            "data": json.dumps(
                {
                    "msgId": "dt_msg_evt_001",
                    "conversationType": "1",
                    "senderStaffId": "staff_dt_7788",
                    "senderNick": "小明",
                    "text": {"content": f" 绑定 {code} "},
                    "sessionWebhook": "https://oapi.dingtalk.com/robot/sendBySession?session=abc123",
                }
            ),
        }
        ack1 = self.app.dispatcher.dingtalk.handle_stream_frame(cb_frame)
        self.assertEqual(ack1["code"], 200)
        self.assertTrue(json.loads(ack1["data"])["bound"])
        # Duplicate frame deduplicated
        ack2 = self.app.dispatcher.dingtalk.handle_stream_frame(cb_frame)
        self.assertTrue(json.loads(ack2["data"])["deduplicated"])

        # 3. Graceful degradation when websockets missing
        old_has_ws = nh_dingtalk.HAS_WEBSOCKETS
        old_dis = os.environ.pop("NOTIFY_HUB_DISABLE_WORKERS", None)
        try:
            nh_dingtalk.HAS_WEBSOCKETS = False
            started = self.app.dispatcher.dingtalk.start_stream_worker()
            self.assertFalse(started)
            st_ws = self.app.dispatcher.dingtalk.get_stream_status()
            self.assertEqual(st_ws["status"], "degraded")
            self.assertEqual(st_ws["reason"], "websockets_missing")
        finally:
            nh_dingtalk.HAS_WEBSOCKETS = old_has_ws
            if old_dis is not None:
                os.environ["NOTIFY_HUB_DISABLE_WORKERS"] = old_dis

        # 4. Outbound 1:1 original image + markdown
        self.transport.calls.clear()
        ctype, body = encode_multipart_formdata(
            {"title": "钉钉原图", "content": "说明文字", "channels": "dingtalk"},
            [("images", "dt.webp", "image/webp", VALID_WEBP)],
        )
        st_s, _, res = self.req_json("POST", "/api/ui/test-send", raw_body=body, headers={"Content-Type": ctype}, cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_s, 200, res)
        self.assertEqual(res["status"], "sent")
        self.assertTrue(any(c["path"] == "/media/upload" for c in self.transport.calls))
        batch_calls = [c["json"] for c in self.transport.calls if c["path"] == "/v1.0/robot/oToMessages/batchSend"]
        self.assertEqual([b["msgKey"] for b in batch_calls], ["sampleImageMsg", "sampleMarkdown"])
        self.assertEqual(batch_calls[0]["userIds"], ["staff_dt_7788"])

    def test_ac5_feishu_callback_oauth_image_card_and_quota(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        # 1. url_verification token validation (encrypted & invalid token blocked)
        bad_enc = nh_feishu.encrypt_feishu_event(
            "fs_encrypt_key_secret_999", {"type": "url_verification", "token": "wrong_tok", "challenge": "c1"}
        )
        self.assertEqual(self.req_json("POST", "/callbacks/feishu", json_body={"encrypt": bad_enc})[0], 403)

        good_enc = nh_feishu.encrypt_feishu_event(
            "fs_encrypt_key_secret_999", {"type": "url_verification", "token": "fs_verify_tok_888", "challenge": "chal_ok_123"}
        )
        st_v, _, v_res = self.req_json("POST", "/callbacks/feishu", json_body={"encrypt": good_enc})
        self.assertEqual(st_v, 200)
        self.assertEqual(v_res["challenge"], "chal_ok_123")

        # 2. Encrypted Event v2.0 6-digit bind + dedup
        _, _, chal = self.req_json("POST", "/api/ui/bindings/feishu/challenge", cookie=admin["cookie"], csrf=admin["csrf"])
        code = chal["challenge"]["code"]
        oauth_url = chal["oauth_url"]
        self.assertIn("open.feishu.cn/open-apis/authen/v1/authorize", oauth_url)

        ev_payload = {
            "schema": "2.0",
            "header": {"event_id": "fs_evt_001", "event_type": "im.message.receive_v1", "token": "fs_verify_tok_888"},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_feishu_bind_01"}},
                "message": {
                    "chat_type": "p2p",
                    "message_type": "text",
                    "content": json.dumps({"text": f"@_user_1 绑定 {code}"}),
                },
            },
        }
        ev_enc = nh_feishu.encrypt_feishu_event("fs_encrypt_key_secret_999", ev_payload)
        st_e1, _, r1 = self.req_json("POST", "/callbacks/feishu", json_body={"encrypt": ev_enc})
        self.assertEqual(st_e1, 200)
        self.assertTrue(r1["bound"])
        st_e2, _, r2 = self.req_json("POST", "/callbacks/feishu", json_body={"encrypt": ev_enc})
        self.assertEqual(st_e2, 200)
        self.assertTrue(r2["deduplicated"])

        # 3. OAuth callback CSRF-bound state check
        state_param = urllib.parse.parse_qs(urllib.parse.urlsplit(oauth_url).query)["state"][0]
        # Reject without matching logged-in session
        st_oauth_noauth, _, _ = self.req("GET", f"/callbacks/feishu/oauth?code=auth_code_1&state={urllib.parse.quote(state_param)}")
        self.assertEqual(st_oauth_noauth, 403)
        # Accept with matching logged-in session
        st_oauth_ok, _, raw_html = self.req(
            "GET",
            f"/callbacks/feishu/oauth?code=auth_code_1&state={urllib.parse.quote(state_param)}",
            cookie=admin["cookie"],
        )
        self.assertEqual(st_oauth_ok, 200)
        self.assertIn("已完成同意绑定", raw_html.decode("utf-8"))
        # Replay rejected
        st_oauth_replay, _, _ = self.req(
            "GET",
            f"/callbacks/feishu/oauth?code=auth_code_1&state={urllib.parse.quote(state_param)}",
            cookie=admin["cookie"],
        )
        self.assertEqual(st_oauth_replay, 403)

        # 4. Outbound native image interactive card + monthly quota increment
        self.transport.calls.clear()
        calls_before = self.db.get_monthly_quota("feishu_calls")
        ctype, body = encode_multipart_formdata(
            {"title": "飞书卡片原图", "content": "飞书正文", "channels": "feishu"},
            [("images", "fs.png", "image/png", VALID_PNG)],
        )
        st_s, _, res = self.req_json("POST", "/api/ui/test-send", raw_body=body, headers={"Content-Type": ctype}, cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_s, 200, res)
        self.assertEqual(res["status"], "sent")
        self.assertTrue(any(c["path"] == "/open-apis/im/v1/images" for c in self.transport.calls))
        msg_call = [c["json"] for c in self.transport.calls if c["path"] == "/open-apis/im/v1/messages"][-1]
        self.assertEqual(msg_call["msg_type"], "interactive")
        card = json.loads(msg_call["content"])
        self.assertTrue(any(el.get("tag") == "img" and el.get("img_key", "").startswith("img_v2_") for el in card["elements"]))
        self.assertGreater(self.db.get_monthly_quota("feishu_calls"), calls_before)

    def test_ac6_email_consent_cooldown_mime_cid_and_secret_preservation(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        # Invalid email rejected
        self.assertEqual(
            self.req_json("POST", "/api/ui/bindings/email/challenge", json_body={"email": "not-an-email"}, cookie=admin["cookie"], csrf=admin["csrf"])[0],
            400,
        )

        # Send consent email
        st1, _, c1 = self.req_json(
            "POST", "/api/ui/bindings/email/challenge", json_body={"email": "notify-user@example.com"}, cookie=admin["cookie"], csrf=admin["csrf"]
        )
        self.assertEqual(st1, 200, c1)
        self.assertEqual(len(self.sent_emails), 1)
        # Immediate resend hits 60s cooldown (429 + Retry-After)
        st_cd, hdrs_cd, _ = self.req_json(
            "POST", "/api/ui/bindings/email/challenge", json_body={"email": "notify-user@example.com"}, cookie=admin["cookie"], csrf=admin["csrf"]
        )
        self.assertEqual(st_cd, 429)
        self.assertIn("retry-after", hdrs_cd)

        # Extract confirmation URL from decoded MIME text/plain part
        parsed_consent = email.message_from_string(self.sent_emails[0]["msg"].as_string())
        plain_body = ""
        for part in parsed_consent.walk():
            if part.get_content_type() == "text/plain":
                plain_body = part.get_payload(decode=True).decode("utf-8")
                break
        m = re.search(r"https://notify\.example\.com(/bind/email/confirm\?token=[A-Za-z0-9._%-]+)", plain_body)
        self.assertIsNotNone(m, plain_body)
        confirm_path = m.group(1)

        # Tampered token rejected
        self.assertEqual(self.req("GET", confirm_path + "tampered")[0], 400)
        # Valid token confirms binding
        st_ok, _, ok_html = self.req("GET", confirm_path)
        self.assertEqual(st_ok, 200)
        self.assertIn("已同意并绑定成功", ok_html.decode("utf-8"))
        # Single-use replay rejected
        self.assertEqual(self.req("GET", confirm_path)[0], 400)

        # Send notification with PNG + XSS payload -> verify MIME multipart/related + cid + HTML escaping
        self.sent_emails.clear()
        ctype, body = encode_multipart_formdata(
            {"title": "邮件原图<script>alert(1)</script>", "content": "安全内容<b>ok</b>", "channels": "email"},
            [("images", "chart.png", "image/png", VALID_PNG)],
        )
        st_s, _, res = self.req_json("POST", "/api/ui/test-send", raw_body=body, headers={"Content-Type": ctype}, cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_s, 200, res)
        self.assertEqual(len(self.sent_emails), 1)
        sent_msg = email.message_from_string(self.sent_emails[0]["msg"].as_string())
        self.assertEqual(sent_msg.get_content_type(), "multipart/related")
        self.assertTrue(sent_msg.get("Date"))
        self.assertTrue(sent_msg.get("Message-ID"))
        html_body = ""
        found_cid = ""
        for part in sent_msg.walk():
            if part.get_content_type() == "text/html":
                html_body = part.get_payload(decode=True).decode("utf-8")
            elif part.get_content_type() == "image/png":
                raw_cid = str(part.get("Content-ID") or "")
                self.assertRegex(raw_cid, r"^<img-0-[0-9a-f]{16}@notify\.example\.com>$")
                self.assertEqual(part.get_payload(decode=True), VALID_PNG)
                found_cid = raw_cid.strip("<>")
        self.assertTrue(found_cid)
        self.assertIn(f"cid:{found_cid}", html_body)
        self.assertNotIn("<script>", html_body)
        self.assertIn("&lt;script&gt;", html_body)

        # SMTP password encrypted at rest (NOT plaintext in sqlite file), NOT returned by admin overview, preserved on blank update
        raw_db_bytes = self.db_path.read_bytes()
        self.assertNotIn(b"smtp_super_password_777", raw_db_bytes)
        _, _, ov = self.req_json("GET", "/api/admin/overview", cookie=admin["cookie"])
        self.assertNotIn("smtp_super_password_777", json.dumps(ov))
        self.assertTrue(ov["providers"]["smtp"]["fields"]["has_password"])
        self.req_json(
            "PUT",
            "/api/admin/providers/smtp",
            json_body={
                "enabled": True,
                "host": "smtp.example.com",
                "port": 587,
                "mode": "starttls",
                "username": "bot@example.com",
                "password": "",
                "from_email": "bot@example.com",
                "tls_servername": "sni.example.com",
                "reject_unauthorized": False,
            },
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        self.assertEqual(self.db.get_provider_config("smtp")["config"]["password"], "smtp_super_password_777")
        # Self-test invokes probe with new SNI/STARTTLS settings
        st_pt, _, pt_res = self.req_json("POST", "/api/admin/providers/smtp/test", cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_pt, 200, pt_res)
        self.assertEqual(self.smtp_probes[-1]["tls_servername"], "sni.example.com")
        self.assertFalse(self.smtp_probes[-1]["reject_unauthorized"])


# ===========================================================================
# 5. AC-7: Media Magic Bytes, SSRF Defense, Security Headers & Cleanup CLI
# ===========================================================================


class TestMediaSSRFAndCleanup(LiveServerTestBase):
    def test_magic_bytes_and_caps(self) -> None:
        self.assertEqual(nh_media.detect_image_type(VALID_PNG), ("image/png", ".png"))
        self.assertEqual(nh_media.detect_image_type(VALID_JPEG), ("image/jpeg", ".jpg"))
        self.assertEqual(nh_media.detect_image_type(VALID_GIF), ("image/gif", ".gif"))
        self.assertEqual(nh_media.detect_image_type(VALID_WEBP), ("image/webp", ".webp"))

        for bad in (b"<html><body>x</body></html>", b"<svg onload=alert(1)/>", b"%PDF-1.4\n", b"MZ\x90\x00", b"plain text"):
            with self.assertRaises(nh_media.MediaError):
                nh_media.detect_image_type(bad)

        # >5MB rejected
        with self.assertRaises(nh_media.MediaError):
            nh_media.detect_image_type(VALID_PNG + b"\x00" * (nh_media.MAX_IMAGE_BYTES + 1))

        # >3 images rejected on /api/v1/send
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        self.db.upsert_user_binding(admin["user"]["id"], "wecom", "u1", "u1", is_default=True)
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        ctype, body = encode_multipart_formdata(
            {"title": "4张超限"},
            [("images", f"p{i}.png", "image/png", VALID_PNG) for i in range(4)],
        )
        st4, _, _ = self.req_json("POST", "/api/v1/send", raw_body=body, headers={"Authorization": f"Bearer {sk['send_key']}", "Content-Type": ctype})
        self.assertEqual(st4, 400)

        # Fake .png containing SVG rejected even with image/png Content-Type
        ctype2, body2 = encode_multipart_formdata(
            {"title": "伪造PNG"},
            [("images", "evil.png", "image/png", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")],
        )
        st_svg, _, _ = self.req_json("POST", "/api/v1/send", raw_body=body2, headers={"Authorization": f"Bearer {sk['send_key']}", "Content-Type": ctype2})
        self.assertEqual(st_svg, 400)

    def test_ssrf_defenses(self) -> None:
        blocked_urls = [
            "file:///etc/passwd",
            "ftp://example.com/a.png",
            "gopher://127.0.0.1:6379/_INFO",
            "http://127.0.0.1/a.png",
            "http://10.0.0.5/a.png",
            "http://172.16.1.1/a.png",
            "http://192.168.1.10/a.png",
            "http://100.64.0.1/a.png",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/a.png",
            "http://[::ffff:127.0.0.1]/a.png",
            "http://[::ffff:169.254.169.254]/a.png",
            "http://[fc00::1]/a.png",
            "http://[fe80::1]/a.png",
            "http://localhost/a.png",
            "https://user:pass@192.0.2.85/a.png",
        ]
        for url in blocked_urls:
            with self.assertRaises(nh_media.MediaError, msg=f"SSRF URL not blocked: {url}"):
                nh_media.fetch_image_url(url)

        # DNS returning private IP blocked
        with self.assertRaises(nh_media.MediaError):
            nh_media.fetch_image_url("https://rebind.example.com/a.png", resolver=lambda h, p: ["10.1.2.3"])

        self.assertFalse(nh_media.is_ip_public_allowed("192.0.2.85"))
        self.allow_mock_cdn()
        # Redirect to private IP blocked on hop 2
        def redir_to_local(scheme: str, host: str, port: int, pq: str, ip: str, to: float) -> Tuple[int, Dict[str, str], Any]:
            return 302, {"location": "http://127.0.0.1/secret.png"}, io.BytesIO(b"")

        with self.assertRaises(nh_media.MediaError):
            nh_media.fetch_image_url(
                "https://cdn.example.com/r",
                resolver=lambda h, p: ["192.0.2.85"],
                opener=redir_to_local,
            )

        # >2 redirects blocked
        def endless_redir(scheme: str, host: str, port: int, pq: str, ip: str, to: float) -> Tuple[int, Dict[str, str], Any]:
            return 302, {"location": "https://cdn.example.com/next"}, io.BytesIO(b"")

        with self.assertRaises(nh_media.MediaError):
            nh_media.fetch_image_url(
                "https://cdn.example.com/start",
                resolver=lambda h, p: ["192.0.2.85"],
                opener=endless_redir,
            )

        # Streaming abort past max_bytes (even without Content-Length)
        def huge_stream(scheme: str, host: str, port: int, pq: str, ip: str, to: float) -> Tuple[int, Dict[str, str], Any]:
            return 200, {}, io.BytesIO(VALID_PNG + b"A" * 2048)

        with self.assertRaises(nh_media.MediaError):
            nh_media.fetch_image_url(
                "https://cdn.example.com/big.png",
                max_bytes=512,
                resolver=lambda h, p: ["192.0.2.85"],
                opener=huge_stream,
            )

        # Valid 1-hop public redirect returns verified PNG
        hops = {"n": 0}

        def good_opener(scheme: str, host: str, port: int, pq: str, ip: str, to: float) -> Tuple[int, Dict[str, str], Any]:
            hops["n"] += 1
            if hops["n"] == 1:
                return 302, {"location": "https://img.example.com/final.png"}, io.BytesIO(b"")
            return 200, {"content-type": "application/octet-stream"}, io.BytesIO(VALID_PNG)

        data, mime, ext = nh_media.fetch_image_url(
            "https://cdn.example.com/go",
            resolver=lambda h, p: ["192.0.2.85"],
            opener=good_opener,
        )
        self.assertEqual((data, mime, ext), (VALID_PNG, "image/png", ".png"))

    def test_media_headers_manual_destroy_and_cleanup_cli(self) -> None:
        admin = self.bootstrap_admin()
        uid = admin["user"]["id"]
        saved = self.app.media.save_message_image(uid, VALID_PNG, ttl_hours=24)
        tok = saved["token"]
        disk = Path(saved["disk_path"])
        self.assertTrue(disk.is_file())

        # GET /m/<token> security headers
        st, hdrs, raw = self.req("GET", f"/m/{tok}")
        self.assertEqual(st, 200)
        self.assertEqual(raw, VALID_PNG)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("content-security-policy"), "default-src 'none'")
        self.assertEqual(hdrs.get("referrer-policy"), "no-referrer")
        self.assertEqual(hdrs.get("x-frame-options"), "DENY")

        # Manual destroy immediately removes file and /m/<token> returns 404
        st_del, _, _ = self.req_json("DELETE", f"/api/ui/media/{tok}", cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_del, 200)
        self.assertFalse(disk.exists())
        self.assertEqual(self.req("GET", f"/m/{tok}")[0], 404)

        # Cleanup CLI removes expired media + expired sessions/challenges/dedup while preserving live media
        live_img = self.app.media.save_message_image(uid, VALID_JPEG, ttl_hours=24)
        exp_img = self.app.media.save_message_image(uid, VALID_GIF, ttl_hours=1)
        past = int(time.time()) - 3600
        with self.db.transaction() as conn:
            conn.execute("UPDATE media_files SET expires_at = ? WHERE token = ?", (past, exp_img["token"]))
            conn.execute("INSERT INTO callback_dedup (provider, event_id, expires_at) VALUES ('wecom', 'old_ev', ?)", (past,))
            conn.execute(
                "INSERT INTO bind_challenges (user_id, channel, code, token_hash, target_hint, status, expires_at, created_at) "
                "VALUES (?, 'wecom', '111111', '', '', 'pending', ?, ?)",
                (uid, past, past),
            )

        key_file = Path(self.tmpdir.name) / "master.key"
        key_file.write_text(self.master_key + "\n", encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(APP_DIR / "cleanup.py"),
                "--db",
                str(self.db_path),
                "--media-dir",
                str(self.media_dir),
                "--master-key-file",
                str(key_file),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("cleanup ok:", proc.stdout)
        self.assertFalse(Path(exp_img["disk_path"]).exists())
        self.assertTrue(Path(live_img["disk_path"]).exists())
        self.assertEqual(self.req("GET", f"/m/{live_img['token']}")[0], 200)


# ===========================================================================
# 6. AC-8: Rate Limiting, Fault Isolation & Redaction
# ===========================================================================


class TestRateLimitAndFaultIsolation(LiveServerTestBase):
    channel_timeout = 0.6

    def test_rate_limits_and_per_channel_timeout_isolation(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        uid = admin["user"]["id"]
        self.db.upsert_user_binding(uid, "wecom", "wc_ok", "微信", is_default=True)
        self.db.upsert_user_binding(uid, "dingtalk", "dt_slow", "钉钉", is_default=True)
        self.db.upsert_user_binding(uid, "feishu", "fs_err", "飞书", is_default=True)

        # Make DingTalk hang past channel_timeout (0.6s) and Feishu return an error leaking secret
        self.transport.delay_hosts["api.dingtalk.com"] = 1.5
        self.transport.fail_hosts["open.feishu.cn"] = (500, {"code": 9999, "msg": "err secret=feishu_super_secret_def321"})

        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        t0 = time.monotonic()
        st, _, res = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "容错测试", "content": "单通道慢/错隔离"},
            headers={"Authorization": f"Bearer {sk['send_key']}"},
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(st, 200, res)
        self.assertLess(elapsed, 1.3, "Slow channel blocked overall response")
        self.assertEqual(res["status"], "partial")
        by_ch = {d["channel"]: d for d in res["deliveries"]}
        self.assertEqual(by_ch["wecom"]["status"], "sent")
        self.assertEqual(by_ch["dingtalk"]["status"], "unconfirmed")
        self.assertIn("待核实", by_ch["dingtalk"]["error"])
        self.assertEqual(by_ch["feishu"]["status"], "failed")
        self.assertNotIn("feishu_super_secret_def321", by_ch["feishu"]["error"])

        # Wait for the late DingTalk worker to finish; finalized receipt & binding status MUST NOT be overwritten
        time.sleep(1.1)
        receipt_after = self.db.get_message_receipt(res["message_id"], uid)
        assert receipt_after is not None
        by_ch_after = {d["channel"]: d for d in receipt_after["deliveries"]}
        self.assertEqual(by_ch_after["dingtalk"]["status"], "unconfirmed")
        self.assertEqual(self.db.list_user_bindings(uid)["dingtalk"]["status"], "active")

        self.transport.delay_hosts.clear()
        self.transport.fail_hosts.clear()

        # Hourly rate limit -> 429 + Retry-After
        self.db.update_settings({"rate_limit_hourly": 2, "rate_limit_daily": 10})
        st2, _, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "第2次", "channels": ["wecom"]},
            headers={"Authorization": f"Bearer {sk['send_key']}"},
        )
        self.assertEqual(st2, 200)
        st3, hdrs3, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "第3次超限", "channels": ["wecom"]},
            headers={"Authorization": f"Bearer {sk['send_key']}"},
        )
        self.assertEqual(st3, 429)
        self.assertIn("retry-after", hdrs3)


# ===========================================================================
# 7. AC-11: Multi-Group Push Security, Allowlist & Delivery Protocols
# ===========================================================================


class TestMultiGroupPush(LiveServerTestBase):
    def test_group_allowlist_masking_and_three_platform_protocols(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        # Reject SSRF / non-HTTPS / userinfo / non-443 / unauthorized hosts / bad slugs
        bad_payloads = [
            {"platform": "dingtalk_group", "name": "坏", "slug": "bad1", "webhook_url": "http://oapi.dingtalk.com/robot/send?access_token=12345678"},
            {"platform": "dingtalk_group", "name": "坏", "slug": "bad2", "webhook_url": "https://evil.example.com/robot/send?access_token=12345678"},
            {"platform": "dingtalk_group", "name": "坏", "slug": "bad3", "webhook_url": "https://user:pass@oapi.dingtalk.com/robot/send?access_token=12345678"},
            {"platform": "dingtalk_group", "name": "坏", "slug": "bad4", "webhook_url": "https://oapi.dingtalk.com:8443/robot/send?access_token=12345678"},
            {"platform": "feishu_group", "name": "坏", "slug": "bad5", "webhook_url": "https://127.0.0.1/open-apis/bot/v2/hook/abcdef123456"},
            {"platform": "wecom_group", "name": "坏", "slug": "bad6", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/other?key=12345678"},
            {"platform": "dingtalk_group", "name": "坏", "slug": "INVALID_SLUG!", "webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=12345678"},
            {"platform": "personal_wechat_group", "name": "坏", "slug": "bad7", "webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=12345678"},
        ]
        for bp in bad_payloads:
            st, _, _ = self.req_json("POST", "/api/ui/groups", json_body=bp, cookie=admin["cookie"], csrf=admin["csrf"])
            self.assertEqual(st, 400, f"Should reject {bp}")

        # Create 3 valid groups (DingTalk, Feishu, WeCom internal)
        dt_url = "https://oapi.dingtalk.com/robot/send?access_token=dt_secret_token_998877"
        fs_url = "https://open.feishu.cn/open-apis/bot/v2/hook/fs_hook_token_665544"
        wc_url = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wc_group_key_332211"

        for payload in (
            {"platform": "dingtalk_group", "name": "钉钉运维群", "slug": "dt-ops", "webhook_url": dt_url, "secret": "SEC_dt_sign_key_123", "is_default": False},
            {"platform": "feishu_group", "name": "飞书研发群", "slug": "fs-dev", "webhook_url": fs_url, "secret": "fs_sign_secret_456", "is_default": False},
            {"platform": "wecom_group", "name": "企微内部群", "slug": "wc-int", "webhook_url": wc_url, "secret": "", "is_default": False},
        ):
            st, _, res = self.req_json("POST", "/api/ui/groups", json_body=payload, cookie=admin["cookie"], csrf=admin["csrf"])
            self.assertEqual(st, 200, res)
            # Never echo plaintext webhook URL or secret
            dumped = json.dumps(res)
            self.assertNotIn("dt_secret_token_998877", dumped)
            self.assertNotIn("SEC_dt_sign_key_123", dumped)
            self.assertNotIn("fs_hook_token_665544", dumped)
            self.assertNotIn("fs_sign_secret_456", dumped)
            self.assertNotIn("wc_group_key_332211", dumped)

        # Raw SQLite file must NOT contain plaintext webhook URLs or secrets
        raw_db = self.db_path.read_bytes()
        for sec in (b"dt_secret_token_998877", b"SEC_dt_sign_key_123", b"fs_hook_token_665544", b"wc_group_key_332211"):
            self.assertNotIn(sec, raw_db)

        _, _, sk_res = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        send_key = sk_res["send_key"]

        # 1. Push small PNG to all 3 groups (channels=["group:dt-ops"] + groups=["fs-dev", "wc-int"])
        self.transport.calls.clear()
        ctype, body = encode_multipart_formdata(
            {"title": "多群图文发布", "content": "请查看原图", "channels": "group:dt-ops", "groups": "fs-dev,wc-int"},
            [("images", "small.png", "image/png", VALID_PNG)],
        )
        st_s, _, res = self.req_json(
            "POST",
            "/api/v1/send",
            raw_body=body,
            headers={"Authorization": f"Bearer {send_key}", "Content-Type": ctype},
        )
        self.assertEqual(st_s, 200, res)
        self.assertEqual(res["status"], "sent")
        self.assertEqual({d["channel"] for d in res["deliveries"]}, {"group:dt-ops", "group:fs-dev", "group:wc-int"})

        # Verify DingTalk signed query params + temp media link
        dt_call = [c for c in self.transport.calls if c["host"] == "oapi.dingtalk.com" and c["path"] == "/robot/send"][0]
        self.assertIn("timestamp=", dt_call["query"])
        self.assertIn("sign=", dt_call["query"])
        self.assertIn("https://notify.example.com/m/", dt_call["json"]["markdown"]["text"])

        # Verify Feishu group signed JSON body + native image_key (since admin Feishu app is enabled!)
        fs_call = [c for c in self.transport.calls if c["path"].startswith("/open-apis/bot/v2/hook/")][0]
        self.assertIn("timestamp", fs_call["json"])
        self.assertIn("sign", fs_call["json"])
        self.assertTrue(any(el.get("tag") == "img" and el.get("img_key", "").startswith("img_v2_") for el in fs_call["json"]["card"]["elements"]))

        # Verify WeCom group <= 2MB native image (base64 + exact md5) + companion markdown
        wc_calls = [c["json"] for c in self.transport.calls if c["path"] == "/cgi-bin/webhook/send"]
        self.assertEqual([c["msgtype"] for c in wc_calls], ["image", "markdown"])
        self.assertEqual(wc_calls[0]["image"]["md5"], hashlib.md5(VALID_PNG).hexdigest())
        self.assertEqual(base64.b64decode(wc_calls[0]["image"]["base64"]), VALID_PNG)

        # 2. Feishu group graceful degradation when admin Feishu app is disabled + WeCom > 2MB degradation
        self.req_json("PUT", "/api/admin/providers/feishu", json_body={"enabled": False, "app_id": "cli_feishu_01"}, cookie=admin["cookie"], csrf=admin["csrf"])
        big_png = VALID_PNG + b"\x00" * (nh_groups.WECOM_GROUP_NATIVE_IMAGE_MAX_BYTES + 1024)
        self.transport.calls.clear()
        ctype2, body2 = encode_multipart_formdata(
            {"title": "降级测试", "content": "大图与无应用降级", "groups": "fs-dev,wc-int"},
            [("images", "big.png", "image/png", big_png)],
        )
        st_s2, _, res2 = self.req_json(
            "POST",
            "/api/v1/send",
            raw_body=body2,
            headers={"Authorization": f"Bearer {send_key}", "Content-Type": ctype2},
        )
        self.assertEqual(st_s2, 200, res2)
        self.assertEqual(res2["status"], "sent")

        # Feishu degraded to safe temp link card without im/v1/images upload
        self.assertFalse(any(c["path"] == "/open-apis/im/v1/images" for c in self.transport.calls))
        fs_fallback = [c["json"] for c in self.transport.calls if c["path"].startswith("/open-apis/bot/v2/hook/")][0]
        self.assertIn("https://notify.example.com/m/", json.dumps(fs_fallback))

        # WeCom >2MB skipped native base64 image and degraded to markdown link
        wc_fallback = [c["json"] for c in self.transport.calls if c["path"] == "/cgi-bin/webhook/send"]
        self.assertEqual([c["msgtype"] for c in wc_fallback], ["markdown"])
        self.assertIn("https://notify.example.com/m/", wc_fallback[0]["markdown"]["content"])

        # 3. Group edit (blank URL/secret preserves encrypted values), single-group test, and delete
        _, _, glist = self.req_json("GET", "/api/ui/groups", cookie=admin["cookie"])
        dt_grp = next(g for g in glist["groups"] if g["slug"] == "dt-ops")
        st_upd, _, upd_res = self.req_json(
            "PATCH",
            f"/api/ui/groups/{dt_grp['id']}",
            json_body={"name": "钉钉运维群V2", "webhook_url": "", "secret": "", "is_default": True},
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        self.assertEqual(st_upd, 200, upd_res)
        self.assertEqual(upd_res["group"]["name"], "钉钉运维群V2")
        self.assertTrue(upd_res["group"]["has_secret"])
        self.assertTrue(upd_res["group"]["is_default"])

        st_gt, _, gt_res = self.req_json("POST", f"/api/ui/groups/{dt_grp['id']}/test", cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_gt, 200, gt_res)
        self.assertEqual(gt_res["status"], "sent")

        # History filter by group:<slug>
        _, _, hist = self.req_json("GET", "/api/ui/messages?channel=group:dt-ops&status=sent", cookie=admin["cookie"])
        self.assertGreaterEqual(len(hist["messages"]), 2)

        st_del, _, _ = self.req_json("DELETE", f"/api/ui/groups/{dt_grp['id']}", cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_del, 200)

    def test_admin_qr_upload_selftests_and_settings_validation(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        # Reject fake QR upload
        ctype_bad, body_bad = encode_multipart_formdata({}, [("file", "qr.png", "image/png", b"not-a-png")])
        self.assertEqual(
            self.req_json("POST", "/api/admin/providers/wecom/qr", raw_body=body_bad, headers={"Content-Type": ctype_bad}, cookie=admin["cookie"], csrf=admin["csrf"])[0],
            400,
        )

        # Valid PNG QR upload -> unauthenticated blocked (401), authenticated retrieves PNG (200)
        ctype_ok, body_ok = encode_multipart_formdata({}, [("file", "qr.png", "image/png", VALID_PNG)])
        st_up, _, up_res = self.req_json(
            "POST", "/api/admin/providers/wecom/qr", raw_body=body_ok, headers={"Content-Type": ctype_ok}, cookie=admin["cookie"], csrf=admin["csrf"]
        )
        self.assertEqual(st_up, 200, up_res)
        self.assertEqual(self.req("GET", "/api/ui/provider-qr/wecom")[0], 401)
        st_get, _, qr_bytes = self.req("GET", "/api/ui/provider-qr/wecom", cookie=admin["cookie"])
        self.assertEqual(st_get, 200)
        self.assertEqual(qr_bytes, VALID_PNG)

        # All 4 provider connectivity self-tests pass offline via mock
        for prov in ("wecom", "dingtalk", "feishu", "smtp"):
            st_t, _, t_res = self.req_json("POST", f"/api/admin/providers/{prov}/test", cookie=admin["cookie"], csrf=admin["csrf"])
            self.assertEqual(st_t, 200, (prov, t_res))
            self.assertTrue(t_res["ok"])

        # Settings validation (only 6/24/72 hours allowed)
        self.assertEqual(
            self.req_json("PUT", "/api/admin/settings", json_body={"media_ttl_hours": 12}, cookie=admin["cookie"], csrf=admin["csrf"])[0],
            400,
        )
        st_set, _, set_res = self.req_json(
            "PUT",
            "/api/admin/settings",
            json_body={"rate_limit_hourly": 50, "rate_limit_daily": 150, "rate_limit_email_daily": 20, "media_ttl_hours": 72},
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        self.assertEqual(st_set, 200, set_res)
        self.assertEqual(set_res["settings"]["media_ttl_hours"], 72)


# ===========================================================================
# 8. AC-9 & AC-10: Static UI, Zero Emoji, Nginx Template & deploy_de.sh
# ===========================================================================


class TestUIStaticAndDeployArtifacts(LiveServerTestBase):
    def test_r370_modal_cleanup_scope(self):
        js = self.req("GET", "/static/app.js")[2].decode()
        def body(name):
            return js.split("function " + name + "(", 1)[1].split("\n  }", 1)[0]
        close = body("closeModal")
        self.assertIn("state.modalGen++", close)
        self.assertIn("clearModalTimers()", close)
        for forbidden in ("sessionGen", "historyTickTimer", "uploadedFiles", "thumbList",
                          "revokeObjectURL", "cleanupUiResources", "testSendInFlight"):
            self.assertNotIn(forbidden, close)
        self.assertIn("cleanupUiResources()", body("endSession"))
        self.assertIn("state.sessionGen++",body("cleanupUiResources"))
        self.assertIn("gen !== state.modalGen", body("modalApi"))
        for name in ("openBindModal","handleEmailChallengeSubmit"):
            self.assertIn("await modalApi(",body(name))
        send = body("handleTestSendSubmit")
        self.assertIn('await api("/api/ui/test-send"',send)
        self.assertIn('"Idempotency-Key": key',send)
        self.assertIn('res.status === "in_progress"',send)

    def test_static_assets_zero_emoji_and_domain_consistency(self) -> None:
        # Static assets serve cleanly with security headers
        st, hdrs, html_bytes = self.req("GET", "/")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
        html_text = html_bytes.decode("utf-8")
        self.assertIn("https://notify.example.com", html_text)
        self.assertIn("多群推送", html_text)
        self.assertNotIn("proto-banner", html_text)
        self.assertNotIn("old-notify.example.org", html_text)

        self.assertEqual(self.req("GET", "/static/app.css")[0], 200)
        self.assertEqual(self.req("GET", "/static/app.js")[0], 200)
        self.assertEqual(self.req("GET", "/static/../app.py")[0], 404)

        # Scan all Notify Hub source & static files for ZERO Apple Emoji and ZERO old domain
        for path in sorted(APP_DIR.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(EMOJI_RE.search(text), f"Apple Emoji detected in {path.relative_to(ROOT)}")
            self.assertNotIn("old-notify.example.org", text, f"Legacy domain leaked in {path.relative_to(ROOT)}")

    def test_deploy_script_and_nginx_template_contracts(self) -> None:
        script = APP_DIR / "deploy_de.sh"
        self.assertTrue(os.access(script, os.X_OK), "deploy_de.sh must be executable (0755)")

        # bash -n
        p_syn = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        self.assertEqual(p_syn.returncode, 0, p_syn.stderr)

        # Default (no args) and --dry-run exit 0
        p_def = subprocess.run(["bash", str(script)], capture_output=True, text=True)
        self.assertEqual(p_def.returncode, 0, p_def.stderr)
        self.assertIn("[dry-run]", p_def.stdout)

        p_dry = subprocess.run(["bash", str(script), "--dry-run"], capture_output=True, text=True)
        self.assertEqual(p_dry.returncode, 0, p_dry.stderr)

        # Conflicting flags exit 64
        for bad_args in (
            ["--dry-run", "--apply"],
            ["--rollback"],
            ["--status", "--apply"],
            ["--unknown-flag"],
        ):
            p_bad = subprocess.run(["bash", str(script), *bad_args], capture_output=True, text=True)
            self.assertEqual(p_bad.returncode, 64, f"Expected exit 64 for {bad_args}, got {p_bad.returncode}")

        # Render Nginx template and verify required directives
        out_conf = Path(self.tmpdir.name) / "notify-hub.conf"
        p_ren = subprocess.run(
            ["bash", str(script), "--render-nginx", str(out_conf), "--cert", "/tmp/c.pem", "--key", "/tmp/k.pem"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_ren.returncode, 0, p_ren.stderr)
        conf_text = out_conf.read_text(encoding="utf-8")
        for required in (
            "server_name notify.example.com;",
            "root /var/www/html;",
            "client_max_body_size 18m;",
            "proxy_pass http://127.0.0.1:18085;",
            "location ^~ /m/",
            "default-src 'none'",
            "location ~ ^/[^/]+\\.send$",
            "access_log off;",
        ):
            self.assertIn(required, conf_text)

        # Verify systemd hardening directives
        svc = (APP_DIR / "notify-hub.service").read_text(encoding="utf-8")
        for required in (
            "MemoryMax=256M",
            "ProtectSystem=strict",
            "NoNewPrivileges=yes",
            "PrivateTmp=yes",
            "StateDirectoryMode=0700",
            "ReadWritePaths=/var/lib/notify-hub",
            "LoadCredential=master.key:/etc/notify-hub/master.key",
        ):
            self.assertIn(required, svc)


# ===========================================================================
# 9. Round-3 Hardening & Best-of-Both Regression Suite (R3-01 ~ R3-12)
# ===========================================================================


class TestRound3Hardening(LiveServerTestBase):
    def test_r3_01_smtp_starttls_fail_closed_no_plain_and_unique_cid(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        # STARTTLS non-220 MUST raise SMTPResponseException (never proceed in cleartext)
        fake_smtp = nh_email._SNISMTP.__new__(nh_email._SNISMTP)
        fake_smtp._host = "smtp.example.com"
        fake_smtp.ehlo_or_helo_if_needed = lambda: None  # type: ignore[method-assign]
        fake_smtp.has_extn = lambda name: name == "starttls"  # type: ignore[method-assign]
        fake_smtp.docmd = lambda cmd: (454, b"TLS temporarily unavailable")  # type: ignore[method-assign]
        with self.assertRaises(smtplib.SMTPResponseException) as cm:
            fake_smtp.starttls_with_sni(nh_email._build_ssl_context(True), "smtp.example.com")
        self.assertEqual(cm.exception.smtp_code, 454)

        # Plain mode rejected by admin API (400) and SMTP opener
        st_plain, _, _ = self.req_json(
            "PUT",
            "/api/admin/providers/smtp",
            json_body={
                "enabled": True,
                "host": "smtp.example.com",
                "port": 25,
                "mode": "plain",
                "from_email": "bot@example.com",
            },
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        self.assertEqual(st_plain, 400)
        with self.assertRaises(RuntimeError):
            nh_email._open_smtp_connection({"host": "127.0.0.1", "port": 25, "mode": "plain"})

        # Per-email unique CIDs & Message-IDs
        m1 = nh_email.build_notification_mime(
            from_name="NH",
            from_email="bot@example.com",
            to_email="u@example.com",
            title="t1",
            content="c1",
            media_items=[{"data": VALID_PNG, "mime_type": "image/png", "ext": ".png"}],
        )
        m2 = nh_email.build_notification_mime(
            from_name="NH",
            from_email="bot@example.com",
            to_email="u@example.com",
            title="t2",
            content="c2",
            media_items=[{"data": VALID_PNG, "mime_type": "image/png", "ext": ".png"}],
        )
        self.assertNotEqual(m1["Message-ID"], m2["Message-ID"])
        cid1 = [p.get("Content-ID") for p in m1.walk() if p.get_content_type() == "image/png"][0]
        cid2 = [p.get("Content-ID") for p in m2.walk() if p.get_content_type() == "image/png"][0]
        self.assertNotEqual(cid1, cid2)

    def test_r3_02_feishu_fail_closed_p2p_and_oauth_session_preconsume(self) -> None:
        admin = self.bootstrap_admin()
        # 1. Disabled Feishu provider rejects callbacks (403)
        st_dis, _, _ = self.req_json(
            "POST", "/callbacks/feishu", json_body={"type": "url_verification", "token": "x", "challenge": "c"}
        )
        self.assertEqual(st_dis, 403)

        # 2. Enabled Feishu WITHOUT verification_token rejects BOTH url_verification and Event v2.0 (fail-closed)
        self.req_json(
            "PUT",
            "/api/admin/providers/feishu",
            json_body={"enabled": True, "app_id": "cli_fs", "app_secret": "sec_12345678", "verification_token": ""},
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        st_no_vt, _, _ = self.req_json(
            "POST",
            "/callbacks/feishu",
            json_body={"schema": "2.0", "header": {"event_id": "e1", "event_type": "im.message.receive_v1", "token": ""}},
        )
        self.assertEqual(st_no_vt, 403)

        # 3. Configure full Feishu with encrypt_key -> plaintext rejected (403), missing event_id (400), group chat ignored
        self.configure_all_providers(admin)
        st_plain, _, _ = self.req_json(
            "POST",
            "/callbacks/feishu",
            json_body={"schema": "2.0", "header": {"event_id": "e2", "token": "fs_verify_tok_888"}},
        )
        self.assertEqual(st_plain, 403)

        no_id_enc = nh_feishu.encrypt_feishu_event(
            "fs_encrypt_key_secret_999",
            {"schema": "2.0", "header": {"event_id": "", "event_type": "im.message.receive_v1", "token": "fs_verify_tok_888"}},
        )
        self.assertEqual(self.req_json("POST", "/callbacks/feishu", json_body={"encrypt": no_id_enc})[0], 400)

        _, _, chal = self.req_json("POST", "/api/ui/bindings/feishu/challenge", cookie=admin["cookie"], csrf=admin["csrf"])
        code = chal["challenge"]["code"]
        cid = chal["challenge"]["challenge_id"]
        oauth_url = chal["oauth_url"]
        grp_enc = nh_feishu.encrypt_feishu_event(
            "fs_encrypt_key_secret_999",
            {
                "schema": "2.0",
                "header": {"event_id": "fs_grp_01", "event_type": "im.message.receive_v1", "token": "fs_verify_tok_888"},
                "event": {
                    "sender": {"sender_id": {"open_id": "ou_grp_user"}},
                    "message": {"chat_type": "group", "message_type": "text", "content": json.dumps({"text": f"绑定 {code}"})},
                },
            },
        )
        st_grp, _, grp_res = self.req_json("POST", "/callbacks/feishu", json_body={"encrypt": grp_enc})
        self.assertEqual(st_grp, 200)
        self.assertTrue(grp_res.get("ignored"))
        _, _, poll = self.req_json("GET", f"/api/ui/bindings/feishu/challenge/{cid}", cookie=admin["cookie"])
        self.assertEqual(poll["challenge"]["status"], "pending")

        # 4. OAuth state bound to exact session_id & consumed BEFORE external Feishu API calls
        state_param = urllib.parse.parse_qs(urllib.parse.urlsplit(oauth_url).query)["state"][0]
        # Log in a second session for the SAME user (different session_id!)
        st_l2, hdrs_l2, _ = self.req_json(
            "POST", "/api/auth/login", json_body={"username": "admin", "password": "AdminPass12345!"}
        )
        self.assertEqual(st_l2, 200)
        cookie_sess2 = self._extract_cookie(hdrs_l2)
        self.transport.calls.clear()
        st_wrong_sid, _, _ = self.req(
            "GET",
            f"/callbacks/feishu/oauth?code=c1&state={urllib.parse.quote(state_param)}",
            cookie=cookie_sess2,
        )
        self.assertEqual(st_wrong_sid, 403)
        self.assertEqual(len(self.transport.calls), 0, "Wrong session must not call Feishu API")

        # Valid session consumes state and binds
        st_ok, _, _ = self.req(
            "GET",
            f"/callbacks/feishu/oauth?code=c1&state={urllib.parse.quote(state_param)}",
            cookie=admin["cookie"],
        )
        self.assertEqual(st_ok, 200)
        # Replaying state MUST fail BEFORE touching Feishu API
        self.transport.calls.clear()
        st_rep, _, _ = self.req(
            "GET",
            f"/callbacks/feishu/oauth?code=c1&state={urllib.parse.quote(state_param)}",
            cookie=admin["cookie"],
        )
        self.assertEqual(st_rep, 403)
        self.assertEqual(len(self.transport.calls), 0, "Replayed OAuth state must fail before calling Feishu API")

    def test_r3_03_wecom_dingtalk_soft_rejection_and_ws_loopback(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        uid = admin["user"]["id"]
        self.db.upsert_user_binding(uid, "wecom", "bad_wc_user", "微信", is_default=True)
        self.db.upsert_user_binding(uid, "dingtalk", "bad_dt_staff", "钉钉", is_default=True)

        # WeCom invaliduser soft failure
        def soft_fail_transport(method: str, url: str, headers: Dict[str, str], body: Optional[bytes], timeout: float) -> Tuple[int, Dict[str, str], bytes]:
            parsed = urllib.parse.urlsplit(url)
            if parsed.path == "/cgi-bin/message/send":
                return 200, {}, json.dumps({"errcode": 0, "errmsg": "ok", "invaliduser": "bad_wc_user"}).encode()
            if parsed.path == "/v1.0/robot/oToMessages/batchSend":
                return 200, {}, json.dumps({"processQueryKey": "k1", "invalidStaffIdList": ["bad_dt_staff"]}).encode()
            return self.transport(method, url, headers, body, timeout)

        orig_http = self.app.dispatcher.http
        custom_http = HttpClient(transport=soft_fail_transport)
        self.app.dispatcher.wecom.http = custom_http
        self.app.dispatcher.dingtalk.http = custom_http
        try:
            _, _, res = self.req_json(
                "POST",
                "/api/ui/test-send",
                json_body={"title": "拒收测试", "content": "hi", "channels": ["wecom", "dingtalk"]},
                cookie=admin["cookie"],
                csrf=admin["csrf"],
            )
            self.assertEqual(res["status"], "failed")
            by_ch = {d["channel"]: d for d in res["deliveries"]}
            self.assertEqual(by_ch["wecom"]["status"], "failed")
            self.assertEqual(by_ch["dingtalk"]["status"], "failed")
        finally:
            self.app.dispatcher.wecom.http = orig_http
            self.app.dispatcher.dingtalk.http = orig_http

        # DingTalk Stream: group chat ignored, data="" safe, disconnect, logger silenced
        dt = self.app.dispatcher.dingtalk
        grp_ack = dt.handle_stream_frame(
            {
                "type": "CALLBACK",
                "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": "m-grp"},
                "data": json.dumps({"eventId": "ev-grp-1", "conversationType": "2", "senderStaffId": "s1", "text": {"content": "123456"}}),
            }
        )
        self.assertEqual(json.loads(grp_ack["data"])["reason"], "non_p2p")
        empty_ack = dt.handle_stream_frame({"type": "SYSTEM", "headers": {"topic": "ping", "messageId": "m0"}, "data": ""})
        self.assertEqual(empty_ack["code"], 200)
        disc_ack = dt.handle_stream_frame({"type": "SYSTEM", "headers": {"topic": "disconnect", "messageId": "m1"}, "data": ""})
        self.assertTrue(disc_ack.get("disconnect"))

        # Test _consume_ws over real loopback websockets server when installed, or async stub when absent (0 skips!)
        dt._stop_event.clear()
        dt._stream_changed.clear()
        if nh_dingtalk.HAS_WEBSOCKETS and nh_dingtalk._websockets is not None:
            received_pongs: List[Dict[str, Any]] = []

            async def _run_live_ws() -> None:
                async def handler(ws: Any) -> None:
                    await ws.send(
                        json.dumps(
                            {
                                "type": "SYSTEM",
                                "headers": {"topic": "ping", "messageId": "ws-p1"},
                                "data": json.dumps({"opaque": "live-opaque-42"}),
                            }
                        )
                    )
                    pong_raw = await ws.recv()
                    received_pongs.append(json.loads(pong_raw))
                    await ws.send(json.dumps({"type": "SYSTEM", "headers": {"topic": "disconnect", "messageId": "ws-d1"}, "data": ""}))

                async with nh_dingtalk._websockets.serve(handler, "127.0.0.1", 0) as srv:
                    ws_port = srv.sockets[0].getsockname()[1]
                    await dt._consume_ws(f"ws://127.0.0.1:{ws_port}/connect?ticket=sensitive_ticket_xyz")

            asyncio.run(_run_live_ws())
            self.assertEqual(len(received_pongs), 1)
            self.assertEqual(json.loads(received_pongs[0]["data"])["opaque"], "live-opaque-42")
        else:
            sent_frames: List[Dict[str, Any]] = []

            class _FakeWS:
                def __init__(self) -> None:
                    self._in = [
                        "",
                        json.dumps({"type": "SYSTEM", "headers": {"topic": "ping", "messageId": "ws-p1"}, "data": json.dumps({"opaque": "stub-opaque-42"})}),
                        json.dumps({"type": "SYSTEM", "headers": {"topic": "disconnect", "messageId": "ws-d1"}, "data": ""}),
                    ]

                async def __aenter__(self) -> "_FakeWS":
                    return self

                async def __aexit__(self, *args: Any) -> None:
                    return None

                async def recv(self) -> str:
                    return self._in.pop(0)

                async def send(self, msg: str) -> None:
                    sent_frames.append(json.loads(msg))

            class _FakeWSMod:
                @staticmethod
                def connect(url: str, ping_interval: Any = None) -> _FakeWS:
                    return _FakeWS()

            old_mod = nh_dingtalk._websockets
            nh_dingtalk._websockets = _FakeWSMod
            try:
                asyncio.run(dt._consume_ws("ws://127.0.0.1:9999/connect?ticket=sensitive_ticket_xyz"))
            finally:
                nh_dingtalk._websockets = old_mod
            self.assertEqual(len(sent_frames), 1)
            self.assertEqual(json.loads(sent_frames[0]["data"])["opaque"], "stub-opaque-42")

        ws_lg = logging.getLogger("websockets")
        self.assertGreaterEqual(ws_lg.level, logging.WARNING)
        self.assertFalse(ws_lg.propagate)

    def test_r3_04_startup_crash_recovery_unconfirmed_and_no_resend(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        uid = admin["user"]["id"]
        self.db.upsert_user_binding(uid, "wecom", "u1", "微信", is_default=True)
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        send_key = sk["send_key"]

        # Simulate a process crash right after marking message `sending`
        created, mid, _seq = self.db.reserve_message(
            user_id=uid,
            source="api_v1",
            title="中断消息",
            body_preview="外发前崩溃",
            media_tokens=[],
            idempotency_key="crash-idem-001",
        )
        self.assertTrue(created)
        self.db.mark_message_sending(
            mid,
            "中断消息",
            "外发前崩溃",
            [],
            [("wecom", "微信")],
        )
        rec_stats = self.app.recover_on_startup()
        self.assertEqual(rec_stats["messages_recovered"], 1)
        self.assertEqual(rec_stats["deliveries_recovered"], 1)

        # Visible in history under status=unconfirmed
        st_h, _, hist = self.req_json("GET", "/api/ui/messages?status=unconfirmed", cookie=admin["cookie"])
        self.assertEqual(st_h, 200)
        self.assertEqual(len(hist["messages"]), 1)
        self.assertEqual(hist["messages"][0]["status"], "unconfirmed")
        self.assertEqual(hist["messages"][0]["deliveries"][0]["error"], "服务中断，接收情况待核实")

        # Replaying same idempotency_key MUST NOT resend; ServerChan returns non-zero code (504)
        self.transport.calls.clear()
        st_rep, _, rep = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "重放", "idempotency_key": "crash-idem-001"},
            headers={"Authorization": f"Bearer {send_key}"},
        )
        self.assertEqual(st_rep, 200)
        self.assertTrue(rep["deduplicated"])
        self.assertEqual(rep["status"], "unconfirmed")
        self.assertEqual(len(self.transport.calls), 0)

        st_sc, _, sc_rep = self.req_json("GET", f"/{send_key}.send?title=x&idempotency_key=crash-idem-001")
        self.assertEqual(st_sc, 200)
        self.assertEqual(sc_rep["code"], 504)
        self.assertTrue(sc_rep["data"]["deduplicated"])

    def test_r3_05_media_deadline_nat64_and_cleanup_resilience(self) -> None:
        self.allow_mock_cdn()
        # 1. Single monotonic deadline catches slow opener exceeding timeout budget
        def slow_opener(scheme: str, host: str, port: int, pq: str, ip: str, rem: float) -> Tuple[int, Dict[str, str], Any]:
            time.sleep(0.05)
            return 200, {}, io.BytesIO(VALID_PNG)

        with self.assertRaises(nh_media.MediaError) as cm:
            nh_media.fetch_image_url(
                "https://cdn.example.com/slow.png",
                timeout=0.01,
                resolver=lambda h, p: ["192.0.2.85"],
                opener=slow_opener,
            )
        self.assertIn("超时", cm.exception.message)

        # 2. NAT64 addresses blocked
        self.assertFalse(nh_media.is_ip_public_allowed("64:ff9b::192.0.2.85"))
        self.assertFalse(nh_media.is_ip_public_allowed("64:ff9b:1::1"))
        with self.assertRaises(nh_media.MediaError):
            nh_media.fetch_image_url("https://[64:ff9b::192.0.2.85]/a.png")

        # 3. Cleanup retains DB row on unlink OSError & removes aged disk orphans while keeping fresh .tmp
        admin = self.bootstrap_admin()
        uid = admin["user"]["id"]
        exp_img = self.app.media.save_message_image(uid, VALID_PNG, ttl_hours=1)
        past = int(time.time()) - 3600
        with self.db.transaction() as conn:
            conn.execute("UPDATE media_files SET expires_at = ? WHERE token = ?", (past, exp_img["token"]))

        old_orphan = self.media_dir / "orphan_aged.png"
        old_orphan.write_bytes(VALID_PNG)
        os.utime(old_orphan, (past, past))
        fresh_tmp = self.media_dir / "inflight.tmp"
        fresh_tmp.write_bytes(b"tmp")

        orig_unlink = Path.unlink

        def flaky_unlink(path_self: Path, *args: Any, **kwargs: Any) -> None:
            if path_self.name == Path(exp_img["disk_path"]).name:
                raise PermissionError("simulated unlink error")
            orig_unlink(path_self, *args, **kwargs)

        with mock.patch.object(Path, "unlink", autospec=True, side_effect=flaky_unlink):
            s1 = nh_media.cleanup_expired(self.db, orphan_grace_seconds=60)
        self.assertEqual(s1["unlink_errors"], 1)
        self.assertEqual(s1["media_rows_deleted"], 0)
        self.assertEqual(s1["orphan_files_removed"], 1)
        self.assertFalse(old_orphan.exists())
        self.assertTrue(fresh_tmp.exists())
        # DB row still exists for retry!
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT token FROM media_files WHERE token = ?", (exp_img["token"],)).fetchone()
            self.assertIsNotNone(row)

        # Retry succeeds when unlink error clears
        s2 = nh_media.cleanup_expired(self.db, orphan_grace_seconds=60)
        self.assertEqual(s2["unlink_errors"], 0)
        self.assertEqual(s2["media_files_unlinked"], 1)
        self.assertEqual(s2["media_rows_deleted"], 1)

    def test_r3_06_outbound_http_client_no_redirect_no_proxy_and_size_cap(self) -> None:
        from channels.http_client import default_http_transport

        secret_hit = {"count": 0}

        class _StubHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def do_POST(self) -> None:
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "/secret")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/secret":
                    secret_hit["count"] += 1
                    self.send_response(200)
                    self.end_headers()

            def do_GET(self) -> None:
                if self.path == "/secret":
                    secret_hit["count"] += 1
                    self.send_response(200)
                    self.end_headers()
                    return
                if self.path == "/big":
                    payload = b"X" * 8192
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

        srv = HTTPServer(("127.0.0.1", 0), _StubHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        old_proxy = os.environ.get("HTTP_PROXY")
        os.environ["HTTP_PROXY"] = "http://127.0.0.1:1"
        try:
            port = srv.server_address[1]
            st, _h, _b = default_http_transport("POST", f"http://127.0.0.1:{port}/redir", {}, b"{}", 5.0)
            self.assertEqual(st, 302)
            self.assertEqual(secret_hit["count"], 0, "Outbound HTTP client must NOT follow redirects")
            with self.assertRaises(RuntimeError):
                default_http_transport("GET", f"http://127.0.0.1:{port}/big", {}, None, 5.0, max_response_bytes=1024)
        finally:
            if old_proxy is None:
                os.environ.pop("HTTP_PROXY", None)
            else:
                os.environ["HTTP_PROXY"] = old_proxy
            srv.shutdown()
            srv.server_close()

    def test_r3_07_concurrency_gate_loopback_only_and_same_origin(self) -> None:
        # 1. Loopback-only enforcement
        with self.assertRaises(ValueError):
            nh_app.create_server(self.app, host="0.0.0.0", port=0)
        self.assertEqual(nh_app.main(["--host", "0.0.0.0"]), 2)

        # 2. Same-origin Origin check on /api/auth/*
        admin = self.bootstrap_admin()
        st_evil, _, _ = self.req_json(
            "POST",
            "/api/auth/login",
            json_body={"username": "admin", "password": "AdminPass12345!"},
            headers={"Origin": "https://evil.example.org"},
        )
        self.assertEqual(st_evil, 403)
        st_good, _, _ = self.req_json(
            "POST",
            "/api/auth/login",
            json_body={"username": "admin", "password": "AdminPass12345!"},
            headers={"Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(st_good, 200)

        # 3. Exhaust ALL request_slots deterministically (wait for prior handler thread to release slot) -> 503 + Retry-After
        acquired = 0
        drain_deadline = time.monotonic() + 2.0
        while acquired < self.app.max_concurrent_requests and time.monotonic() < drain_deadline:
            if self.app.request_slots.acquire(timeout=0.05):
                acquired += 1
        self.assertEqual(acquired, self.app.max_concurrent_requests)
        old_to = self.app.request_slot_timeout
        self.app.request_slot_timeout = 0.02
        try:
            st_503, hdrs_503, _ = self.req_json("GET", "/api/auth/status")
            self.assertEqual(st_503, 503)
            self.assertIn("retry-after", hdrs_503)
            self.assertEqual(self.req_json("GET", "/api/health")[0], 200)
        finally:
            self.app.request_slot_timeout = old_to
            for _ in range(acquired):
                self.app.request_slots.release()

    def test_r3_08_zero_cross_tenant_redaction_and_nginx_sensitive_logs_off(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        alice = self.create_member(admin, "alice_r3")
        _, _, ak = self.req_json("GET", "/api/ui/send-key", cookie=alice["cookie"])
        alice_key = ak["send_key"]

        # Alice creates her own group
        self.req_json(
            "POST",
            "/api/ui/groups",
            json_body={
                "platform": "dingtalk_group",
                "name": "Alice群",
                "slug": "alice-r3",
                "webhook_url": "https://oapi.dingtalk.com/robot/send?access_token=alice_own_tok_887766",
                "secret": "SEC_alice_own_secret_554433",
                "is_default": True,
            },
            cookie=alice["cookie"],
            csrf=alice["csrf"],
        )

        # Alice includes Admin's SMTP password (to test oracle resistance) + her own key & group secret
        st, _, res = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={
                "title": "probe smtp_super_password_777",
                "content": f"mykey={alice_key} mysec=SEC_alice_own_secret_554433",
                "groups": ["alice-r3"],
            },
            headers={"Authorization": f"Bearer {alice_key}"},
        )
        self.assertEqual(st, 200, res)
        _, _, hist = self.req_json("GET", "/api/ui/messages", cookie=alice["cookie"])
        msg = hist["messages"][0]
        # Admin secret MUST NOT be redacted in Alice's message preview (zero cross-tenant oracle!)
        self.assertIn("smtp_super_password_777", msg["title"])
        # Alice's own SendKey and own group secret MUST be redacted
        self.assertNotIn(alice_key, msg["body_preview"])
        self.assertNotIn("SEC_alice_own_secret_554433", msg["body_preview"])

        # Nginx template disables access_log on HTTP 80 and all sensitive paths
        tpl = (APP_DIR / "notify-hub.nginx.conf.template").read_text(encoding="utf-8")
        for loc in ("location = /api/v1/send", "location = /bind/email/confirm", "location ^~ /callbacks/feishu/oauth", "location ^~ /m/"):
            self.assertIn(loc, tpl)
        self.assertGreaterEqual(tpl.count("access_log off;"), 7)

    def test_r3_09_atomic_email_cooldown_and_daily_quota(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        self.db.update_settings({"rate_limit_email_daily": 1})

        def fire(_i: int) -> int:
            st, _h, _r = self.req_json(
                "POST",
                "/api/ui/bindings/email/challenge",
                json_body={"email": "atomic@example.com"},
                cookie=admin["cookie"],
                csrf=admin["csrf"],
            )
            return st

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            codes = list(ex.map(fire, range(4)))
        self.assertEqual(codes.count(200), 1, codes)
        self.assertEqual(codes.count(429), 3, codes)

        # Even after cooldown expires (>60s ago), daily email limit (1) still blocks with 429!
        with self.db.transaction() as conn:
            conn.execute("UPDATE bind_challenges SET created_at = created_at - 120 WHERE channel = 'email'")
        st_daily, hdrs_daily, _ = self.req_json(
            "POST",
            "/api/ui/bindings/email/challenge",
            json_body={"email": "atomic@example.com"},
            cookie=admin["cookie"],
            csrf=admin["csrf"],
        )
        self.assertEqual(st_daily, 429)
        self.assertIn("retry-after", hdrs_daily)

    def test_r3_10_scrypt_16384_and_auto_upgrade_on_login(self) -> None:
        # Pure Python scrypt vs native scrypt match on N=256 and (when native present) N=16384
        dk_pure = crypto_util.pure_scrypt(b"notify-test", b"0123456789abcdef", 256, 8, 1, 32)
        dk_active = crypto_util.derive_scrypt(b"notify-test", b"0123456789abcdef", 256, 8, 1, 32)
        self.assertEqual(dk_pure, dk_active)

        # Default hash_password MUST NEVER emit weak scrypt$256$ on any runtime
        default_hash = nh_auth.hash_password("AdminPass12345!")
        self.assertFalse(default_hash.startswith("scrypt$256$"), default_hash)
        expected_prefix = "scrypt$16384$8$1$" if crypto_util.HAS_FAST_SCRYPT else "pbkdf2_sha256$600000$"
        self.assertTrue(default_hash.startswith(expected_prefix), default_hash)

        if crypto_util.HAS_NATIVE_SCRYPT:
            dk_native_16k = hashlib.scrypt(b"notify-test", salt=b"0123456789abcdef", n=16384, r=8, p=1, dklen=32)
            self.assertEqual(crypto_util.derive_scrypt(b"notify-test", b"0123456789abcdef", 16384, 8, 1, 32), dk_native_16k)

        # Store low-cost legacy scrypt$256$ hash, then login -> MUST upgrade & persist strong hash on ALL runtimes!
        admin = self.bootstrap_admin()
        low_hash = nh_auth.hash_password("AdminPass12345!", cost_n=256)
        self.assertTrue(low_hash.startswith("scrypt$256$"))
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (low_hash, admin["user"]["id"]))
        st, _, _ = self.req_json("POST", "/api/auth/login", json_body={"username": "admin", "password": "AdminPass12345!"})
        self.assertEqual(st, 200)
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE username = 'admin'").fetchone()
        assert row is not None
        self.assertTrue(row["password_hash"].startswith(expected_prefix), row["password_hash"])

    def test_r3_11_default_excludes_error_descriptions_and_strict_csp(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        uid = admin["user"]["id"]
        self.db.upsert_user_binding(uid, "wecom", "wc_err_u", "微信", is_default=True)
        # Mark binding as error -> default send MUST NOT select it
        self.db.record_binding_result(uid, "wecom", False, "simulated upstream error")
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        st_no_def, _, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "默认忽略异常通道"},
            headers={"Authorization": f"Bearer {sk['send_key']}"},
        )
        self.assertEqual(st_no_def, 400)

        # Re-activate and test image_descriptions / captions on multipart & JSON
        self.db.record_binding_result(uid, "wecom", True)
        ctype, body = encode_multipart_formdata(
            {"title": "带说明发图", "content": "主体说明", "channels": "wecom", "image_descriptions": "监控面板截图"},
            [("images", "snap.png", "image/png", VALID_PNG)],
        )
        st_d, _, res_d = self.req_json(
            "POST",
            "/api/v1/send",
            raw_body=body,
            headers={"Authorization": f"Bearer {sk['send_key']}", "Content-Type": ctype},
        )
        self.assertEqual(st_d, 200, res_d)
        self.assertIn("图 1 说明：监控面板截图", res_d["body_preview"])

        # Strict CSP on / and result HTML pages: style-src 'self' and ZERO 'unsafe-inline'
        st_home, hdrs_home, home_bytes = self.req("GET", "/")
        self.assertEqual(st_home, 200)
        csp = hdrs_home.get("content-security-policy", "")
        self.assertIn("style-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        st_res, hdrs_res, res_html = self.req("GET", "/bind/email/confirm?token=invalid")
        self.assertEqual(st_res, 400)
        self.assertNotIn("unsafe-inline", hdrs_res.get("content-security-policy", ""))
        self.assertNotIn(b"<style>", res_html)
        self.assertNotIn("style=", (APP_DIR / "static" / "index.html").read_text(encoding="utf-8"))
        self.assertNotIn('style="', (APP_DIR / "static" / "app.js").read_text(encoding="utf-8"))

    def test_r3_12_loadcredential_and_deploy_fail_closed_rollback(self) -> None:
        # 1. load_or_create_master_key prioritizes $CREDENTIALS_DIRECTORY/master.key
        cred_dir = Path(self.tmpdir.name) / "creds"
        cred_dir.mkdir(mode=0o700)
        expected_key = crypto_util.generate_master_key()
        (cred_dir / "master.key").write_text(expected_key + "\n", encoding="utf-8")
        old_cred = os.environ.get("CREDENTIALS_DIRECTORY")
        os.environ["CREDENTIALS_DIRECTORY"] = str(cred_dir)
        try:
            loaded = crypto_util.load_or_create_master_key(key_file="/nonexistent/master.key", auto_create=False)
            self.assertEqual(loaded, expected_key)
        finally:
            if old_cred is None:
                os.environ.pop("CREDENTIALS_DIRECTORY", None)
            else:
                os.environ["CREDENTIALS_DIRECTORY"] = old_cred

        # 2. Simulated rollback with failing nginx -t MUST exit non-zero & never touch data/master.key
        sb = Path(self.tmpdir.name).resolve() / "deploy_sb"
        bin_dir = sb / "bin"
        bin_dir.mkdir(parents=True)
        nginx_conf = sb / "etc" / "nginx" / "notify-hub.conf"
        nginx_conf.parent.mkdir(parents=True)
        nginx_conf.write_text("# original nginx conf\n", encoding="utf-8")
        systemd_dir = sb / "etc" / "systemd"
        systemd_dir.mkdir(parents=True)
        app_dir = sb / "opt" / "notify-hub"
        app_dir.mkdir(parents=True)
        (app_dir / "app.py").write_text("# v1\n", encoding="utf-8")
        state_dir = sb / "var" / "lib" / "notify-hub"
        state_dir.mkdir(parents=True)
        (state_dir / "notify.db").write_text("keep-db", encoding="utf-8")
        etc_dir = sb / "etc" / "notify-hub"
        etc_dir.mkdir(parents=True)
        (etc_dir / "master.key").write_text("keep-key", encoding="utf-8")
        backup_root = sb / "backups"

        # Provide sha256sum shim on macOS (Linux already ships sha256sum) + stub systemctl & nginx
        if shutil.which("sha256sum") is None:
            (bin_dir / "sha256sum").write_text("#!/usr/bin/env bash\nexec shasum -a 256 \"$@\"\n", encoding="utf-8")
            os.chmod(bin_dir / "sha256sum", 0o755)
        if shutil.which("curl") is None:
            (bin_dir / "curl").write_text(
                f"#!{sys.executable}\n"
                "import sys, urllib.request, urllib.error\n"
                "url = sys.argv[-1]\n"
                "try:\n"
                "    with urllib.request.urlopen(url, timeout=2) as r:\n"
                "        sys.stdout.write(str(r.status))\n"
                "except urllib.error.HTTPError as e:\n"
                "    sys.stdout.write(str(e.code))\n"
                "except Exception:\n"
                "    sys.stdout.write('000')\n"
                "    sys.exit(7)\n",
                encoding="utf-8",
            )
            os.chmod(bin_dir / "curl", 0o755)
        (bin_dir / "systemctl").write_text(
            "#!/usr/bin/env bash\n"
            "case \"${1:-}\" in\n"
            "  is-active) echo inactive; exit 3 ;;\n"
            "  is-enabled) echo disabled; exit 1 ;;\n"
            "  *) exit 0 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        (bin_dir / "nginx").write_text(
            "#!/usr/bin/env bash\nif [[ \"${FAIL_NGINX_T:-0}\" == \"1\" ]]; then echo 'bad conf' >&2; exit 1; fi\nexit 0\n",
            encoding="utf-8",
        )
        for tool in ("systemctl", "nginx"):
            os.chmod(bin_dir / tool, 0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        env["NOTIFY_HUB_BACKUP_ROOT"] = str(backup_root)
        env["NOTIFY_HUB_NGINX_CONF"] = str(nginx_conf)
        env["NOTIFY_HUB_SYSTEMD_DIR"] = str(systemd_dir)
        env["NOTIFY_HUB_APP_DIR"] = str(app_dir)
        env["NOTIFY_HUB_STATE_DIR"] = str(state_dir)
        env["NOTIFY_HUB_ETC_DIR"] = str(etc_dir)

        script = APP_DIR / "deploy_de.sh"
        # Create snapshot, mutate files, then run perform_rollback with FAIL_NGINX_T=1 -> MUST return non-zero!
        cmd_fail = (
            f"source '{script}'; "
            "create_snapshot \"$BACKUP_PRIOR\"; "
            "echo '# mutated' > \"$NGINX_CONF\"; "
            "FAIL_NGINX_T=1 perform_rollback"
        )
        p_fail = subprocess.run(["bash", "-c", cmd_fail], env=env, capture_output=True, text=True)
        self.assertNotEqual(p_fail.returncode, 0, f"Rollback MUST fail closed when nginx -t fails: {p_fail.stdout}")
        self.assertNotIn("已完成回滚", p_fail.stdout)

        # Now run perform_rollback with FAIL_NGINX_T=0 -> exits 0, restores conf, preserves DB & master.key
        cmd_ok = f"source '{script}'; FAIL_NGINX_T=0 perform_rollback"
        p_ok = subprocess.run(["bash", "-c", cmd_ok], env=env, capture_output=True, text=True)
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
        self.assertEqual(nginx_conf.read_text(encoding="utf-8"), "# original nginx conf\n")
        self.assertEqual((state_dir / "notify.db").read_text(encoding="utf-8"), "keep-db")
        self.assertEqual((etc_dir / "master.key").read_text(encoding="utf-8"), "keep-key")


# ===========================================================================
# 10. QA Round-1 Blockers & Polish Regression Suite (P0-1, P1-1~6, P2-1~3)
# ===========================================================================


class TestQAR1BootstrapToken(LiveServerTestBase):
    setup_token = "st_qa_bootstrap_high_entropy_998877"

    def test_qa_p0_1_setup_token_enforcement_ratelimit_replay_and_cli(self) -> None:
        # 1. /api/auth/status advertises setup_token_required=True
        st0, _, s0 = self.req_json("GET", "/api/auth/status")
        self.assertEqual(st0, 200)
        self.assertTrue(s0["needs_setup"])
        self.assertTrue(s0["setup_token_required"])

        # 2. Missing or wrong setup_token rejected with 403
        st_no, _, _ = self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "stranger", "password": "StrangerPass123!"},
            headers={"X-Real-IP": "198.51.100.21"},
        )
        self.assertEqual(st_no, 403)
        st_wrong, _, _ = self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "stranger", "password": "StrangerPass123!", "setup_token": "wrong_tok"},
            headers={"X-Real-IP": "198.51.100.21"},
        )
        self.assertEqual(st_wrong, 403)

        # 3. Repeated bad setup_token triggers 429 + Retry-After
        self.db.update_settings({"rate_limit_login_per_15m": 3})
        self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "stranger", "password": "StrangerPass123!", "setup_token": "wrong_tok2"},
            headers={"X-Real-IP": "198.51.100.21"},
        )
        st_429, hdrs_429, _ = self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "stranger", "password": "StrangerPass123!", "setup_token": "wrong_tok3"},
            headers={"X-Real-IP": "198.51.100.21"},
        )
        self.assertEqual(st_429, 429)
        self.assertIn("retry-after", hdrs_429)

        # 4. Correct setup_token succeeds once (200) and permanently sets setup_completed=1
        st_ok, _, ok_res = self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "owner", "password": "OwnerStrongPass123!", "setup_token": self.setup_token},
            headers={"X-Real-IP": "198.51.100.22"},
        )
        self.assertEqual(st_ok, 200, ok_res)
        self.assertEqual(self.db.get_setting("setup_completed", "0"), "1")
        _, _, s1 = self.req_json("GET", "/api/auth/status")
        self.assertFalse(s1["needs_setup"])
        self.assertFalse(s1["setup_token_required"])

        # 5. Replay with the same valid setup_token is permanently blocked (403)
        st_replay, _, _ = self.req_json(
            "POST",
            "/api/auth/setup",
            json_body={"username": "owner2", "password": "OwnerStrongPass123!", "setup_token": self.setup_token},
            headers={"X-Real-IP": "198.51.100.23"},
        )
        self.assertEqual(st_replay, 403)

        # 6. Local trusted CLI --create-admin creates admin from env password and marks setup_completed=1
        cli_dir = Path(self.tmpdir.name) / "cli_admin"
        cli_dir.mkdir()
        cli_db = cli_dir / "notify.db"
        cli_key = cli_dir / "master.key"
        cli_key.write_text(crypto_util.generate_master_key() + "\n", encoding="utf-8")
        env = os.environ.copy()
        env["NOTIFY_HUB_ADMIN_PASSWORD"] = "LocalCliAdminPass123!"
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(APP_DIR / "app.py"),
                "--db",
                str(cli_db),
                "--master-key-file",
                str(cli_key),
                "--create-admin",
                "--username",
                "localadmin",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("admin created: localadmin", proc.stdout)
        # Second --create-admin must fail (already initialized)
        proc2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(APP_DIR / "app.py"),
                "--db",
                str(cli_db),
                "--master-key-file",
                str(cli_key),
                "--create-admin",
                "--username",
                "localadmin2",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc2.returncode, 0)

        # 7. Verify systemd LoadCredential & deploy_de.sh setup.token wiring
        svc_txt = (APP_DIR / "notify-hub.service").read_text(encoding="utf-8")
        self.assertIn("LoadCredential=setup.token:/etc/notify-hub/setup.token", svc_txt)
        dep_txt = (APP_DIR / "deploy_de.sh").read_text(encoding="utf-8")
        self.assertIn("SETUP_TOKEN_FILE", dep_txt)


class TestQAR1SecurityAndPolish(LiveServerTestBase):
    def test_qa_p1_1_stderr_redacts_media_and_confirm_tokens(self) -> None:
        admin = self.bootstrap_admin()
        saved = self.app.media.save_message_image(admin["user"]["id"], VALID_PNG, ttl_hours=24)
        live_tok = saved["token"]
        fake_tok = "FakeSyntheticMediaTok998877665544"
        email_tok = "SyntheticEmailConfirmToken11223344"

        buf = io.StringIO()
        with mock.patch("sys.stderr", buf):
            self.assertEqual(self.req("GET", f"/m/{live_tok}")[0], 200)
            self.assertEqual(self.req("GET", f"/m/{fake_tok}")[0], 404)
            self.assertEqual(
                self.req_json("DELETE", f"/api/ui/media/{live_tok}", cookie=admin["cookie"], csrf=admin["csrf"])[0],
                200,
            )
            self.assertEqual(self.req("GET", f"/bind/email/confirm?token={email_tok}")[0], 400)

        logged = buf.getvalue()
        self.assertEqual(logged.count(live_tok), 0, logged)
        self.assertEqual(logged.count(fake_tok), 0, logged)
        self.assertEqual(logged.count(email_tok), 0, logged)
        self.assertIn("/m/[REDACTED]", logged)
        self.assertIn("/api/ui/media/[REDACTED]", logged)

    def test_qa_p1_2_http_idempotency_key_header_and_conflict(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        self.db.upsert_user_binding(admin["user"]["id"], "wecom", "wc_idem_u", "微信", is_default=True)
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        send_key = sk["send_key"]

        # 1. Header-only Idempotency-Key deduplicates across retries
        self.transport.calls.clear()
        st1, _, r1 = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "Header幂等", "content": "第1次"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": "hdr-only-key-01"},
        )
        self.assertEqual(st1, 200, r1)
        self.assertFalse(r1["deduplicated"])
        st2, _, r2 = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "Header幂等", "content": "第2次"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": "hdr-only-key-01"},
        )
        self.assertEqual(st2, 200, r2)
        self.assertTrue(r2["deduplicated"])
        self.assertEqual(r2["message_id"], r1["message_id"])
        send_calls = [c for c in self.transport.calls if c["path"] == "/cgi-bin/message/send"]
        self.assertEqual(len(send_calls), 1)

        # 2. Header vs body conflict returns 400 with ZERO downstream calls
        self.transport.calls.clear()
        st_conf, _, conf_res = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "冲突测试", "idempotency_key": "body-k"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": "hdr-k"},
        )
        self.assertEqual(st_conf, 400, conf_res)
        self.assertEqual(len(self.transport.calls), 0)

        # 3. Matching header + body succeeds; ServerChan GET conflict returns 400
        st_match, _, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "一致键", "idempotency_key": "same-k-1"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": "same-k-1"},
        )
        self.assertEqual(st_match, 200)
        st_sc_conf, _, sc_conf = self.req_json(
            "GET",
            f"/{send_key}.send?title=x&idempotency_key=q-key",
            headers={"Idempotency-Key": "h-key"},
        )
        self.assertEqual(st_sc_conf, 400)
        self.assertEqual(sc_conf["code"], 400)

    def test_qa_p1_3_weak_pbkdf2_and_scrypt_upgrade_on_login(self) -> None:
        admin = self.bootstrap_admin()
        weak_pbkdf2 = nh_auth.hash_password("AdminPass12345!", pbkdf2_iterations=10000)
        self.assertTrue(weak_pbkdf2.startswith("pbkdf2_sha256$10000$"))
        with self.db.transaction() as conn:
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (weak_pbkdf2, admin["user"]["id"]))
        st, _, _ = self.req_json("POST", "/api/auth/login", json_body={"username": "admin", "password": "AdminPass12345!"})
        self.assertEqual(st, 200)
        with self.db.read_conn() as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (admin["user"]["id"],)).fetchone()
        assert row is not None
        expected_prefix = "scrypt$16384$8$1$" if crypto_util.HAS_FAST_SCRYPT else "pbkdf2_sha256$600000$"
        self.assertTrue(row["password_hash"].startswith(expected_prefix), row["password_hash"])

    def test_qa_p1_4_deploy_fail_closed_stop_corrupt_first_and_exact_200(self) -> None:
        sb = Path(self.tmpdir.name).resolve() / "qa_deploy_sb"
        bin_dir = sb / "bin"
        bin_dir.mkdir(parents=True)
        nginx_conf = sb / "etc" / "nginx" / "notify-hub.conf"
        nginx_conf.parent.mkdir(parents=True)
        nginx_conf.write_text("# v1 conf\n", encoding="utf-8")
        systemd_dir = sb / "etc" / "systemd"
        systemd_dir.mkdir(parents=True)
        app_dir = sb / "opt" / "notify-hub"
        app_dir.mkdir(parents=True)
        (app_dir / "app.py").write_text("# v1\n", encoding="utf-8")
        state_dir = sb / "var" / "lib" / "notify-hub"
        state_dir.mkdir(parents=True)
        etc_dir = sb / "etc" / "notify-hub"
        etc_dir.mkdir(parents=True)
        backup_root = sb / "backups"

        if shutil.which("sha256sum") is None:
            (bin_dir / "sha256sum").write_text("#!/usr/bin/env bash\nexec shasum -a 256 \"$@\"\n", encoding="utf-8")
            os.chmod(bin_dir / "sha256sum", 0o755)
        if shutil.which("curl") is None:
            (bin_dir / "curl").write_text(
                f"#!{sys.executable}\n"
                "import sys, urllib.request, urllib.error\n"
                "url = sys.argv[-1]\n"
                "try:\n"
                "    with urllib.request.urlopen(url, timeout=2) as r:\n"
                "        sys.stdout.write(str(r.status))\n"
                "except urllib.error.HTTPError as e:\n"
                "    sys.stdout.write(str(e.code))\n"
                "except Exception:\n"
                "    sys.stdout.write('000')\n"
                "    sys.exit(7)\n",
                encoding="utf-8",
            )
            os.chmod(bin_dir / "curl", 0o755)
        (bin_dir / "nginx").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (bin_dir / "systemctl").write_text(
            "#!/usr/bin/env bash\n"
            "case \"${1:-}\" in\n"
            "  is-active)\n"
            "    if [[ \"${STUB_STILL_ACTIVE:-0}\" == \"1\" && \"${2:-}\" == \"notify-hub.service\" ]]; then\n"
            "      echo active; exit 0\n"
            "    fi\n"
            "    echo inactive; exit 3 ;;\n"
            "  is-enabled)\n"
            "    echo disabled; exit 1 ;;\n"
            "  *)\n"
            "    exit 0 ;;\n"
            "esac\n",
            encoding="utf-8",
        )
        for tool in ("systemctl", "nginx"):
            os.chmod(bin_dir / tool, 0o755)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        env["NOTIFY_HUB_BACKUP_ROOT"] = str(backup_root)
        env["NOTIFY_HUB_NGINX_CONF"] = str(nginx_conf)
        env["NOTIFY_HUB_SYSTEMD_DIR"] = str(systemd_dir)
        env["NOTIFY_HUB_APP_DIR"] = str(app_dir)
        env["NOTIFY_HUB_STATE_DIR"] = str(state_dir)
        env["NOTIFY_HUB_ETC_DIR"] = str(etc_dir)

        script = APP_DIR / "deploy_de.sh"
        # 1. Corrupted first snapshot MUST fail closed and NEVER be overwritten
        corrupt_first = backup_root / "first"
        corrupt_first.mkdir(parents=True)
        (corrupt_first / "evidence.txt").write_text("keep-me", encoding="utf-8")
        p_corrupt = subprocess.run(
            ["bash", "-c", f"source '{script}'; ensure_first_snapshot"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(p_corrupt.returncode, 0)
        self.assertFalse((corrupt_first / "manifest.done").exists())
        self.assertEqual((corrupt_first / "evidence.txt").read_text(encoding="utf-8"), "keep-me")

        # 2. Clean first + atomic prior swap + rollback failing when service refuses to stop
        shutil.rmtree(corrupt_first)
        p_snap = subprocess.run(
            ["bash", "-c", f"source '{script}'; ensure_first_snapshot && create_snapshot \"$BACKUP_PRIOR\" && create_snapshot \"$BACKUP_PRIOR\""],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_snap.returncode, 0, p_snap.stderr)
        leftover = [p.name for p in backup_root.iterdir() if ".staging." in p.name or ".old." in p.name]
        self.assertEqual(leftover, [])

        p_stuck = subprocess.run(
            ["bash", "-c", f"source '{script}'; STUB_STILL_ACTIVE=1 perform_rollback"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(p_stuck.returncode, 0, p_stuck.stdout)
        self.assertNotIn("已完成回滚", p_stuck.stdout)

        # 3. Exact HTTP 200 health check rejects 204/302 and accepts 200
        code_box = {"status": 204}

        class _HealthHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return None

            def do_GET(self) -> None:
                self.send_response(code_box["status"])
                self.send_header("Content-Length", "0")
                self.end_headers()

        hsrv = HTTPServer(("127.0.0.1", 0), _HealthHandler)
        ht = threading.Thread(target=hsrv.serve_forever, daemon=True)
        ht.start()
        try:
            hurl = f"http://127.0.0.1:{hsrv.server_address[1]}/api/health"
            p_204 = subprocess.run(
                ["bash", "-c", f"source '{script}'; check_health_http_200 '{hurl}'"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(p_204.returncode, 0)
            code_box["status"] = 200
            p_200 = subprocess.run(
                ["bash", "-c", f"source '{script}'; check_health_http_200 '{hurl}'"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_200.returncode, 0)
        finally:
            hsrv.shutdown()
            hsrv.server_close()

    def test_qa_p1_5_strict_origin_dingtalk_p2p_and_bind_code_bruteforce(self) -> None:
        # 1. Missing Origin, cross-origin, and scheme downgrade ALL rejected with 403
        st_no_orig, _, _ = self.req_json(
            "POST", "/api/auth/setup", json_body={"username": "admin", "password": "AdminPass12345!"}, omit_origin=True
        )
        self.assertEqual(st_no_orig, 403)
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        st_login_no_orig, _, _ = self.req_json(
            "POST", "/api/auth/login", json_body={"username": "admin", "password": "AdminPass12345!"}, omit_origin=True
        )
        self.assertEqual(st_login_no_orig, 403)
        st_scheme_down, _, _ = self.req_json(
            "POST",
            "/api/auth/login",
            json_body={"username": "admin", "password": "AdminPass12345!"},
            headers={"X-Forwarded-Proto": "https", "Origin": f"http://127.0.0.1:{self.port}"},
        )
        self.assertEqual(st_scheme_down, 403)
        st_scheme_up, _, _ = self.req_json(
            "POST",
            "/api/auth/login",
            json_body={"username": "admin", "password": "AdminPass12345!"},
            headers={"Origin": f"https://127.0.0.1:{self.port}"},
        )
        self.assertEqual(st_scheme_up, 403)
        st_scheme_match, _, _ = self.req_json(
            "POST",
            "/api/auth/login",
            json_body={"username": "admin", "password": "AdminPass12345!"},
            headers={"X-Forwarded-Proto": "https", "Origin": f"https://127.0.0.1:{self.port}"},
        )
        self.assertEqual(st_scheme_match, 200)

        # 2. DingTalk Stream missing / empty / group conversationType all ignored
        dt = self.app.dispatcher.dingtalk
        dt._stream_state.update(websockets_installed=True, status="online",
                                config_fingerprint=dt.config_fingerprint(self.db.get_provider_config("dingtalk")))
        _, _, dt_chal = self.req_json(
            "POST", "/api/ui/bindings/dingtalk/challenge", cookie=admin["cookie"], csrf=admin["csrf"]
        )
        valid_dt_code = dt_chal["challenge"]["code"]
        dt = self.app.dispatcher.dingtalk
        for idx, conv_payload in enumerate([{}, {"conversationType": ""}, {"conversationType": "2"}]):
            payload = {
                "msgId": f"dt-nonp2p-{idx}",
                "senderStaffId": "staff_nonp2p",
                "text": {"content": f"绑定 {valid_dt_code}"},
                **conv_payload,
            }
            ack = dt.handle_stream_frame(
                {"type": "CALLBACK", "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": f"m-{idx}"}, "data": json.dumps(payload)}
            )
            self.assertEqual(json.loads(ack["data"])["reason"], "non_p2p")

        # 3. 6-digit bind code sliding-window anti-bruteforce: 5 wrong attempts block even valid 6th code!
        for i in range(5):
            wrong_code = f"{(int(valid_dt_code) + i + 1) % 900000 + 100000:06d}"
            ack_bad = dt.handle_stream_frame(
                {
                    "type": "CALLBACK",
                    "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": f"bf-{i}"},
                    "data": json.dumps(
                        {
                            "msgId": f"dt-bf-{i}",
                            "conversationType": "1",
                            "senderStaffId": "attacker_staff",
                            "text": {"content": wrong_code},
                        }
                    ),
                }
            )
            self.assertFalse(json.loads(ack_bad["data"])["bound"])

        # 6th attempt by attacker with the REAL valid code MUST be rate-limited!
        ack_blocked = dt.handle_stream_frame(
            {
                "type": "CALLBACK",
                "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": "bf-6"},
                "data": json.dumps(
                    {
                        "msgId": "dt-bf-6",
                        "conversationType": "1",
                        "senderStaffId": "attacker_staff",
                        "text": {"content": valid_dt_code},
                    }
                ),
            }
        )
        blocked_data = json.loads(ack_blocked["data"])
        self.assertFalse(blocked_data["bound"])
        self.assertTrue(blocked_data.get("rate_limited"))

        # Legitimate distinct sender can still bind with the valid code
        ack_legit = dt.handle_stream_frame(
            {
                "type": "CALLBACK",
                "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": "legit-1"},
                "data": json.dumps(
                    {
                        "msgId": "dt-legit-1",
                        "conversationType": "1",
                        "senderStaffId": "legit_staff",
                        "text": {"content": valid_dt_code},
                    }
                ),
            }
        )
        self.assertTrue(json.loads(ack_legit["data"])["bound"])

    def test_qa_p1_6_p2_1_p2_3_members_headers_pixel_bomb_slots_and_email_limit(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        member = self.create_member(admin, "qa_member")

        # P1-6: /api/admin/overview includes enriched users list & UI contains member management hooks
        _, _, ov = self.req_json("GET", "/api/admin/overview", cookie=admin["cookie"])
        usernames = {u["username"]: u for u in ov["users"]}
        self.assertIn("qa_member", usernames)
        self.assertIn("bindings", usernames["qa_member"])
        self.assertIn("groups_count", usernames["qa_member"])
        self.assertIn("adminUsersList", (APP_DIR / "static" / "index.html").read_text(encoding="utf-8"))
        self.assertIn("renderUsersList", (APP_DIR / "static" / "app.js").read_text(encoding="utf-8"))

        # P2-1: /m/<token> returns Cache-Control: no-store and EXACTLY ONE X-Content-Type-Options header
        saved = self.app.media.save_message_image(admin["user"]["id"], VALID_PNG, ttl_hours=24)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", f"/m/{saved['token']}")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 200)
            raw_hdr_names = [k.lower() for k, _v in resp.getheaders()]
            self.assertEqual(raw_hdr_names.count("x-content-type-options"), 1, resp.getheaders())
            self.assertEqual(raw_hdr_names.count("x-frame-options"), 1, resp.getheaders())
            hdr_dict = {k.lower(): v for k, v in resp.getheaders()}
            self.assertEqual(hdr_dict.get("cache-control"), "no-store")
        finally:
            conn.close()

        # P2-3a: Pixel bomb rejection across PNG, GIF, JPEG, and WEBP VP8X
        bomb_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (15000).to_bytes(4, "big") + (15000).to_bytes(4, "big") + b"\x08\x02\x00\x00\x00\x00\x00\x00\x00"
        bomb_gif = b"GIF89a" + (15000).to_bytes(2, "little") + (15000).to_bytes(2, "little") + b"\x80\x00\x00;"
        bomb_jpg = b"\xff\xd8\xff\xc0\x00\x0b\x08" + (13000).to_bytes(2, "big") + (13000).to_bytes(2, "big") + b"\x01\x01\x11\x00\xff\xd9"
        bomb_webp = b"RIFF\x1e\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00\x00\x00\x00\x00" + (14999).to_bytes(3, "little") + (14999).to_bytes(3, "little")
        for label, blob in (("png", bomb_png), ("gif", bomb_gif), ("jpg", bomb_jpg), ("webp", bomb_webp)):
            with self.assertRaises(nh_media.MediaError, msg=f"Pixel bomb not blocked for {label}"):
                nh_media.detect_image_type(blob)

        # P2-3b: Multipart acquires upload_slots BEFORE reading body -> returns 503 + Retry-After when saturated
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        ctype, mbody = encode_multipart_formdata({"title": "槽位测试"}, [("images", "a.png", "image/png", VALID_PNG)])
        held = 0
        while self.app.upload_slots.acquire(blocking=False):
            held += 1
        old_uto = self.app.upload_slot_timeout
        self.app.upload_slot_timeout = 0.02
        try:
            st_503, hdrs_503, _ = self.req_json(
                "POST",
                "/api/v1/send",
                raw_body=mbody,
                headers={"Authorization": f"Bearer {sk['send_key']}", "Content-Type": ctype},
            )
            self.assertEqual(st_503, 503)
            self.assertIn("retry-after", hdrs_503)
        finally:
            self.app.upload_slot_timeout = old_uto
            for _ in range(held):
                self.app.upload_slots.release()

        # P2-3c: Email confirm failure IP rate limit (20 failures -> 429 + Retry-After)
        for _ in range(20):
            st_bad, _, _ = self.req("GET", "/bind/email/confirm?token=invalid_tok", headers={"X-Real-IP": "203.0.113.55"})
            self.assertEqual(st_bad, 400)
        st_lim, hdrs_lim, _ = self.req("GET", "/api/email/confirm?token=invalid_tok", headers={"X-Real-IP": "203.0.113.55"})
        self.assertEqual(st_lim, 429)
        self.assertIn("retry-after", hdrs_lim)


class TestQAR2FinalClosure(LiveServerTestBase):
    """Regression suite for Stage A QA Round 2 remaining 4 P1 + 4 P2 fixes."""

    def test_r2_p1_1_deploy_restore_unit_state_strict_fail_closed(self) -> None:
        script = APP_DIR / "deploy_de.sh"
        sb = Path(self.tmpdir.name).resolve() / "r2_restore_sb"
        systemd_dir = sb / "systemd"
        systemd_dir.mkdir(parents=True)
        env = os.environ.copy()
        env["NOTIFY_HUB_SYSTEMD_DIR"] = str(systemd_dir)

        # 1. Exact QA repro: systemctl returns 1 with empty stdout -> MUST fail closed (exit 1)
        p_empty = subprocess.run(
            ["/bin/bash", "-c", f"source '{script}'; systemctl() {{ return 1; }}; restore_unit_state qa.service 0 0"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_empty.returncode, 1, p_empty.stdout + p_empty.stderr)

        # 2. systemctl returns 'unknown' -> MUST fail closed (exit 1)
        p_unk = subprocess.run(
            [
                "/bin/bash",
                "-c",
                f"source '{script}'; systemctl() {{ if [[ $1 == is-enabled ]]; then echo disabled; elif [[ $1 == is-active ]]; then echo unknown; fi; }}; restore_unit_state qa.service 0 0",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_unk.returncode, 1, p_unk.stdout + p_unk.stderr)

        # 3. systemctl returns 'not-found' while unit file STILL exists -> MUST fail closed (exit 1)
        (systemd_dir / "qa.service").write_text("[Unit]\n", encoding="utf-8")
        p_nf_exists = subprocess.run(
            [
                "/bin/bash",
                "-c",
                f"source '{script}'; systemctl() {{ if [[ $1 == is-enabled || $1 == is-active ]]; then echo not-found; fi; }}; restore_unit_state qa.service 0 0",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_nf_exists.returncode, 1, p_nf_exists.stdout + p_nf_exists.stderr)

        # 4. systemctl returns 'not-found' when unit file truly does NOT exist -> returns 0
        (systemd_dir / "qa.service").unlink()
        p_nf_gone = subprocess.run(
            [
                "/bin/bash",
                "-c",
                f"source '{script}'; systemctl() {{ if [[ $1 == is-enabled || $1 == is-active ]]; then echo not-found; fi; }}; restore_unit_state qa.service 0 0",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_nf_gone.returncode, 0, p_nf_gone.stdout + p_nf_gone.stderr)

        # R2-P2-4: deploy_de.sh & notify-hub.service explicitly note keeping setup.token for LoadCredential
        self.assertIn("请勿删除 ${SETUP_TOKEN_FILE}", script.read_text(encoding="utf-8"))
        self.assertIn("LoadCredential=setup.token:/etc/notify-hub/setup.token", (APP_DIR / "notify-hub.service").read_text(encoding="utf-8"))

    def test_r2_p1_2_truncated_and_corrupt_image_headers_rejected(self) -> None:
        # All 4 complete valid fixtures still pass cleanly
        for blob in (VALID_PNG, VALID_JPEG, VALID_GIF, VALID_WEBP):
            nh_media.detect_image_type(blob)

            with self.assertRaises(nh_media.MediaError):
                nh_media.detect_image_type(blob[:len(blob) // 2])

        # Magic-only truncated headers & JPEG with malformed/truncated segment before SOF -> ALL rejected 400
        bad_blobs = {
            "png_magic_only": b"\x89PNG\r\n\x1a\n",
            "jpg_magic_only": b"\xff\xd8\xff",
            "jpg_no_sof_eoi": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xd9",
            "jpg_truncated_seg_before_sof": b"\xff\xd8\xff\xe0\x00\x50JFIF_SHORT",
            "jpg_corrupt_align_before_sof": b"\xff\xd8\xff\xe0\x00\x04\x00\x00BAD_BYTES\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00\xff\xd9",
            "gif_magic_only": b"GIF89a",
            "webp_magic_only": b"RIFF\x10\x00\x00\x00WEBP",
            "webp_truncated_vp8x": b"RIFF\x18\x00\x00\x00WEBPVP8X\x0a\x00\x00\x00",
        }
        for name, blob in bad_blobs.items():
            with self.assertRaises(nh_media.MediaError, msg=f"Truncated/corrupt image accepted: {name}") as cm:
                nh_media.detect_image_type(blob)
            self.assertEqual(cm.exception.status_code, 400)

        # End-to-end HTTP upload rejects truncated JPEG with 400 and zero downstream calls
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        self.db.upsert_user_binding(admin["user"]["id"], "wecom", "wx_trunc_test", "微信", is_default=True)
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        ctype, mbody = encode_multipart_formdata(
            {"title": "残缺图测试"},
            [("images", "trunc.jpg", "image/jpeg", bad_blobs["jpg_truncated_seg_before_sof"])],
        )
        st, _, res = self.req_json(
            "POST",
            "/api/v1/send",
            raw_body=mbody,
            headers={"Authorization": f"Bearer {sk['send_key']}", "Content-Type": ctype},
        )
        self.assertEqual(st, 400, res)
        self.assertEqual(len(self.transport.calls), 0)

    def test_r2_p1_3_idempotency_key_length_and_control_chars_rejected(self) -> None:
        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)
        self.db.upsert_user_binding(admin["user"]["id"], "wecom", "wx_idem_strict", "微信", is_default=True)
        _, _, sk = self.req_json("GET", "/api/ui/send-key", cookie=admin["cookie"])
        send_key = sk["send_key"]

        # 129-char key rejected on JSON body, HTTP header, and ServerChan GET with ZERO upstream calls
        too_long = "k" * 129
        st_j, _, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "超长键", "idempotency_key": too_long},
            headers={"Authorization": f"Bearer {send_key}"},
        )
        self.assertEqual(st_j, 400)
        st_h, _, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "超长头"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": too_long},
        )
        self.assertEqual(st_h, 400)
        st_sc, _, sc_res = self.req_json("GET", f"/{send_key}.send?title=x&idempotency_key={too_long}")
        self.assertEqual(st_sc, 400)
        self.assertEqual(sc_res["code"], 400)

        # Whitespace and control characters rejected across JSON, header, and query
        for bad_key in ("bad key", "lead ", " trail", "bad\tkey", "bad\rkey", "bad\nkey", "bad\x7fkey"):
            st_b, _, _ = self.req_json(
                "POST",
                "/api/v1/send",
                json_body={"title": "非法字符", "idempotency_key": bad_key},
                headers={"Authorization": f"Bearer {send_key}"},
            )
            self.assertEqual(st_b, 400, f"Should reject key={bad_key!r}")

        st_hdr_sp, _, _ = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "头含空格"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": "hdr bad"},
        )
        self.assertEqual(st_hdr_sp, 400)
        st_q_ctl, _, q_res = self.req_json("GET", f"/{send_key}.send?title=x&idempotency_key=bad%0Akey")
        self.assertEqual(st_q_ctl, 400)
        self.assertEqual(q_res["code"], 400)
        self.assertEqual(len(self.transport.calls), 0)

        # Exact 128-char clean key succeeds and deduplicates properly
        ok_128 = "a" * 128
        st1, _, r1 = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "合法128", "idempotency_key": ok_128},
            headers={"Authorization": f"Bearer {send_key}"},
        )
        self.assertEqual(st1, 200, r1)
        st2, _, r2 = self.req_json(
            "POST",
            "/api/v1/send",
            json_body={"title": "合法128重复"},
            headers={"Authorization": f"Bearer {send_key}", "Idempotency-Key": ok_128},
        )
        self.assertEqual(st2, 200, r2)
        self.assertTrue(r2["deduplicated"])
        self.assertEqual(r2["message_id"], r1["message_id"])

    def test_r2_p1_4_percent_encoded_paths_and_arbitrary_query_strings_redacted(self) -> None:
        admin = self.bootstrap_admin()
        buf = io.StringIO()
        with mock.patch("sys.stderr", buf):
            self.req("GET", "/m/tok%2Fsecret.1")
            self.req("DELETE", "/api/ui/media/abc%20secret.png", cookie=admin["cookie"], csrf=admin["csrf"])
            self.req("GET", "/callbacks/wecom%2Fsecret?foo=cb_secret_val")
            self.req("GET", "/?custom_secret=xyz12345&other=secret999")
        logs = buf.getvalue()
        for leak in ("tok%2Fsecret.1", "abc%20secret.png", "wecom%2Fsecret", "cb_secret_val", "custom_secret", "xyz12345", "secret999"):
            self.assertEqual(logs.count(leak), 0, f"Leak {leak!r} found in stderr:\n{logs}")
        self.assertIn("/m/[REDACTED]", logs)
        self.assertIn("/api/ui/media/[REDACTED]", logs)
        self.assertIn("/callbacks/[REDACTED]?[REDACTED]", logs)
        self.assertIn("/?[REDACTED]", logs)

    def test_r2_p2_3_logout_origin_auth_types_hash_bounds_and_dingtalk_conv_type(self) -> None:
        # 1. Non-string auth inputs return 400 (never 500)
        for bad_body in (
            {"username": 12345, "password": "AdminPass12345!"},
            {"username": "admin", "password": ["AdminPass12345!"]},
            {"username": "admin", "password": "AdminPass12345!", "setup_token": {"k": "v"}},
        ):
            st_bad, _, _ = self.req_json("POST", "/api/auth/setup", json_body=bad_body)
            self.assertEqual(st_bad, 400, bad_body)

        admin = self.bootstrap_admin()
        self.configure_all_providers(admin)

        st_l_bad, _, _ = self.req_json("POST", "/api/auth/login", json_body={"username": ["admin"], "password": "AdminPass12345!"})
        self.assertEqual(st_l_bad, 400)
        st_r_bad, _, _ = self.req_json(
            "POST", "/api/auth/register", json_body={"username": "u1", "password": "Password12345!", "invite_code": 999}
        )
        self.assertEqual(st_r_bad, 400)

        # 2. /api/auth/logout enforces strict same-origin Origin (missing & cross-origin -> 403; same-origin -> 200)
        st_lo_no_orig, _, _ = self.req_json(
            "POST", "/api/auth/logout", cookie=admin["cookie"], csrf=admin["csrf"], omit_origin=True
        )
        self.assertEqual(st_lo_no_orig, 403)
        st_lo_evil, _, _ = self.req_json(
            "POST",
            "/api/auth/logout",
            cookie=admin["cookie"],
            csrf=admin["csrf"],
            headers={"Origin": "https://evil.example.org"},
        )
        self.assertEqual(st_lo_evil, 403)
        st_lo_ok, _, _ = self.req_json("POST", "/api/auth/logout", cookie=admin["cookie"], csrf=admin["csrf"])
        self.assertEqual(st_lo_ok, 200)

        # 3. Password hash parameter upper bounds & power-of-2 guard (malformed DB hashes return False, never raise)
        salt_b64 = base64.b64encode(b"0123456789abcdef").decode("ascii")
        digest_b64 = base64.b64encode(b"0" * 32).decode("ascii")
        for bad_hash in (
            f"scrypt$300$8$1${salt_b64}${digest_b64}",        # non-power-of-2 n
            f"scrypt${1 << 22}$8$1${salt_b64}${digest_b64}",  # n > 1<<20
            f"scrypt$16384$64$1${salt_b64}${digest_b64}",     # r > 32
            f"scrypt$16384$8$32${salt_b64}${digest_b64}",     # p > 16
            f"pbkdf2_sha256$9999999${salt_b64}${digest_b64}", # iters > 5_000_000
            f"pbkdf2_sha256$10${salt_b64}${digest_b64}",      # iters < 1000
        ):
            self.assertFalse(nh_auth.verify_password("AdminPass12345!", bad_hash), bad_hash)

        # 4. DingTalk Stream conversationType strictly requires str "1" (int 1 rejected)
        st_re, hdrs_re, body_re = self.req_json("POST", "/api/auth/login", json_body={"username": "admin", "password": "AdminPass12345!"})
        self.assertEqual(st_re, 200)
        cookie_re = self._extract_cookie(hdrs_re)
        dt = self.app.dispatcher.dingtalk
        dt._stream_state.update(websockets_installed=True, status="online",
                                config_fingerprint=dt.config_fingerprint(self.db.get_provider_config("dingtalk")))
        _, _, ch = self.req_json("POST", "/api/ui/bindings/dingtalk/challenge", cookie=cookie_re, csrf=body_re["csrf_token"])
        code = ch["challenge"]["code"]
        for bad_conv in (1, True, ["1"], {"v": "1"}):
            ack = self.app.dispatcher.dingtalk.handle_stream_frame(
                {
                    "type": "CALLBACK",
                    "headers": {"topic": "/v1.0/im/bot/messages/get", "messageId": f"m_bad_{type(bad_conv).__name__}"},
                    "data": json.dumps(
                        {
                            "msgId": f"msg_bad_{type(bad_conv).__name__}",
                            "conversationType": bad_conv,
                            "senderStaffId": "staff_int_1",
                            "text": {"content": code},
                        }
                    ),
                }
            )
            self.assertIn("non_p2p", ack["data"], f"Should reject conversationType={bad_conv!r}")


if __name__ == "__main__":
    unittest.main()
