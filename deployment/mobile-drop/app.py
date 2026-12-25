import errno
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit
import uuid

import auth
import db
from db import Error
import media

BASE = "https://" + os.getenv("MOBILE_DROP_DOMAIN", "drop.example.com")
if not re.fullmatch(r"https://(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", BASE):
    raise ValueError("取件站域名无效")
STATIC = Path(__file__).with_name("static")
UUID = r"[a-f0-9-]{36}"
TOKEN = r"[A-Za-z0-9_-]{43}"


def create(root, conn, body, server):
    ttl = body.get("ttlDays", 7)
    kind = body.get("kind")
    if type(ttl) is not int or not 1 <= ttl <= 30 or kind not in ("images", "video"):
        raise Error(400)
    fields = [body.get("title"), body.get("body"), body.get("platform", "xhs"), body.get("slug", "")]
    for field, limit in zip(fields, (256, 100000, 32, 256)):
        if not isinstance(field, str) or len(field) > limit or b"\0" in field.encode():
            raise Error(400)
    if not all(f.strip() for f in fields[:3]):
        raise Error(400)
    db.space(root, conn)
    key = str(uuid.uuid4())
    token = secrets.token_urlsafe(32)
    url = BASE + "/p/" + token
    now = db.now()
    expires = now + 86400 * ttl
    for index, field in enumerate(("title", "body", "platform", "slug")):
        fields[index] = media.seal(server.cipher, fields[index].encode(), f"{key}/{field}")
    conn.execute("INSERT INTO drops VALUES (?,?,?,?,?,?,?,?,?,'draft',NULL)",
                 (key, auth.digest(token), *fields, kind, now, expires))
    # Temporary compatibility for bodyless finalize in the same process.
    # Our CLI echoes the capability even across a service restart.
    server.inflight = {k:v for k,v in server.inflight.items() if v[0] > now}
    server.inflight[key] = (now + 1800, token)
    return dict(id=key, shareToken=token, url=url, expiresAt=expires)


def finalize(root, conn, key, token, cipher):
    row = db.draft(conn, key)
    items = db.files(conn, key)
    if not token or db.busy(conn, key):
        raise Error(409)
    url = BASE + "/p/" + token
    if (auth.digest(token) != row["share_token_hash"] or not any(i["role"] == "item" for i in items)
            or not all((root / "media" / key / i["id"]).is_file() for i in items)):
        raise Error(400)
    conn.execute("UPDATE drops SET status='ready' WHERE id=?", (key,))
    return dict(ok=True, id=key, slug=field_text(row, "slug", cipher), url=url, expiresAt=row["expires"],
                mediaCount=len(items), totalBytes=sum(i["size"] for i in items))


def field_text(row, field, cipher):
    return media.unseal(cipher, row[field], f"{row['id']}/{field}").decode()


def summary(row, cipher):
    return dict(id=row["id"], title=field_text(row, "title", cipher), kind=row["kind"],
                platform=field_text(row, "platform", cipher), createdAt=row["created"],
                expiresAt=row["expires"], archived=row["status"] == "archived")


class Handler(BaseHTTPRequestHandler):
    server_version = "MobileDrop"
    sys_version = ""
    timeout = 60

    def log_message(self, *args):
        pass

    def headers_for(self, code, mime, length, extra=None, binary=False):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "private, max-age=3600" if binary else "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'" if binary else
                         "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; img-src 'self' blob:; media-src 'self' blob:")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.started = True

    def respond(self, code, data, mime="application/json", extra=None):
        if not isinstance(data, bytes):
            data = json.dumps(data, separators=(",", ":")).encode()
        self.headers_for(code, mime, len(data), extra)
        if self.command != "HEAD":
            self.wfile.write(data)

    def send_error(self, code, *args):
        if code == 404 and self.command in ("GET", "HEAD") and "/meta" not in self.path and "/media/" not in self.path:
            return self.page("missing", code)
        self.respond(code, {"ok": False}, extra={"Retry-After": "900"} if code == 429 else None)

    def page(self, name, code=200):
        template = (STATIC / "index.html").read_bytes()
        self.respond(code, template.replace(b"PAGE_NAME", name.encode()), "text/html; charset=utf-8")

    def length(self):
        values = self.headers.get_all("Content-Length", [])
        if len(values) != 1 or not re.fullmatch(r"[0-9]{1,16}", values[0]) or "Transfer-Encoding" in self.headers:
            raise Error(400)
        return int(values[0])

    def body(self):
        n = self.length()
        if n > 2 * db.MB:
            raise Error(413)
        if self.headers.get_content_type() != "application/json":
            raise Error(400)
        data = self.rfile.read(n)
        obj = json.loads(data)
        if len(data) != n or not isinstance(obj, dict):
            raise Error(400)
        return obj

    def serve_file(self, row, item):
        size = item["size"]
        path = self.server.root / "media" / row["id"] / item["id"]
        with path.open("rb") as f:
            header = self.headers.get("Range")
            try:
                start, end = media.interval(header, size)
            except Error:
                return self.respond(416, {}, extra={"Content-Range": f"bytes */{size}"})
            remaining = end - start + 1
            extra = {"Accept-Ranges": "bytes"}
            if header:
                extra["Content-Range"] = f"bytes {start}-{end}/{size}"
            self.headers_for(206 if header else 200, item["mime"], remaining, extra, True)
            if self.command == "HEAD":
                return
            for block in media.blocks(f, self.server.cipher, item["id"], size, start, end):
                self.wfile.write(block)

    def begin_stream(self):
        # This HTTP/1.0 handler does not automatically acknowledge Expect.
        if self.headers.get("Expect", "").lower() == "100-continue":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")

    def api(self, path, query, method):
        bearer = auth.bearer(self.headers, self.server.config)
        if not bearer:
            raise Error(401)
        root = self.server.root
        if path == "/api/v1/drops" and method == "POST":
            data = self.body()
            with db.lock(root) as conn:
                return create(root, conn, data, self.server)
        match = re.fullmatch(r"/api/v1/drops/(" + UUID + r")(/media|/finalize)?", path)
        if not match:
            raise Error(404)
        key, action = match.groups()
        if method == "POST" and action == "/media":
            if len(self.headers.get_all("Content-Type", [])) != 1:
                raise Error(400)
            if not self.server.transfers.acquire(blocking=False):
                raise Error(503)
            try:
                return media.upload(root, key, query, self.rfile, self.length(),
                                    self.headers.get_content_type(), self.server.cipher, self.begin_stream)
            finally:
                self.server.transfers.release()
        with db.lock(root) as conn:
            if method == "DELETE" and not action:
                if not conn.execute("SELECT id FROM drops WHERE id=? AND removed IS NULL", (key,)).fetchone():
                    raise Error(404)
                db.remove(root, conn, key)
                self.server.inflight.pop(key, None)
                return {"ok": True}
            if method == "POST" and action == "/finalize":
                token = self.headers.get("X-Share-Token", self.server.inflight.get(key, (0, None))[1])
                result = finalize(root, conn, key, token, self.server.cipher)
                conn.commit()
                self.server.inflight.pop(key, None)
                return result
        raise Error(404)

    def dispatch(self):
        req = urlsplit(self.path)
        path, method = req.path, self.command
        read = method in ("GET", "HEAD")
        root, config = self.server.root, self.server.config
        if path.startswith("/api/v1/"):
            return self.respond(200, self.api(path, req.query, method))
        if not read and (self.headers.get_all("Origin", [self.server.origin]) != [self.server.origin] or
                         self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none")):
            raise Error(403)
        if read and path == "/api/health":
            return self.respond(200, {"ok": True})
        if read and path == "/robots.txt":
            return self.respond(200, b"User-agent: *\nDisallow: /\n", "text/plain")
        assets = {"/static/app.js": "text/javascript", "/static/style.css": "text/css"}
        if read and path in assets:
            return self.respond(200, (STATIC / path[8:]).read_bytes(), assets[path] + "; charset=utf-8")
        if path == "/api/ui/login" and method == "POST":
            code = self.body().get("passcode")
            if not isinstance(code, str) or len(code) > 256:
                raise Error(400)
            ip = self.headers.get("X-Real-IP", self.client_address[0])
            with db.connect(root) as conn:
                result = auth.login(conn, config, ip, code)
            if result != 200:
                raise Error(result)
            return self.respond(200, {"ok": True}, extra={"Set-Cookie": auth.cookie(config)})
        private = path.startswith("/api/ui/") or path == "/"
        if private and not auth.valid(self.headers, config):
            if read and (path == "/" or re.fullmatch(r"/api/ui/drops/[^/]+/?", path)):
                return self.page("login", 401)
            raise Error(401)
        if path == "/api/ui/logout" and method == "POST":
            return self.respond(200, {"ok": True}, extra={"Set-Cookie": auth.cookie(config, True)})
        if read and path == "/":
            return self.page("list")
        if read and path == "/api/ui/drops":
            with db.connect(root) as conn:
                rows = conn.execute("SELECT d.*, (SELECT count(*) FROM media WHERE owner=d.id AND role='item') AS n, "
                                    "(SELECT sum(size) FROM media WHERE owner=d.id AND role='item') AS bytes "
                                    "FROM drops d WHERE " + db.LIVE + " ORDER BY status DESC, created DESC", (db.now(),))
                return self.respond(200, dict(drops=[dict(summary(r, self.server.cipher), count=r["n"], itemBytes=r["bytes"]) for r in rows],
                                              used=db.used(conn), limit=db.LIMIT))
        prefix = r"/api/ui/drops/(" + UUID if private else r"/p/(" + TOKEN
        match = re.fullmatch(prefix + r")(/meta|/media/" + UUID + r"|/archive|/unarchive)?", path)
        if not match:
            raise Error(404)
        key, action = match.groups()
        with (db.connect(root) if read else db.lock(root)) as conn:
            column, value = ("id", key) if private else ("share_token_hash", auth.digest(key))
            row = conn.execute(f"SELECT * FROM drops WHERE {column}=? AND " + db.LIVE, (value, db.now())).fetchone()
            if not row:
                raise Error(404)
            if read:
                if not action:
                    return self.page("pickup")
                items = db.files(conn, row["id"])
                if action == "/meta":
                    return self.respond(200, dict(summary(row, self.server.cipher), body=field_text(row, "body", self.server.cipher), media=items))
                for item in items:
                    if action == "/media/" + item["id"]:
                        return self.serve_file(row, item)
            elif method == "POST" and action in ("/archive", "/unarchive"):
                status = "archived" if action == "/archive" else "ready"
                conn.execute("UPDATE drops SET status=? WHERE id=?", (status, row["id"]))
                conn.commit()
                return self.respond(200, {"ok": True})
            elif private and method == "DELETE" and not action:
                db.remove(root, conn, row["id"])
                return self.respond(200, {"ok": True})
        raise Error(404)

    def handle_request(self):
        self.started = False
        try:
            return self.dispatch()
        except Error as exc:
            status = exc.status
        except (ValueError, RecursionError):
            status = 400
        except FileNotFoundError:
            status = 404
        except OSError as exc:
            status = 507 if exc.errno in (errno.ENOSPC, errno.EDQUOT) else 500
        except Exception:
            status = 500
        if not self.started:
            self.send_error(status)

    do_GET = do_HEAD = do_POST = do_DELETE = handle_request


class Server(ThreadingHTTPServer):
    def __init__(self, root, config, port=18086, origin=None):
        self.root, self.config = root, config
        self.cipher = media.AESGCM(bytes.fromhex(config["storage_key"]))
        self.inflight = {}
        self.origin = origin or os.environ.get("MOBILE_DROP_ORIGIN", BASE)
        if self.origin != BASE and not re.fullmatch(r"http://(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?", self.origin):
            raise ValueError("请指定取件站或本机回环地址")
        db.init(root)
        self.slots = threading.BoundedSemaphore(16)
        self.transfers = threading.BoundedSemaphore(12)
        super().__init__(("127.0.0.1", port), Handler)

    def process_request(self, request, client_address):
        self.slots.acquire()
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # Never emit tracebacks, headers, paths or peer addresses.
        pass


if __name__ == "__main__":
    os.umask(0o077)
    with Server(db.ROOT, auth.credentials()) as server:
        server.serve_forever()
