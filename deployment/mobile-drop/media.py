import fcntl
import hashlib
import os
import re
import shutil
import uuid
from urllib.parse import parse_qs

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import db
from db import MB, Error

CHUNK = 64 * 1024
MIMES = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
         "webp": "image/webp", "mov": "video/quicktime", "mp4": "video/mp4"}


def matches(mime, head):
    if mime == "image/png":
        return head.startswith(b"\x89PNG\r\n\x1a\n")
    if mime == "image/jpeg":
        return head.startswith(b"\xff\xd8\xff")
    if mime == "image/webp":
        return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if head[4:8] != b"ftyp" or int.from_bytes(head[:4], "big") < 12:
        return False
    brand = head[8:12]
    if mime == "video/quicktime":
        return brand == b"qt  "
    return brand in (b"isom", b"iso2", b"iso4", b"iso5", b"iso6", b"mp41", b"mp42",
                     b"avc1", b"M4V ", b"MSNV", b"dash")


def reserve(root, conn, key, query, size, content_type, fid):
    row = db.draft(conn, key)
    args = parse_qs(query, strict_parsing=True, keep_blank_values=True, max_num_fields=3)
    if args.get("role") == ["cover"]:
        args.setdefault("order", ["0"])
    if any(len(values) != 1 for values in args.values()) or set(args) != {"role", "order", "filename"}:
        raise Error(400)
    role, order, name = (args[k][0] for k in ("role", "order", "filename"))
    if (role not in ("item", "cover") or not re.fullmatch(r"[0-9]{1,4}", order)
            or not re.fullmatch(r"[^/\\\x00-\x1f]{1,240}\.[a-zA-Z0-9]+", name) or ".." in name):
        raise Error(400)
    mime = MIMES.get(name.rsplit(".", 1)[1].lower())
    video = row["kind"] == "video"
    movie = video and role == "item"
    if (not mime or content_type not in ("application/octet-stream", mime)
            or movie != mime.startswith("video/") or (role == "cover" and not video)):
        raise Error(400)
    existing = db.files(conn, key)
    existing.extend(conn.execute("SELECT role, seq, size FROM pending WHERE owner=?", (key,)))
    if (size > (180 if movie else 20) * MB or size + sum(f["size"] for f in existing) > 180 * MB
            or sum(f["role"] == role for f in existing) >= (1 if video else 18)):
        raise Error(413)
    if size <= 0 or any(f["role"] == role and f["seq"] == int(order) for f in existing):
        raise Error(400)
    db.space(root, conn, size)
    folder = root / "media" / key
    folder.mkdir(mode=0o700, exist_ok=True)
    conn.execute("INSERT INTO pending VALUES (?,?,?,?,?)", (fid, key, role, int(order), size))
    return mime


# Every block stores its own nonce and tag, so byte ranges need no full-file buffer.
OVERHEAD = 12 + 16


def seal(cipher, data, label):
    nonce = os.urandom(12)
    return nonce + cipher.encrypt(nonce, data, label.encode())


def unseal(cipher, data, label):
    return cipher.decrypt(data[:12], data[12:], label.encode())


def blocks(file, cipher, fid, size, start, end):
    first = start // CHUNK
    file.seek(first * (CHUNK + OVERHEAD))
    for index in range(first, end // CHUNK + 1):
        offset = index * CHUNK
        length = min(CHUNK, size - offset)
        data = file.read(length + OVERHEAD)
        if len(data) != length + OVERHEAD:
            raise Error(500)
        clear = unseal(cipher, data, f"{fid}/{size}/{index}")
        yield clear[max(0, start - offset):end + 1 - offset]


def upload(root, key, query, stream, size, content_type, cipher, begin=None):
    fid = str(uuid.uuid4())
    folder = root / "media" / key
    temp, target = folder / (fid + ".part"), folder / fid
    sha = hashlib.sha256()
    remaining = size
    # Keep the file lock until registration. A crashed writer releases it
    # automatically, allowing a separate cleanup process to reclaim the slot.
    with db.lock(root) as conn:
        mime = reserve(root, conn, key, query, size, content_type, fid)
        conn.commit()
        dest = None
        try:
            dest = temp.open("xb")
            fcntl.flock(dest, fcntl.LOCK_EX)
        except BaseException:
            if dest is not None:
                dest.close()
            temp.unlink(missing_ok=True)
            conn.execute("DELETE FROM pending WHERE id=?", (fid,))
            conn.commit()
            raise
    with dest:
        try:
            if begin:
                begin()
            while remaining:
                block = stream.read(min(remaining, CHUNK))
                if len(block) != min(remaining, CHUNK) or (remaining == size and not matches(mime, block)):
                    raise Error(400)
                if shutil.disk_usage(root).free < db.RESERVE + len(block):
                    raise Error(507)
                sha.update(block)
                dest.write(seal(cipher, block, f"{fid}/{size}/{(size-remaining)//CHUNK}"))
                remaining -= len(block)
            dest.flush()
            os.fsync(dest.fileno())
            with db.lock(root) as conn:
                db.draft(conn, key)
                temp.replace(target)
                conn.execute("INSERT INTO media SELECT id,owner,role,seq,?,size,? FROM pending WHERE id=?",
                             (mime, sha.hexdigest(), fid))
                conn.execute("DELETE FROM pending WHERE id=?", (fid,))
                conn.commit()
        except BaseException:
            with db.lock(root) as conn:
                if conn.execute("SELECT 1 FROM pending WHERE id=?", (fid,)).fetchone():
                    temp.unlink(missing_ok=True)
                    target.unlink(missing_ok=True)
                    conn.execute("DELETE FROM pending WHERE id=?", (fid,))
            raise
    return {"id": fid, "sha256": sha.hexdigest()}


def interval(header, size):
    if header is None:
        return 0, size - 1
    match = re.fullmatch(r"bytes=([0-9]{0,16})-([0-9]{0,16})", header)
    if not match or not any(match.groups()):
        raise Error(416)
    first, last = match.groups()
    start = int(first) if first else max(0, size - int(last))
    end = min(size - 1, int(last)) if first and last else size - 1
    if start > end:
        raise Error(416)
    return start, end
