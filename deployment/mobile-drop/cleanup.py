import fcntl
import os
import shutil
import db


def cleanup(root):
    with db.lock(root) as conn:
        active = set()
        for owner, fid in conn.execute("SELECT owner,id FROM pending").fetchall():
            folder = root / "media" / owner
            part = folder / (fid + ".part")
            # A crash may leave either the staging name or the renamed file.
            path = part if part.exists() else folder / fid
            if path.exists():
                with path.open("rb") as handle:
                    try:
                        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        active.add((owner, path.name))
                        continue
                    path.unlink()
            conn.execute("DELETE FROM pending WHERE id=?", (fid,))
        now = db.now()
        conn.execute("""UPDATE drops SET status='expired',removed=?
                        WHERE removed IS NULL AND id NOT IN (SELECT owner FROM pending) AND (expires<=? OR (status='draft' AND created<=?))""",
                     (now, now, now - 1800))
        conn.commit()
        for row in conn.execute("SELECT id FROM drops WHERE removed IS NOT NULL").fetchall():
            db.purge(root, conn, row[0])
        conn.execute("DELETE FROM drops WHERE removed<=?", (now - 30 * 86400,))
        conn.execute("DELETE FROM failures WHERE at<=?", (now - 1500,))
        referenced = set(map(tuple, conn.execute("SELECT owner,id FROM media")))
        referenced.update(active)
        for folder in (root / "media").iterdir():
            if folder.is_symlink() or not folder.is_dir():
                folder.unlink()
                continue
            for f in folder.iterdir():
                if (folder.name, f.name) not in referenced:
                    if f.is_dir() and not f.is_symlink():
                        shutil.rmtree(f)
                    else:
                        f.unlink()
            if not any(folder.iterdir()):
                folder.rmdir()


if __name__ == "__main__":
    os.umask(0o077)
    cleanup(db.ROOT)
