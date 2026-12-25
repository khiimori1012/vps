"""Rehearse recovery in a disposable, offline container with read-only inputs."""
import argparse
import os
from pathlib import Path
import subprocess

from deployment.de import de_backup


def command(folder, identity, image, *, notify=False, drop=False):
    if not folder.is_dir() or folder.is_symlink():
        raise ValueError("需要独立的备份目录")
    de_backup.private_dir(folder)
    if {p.name for p in folder.iterdir()} != {de_backup.CIPHERTEXT, de_backup.SUMS}:
        raise ValueError("只能挂载独立的密文和校验清单")
    if any(p.is_symlink() or not p.is_file() for p in folder.iterdir()):
        raise ValueError("备份成员必须是普通文件")
    with de_backup.open_identity(identity):
        pass
    if any("," in str(p.resolve()) for p in (folder, identity)) or not image or image.startswith("-"):
        raise ValueError("挂载路径或镜像名无效")
    args = ["docker", "run", "--rm", "--network", "none", "--pull", "never",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}", "--pids-limit=64",
            "--memory=1g", "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,mode=1777,size=768m",
            "--mount", f"type=bind,src={folder.resolve()},dst=/archive,readonly",
            "--mount", f"type=bind,src={identity.resolve()},dst=/identity,readonly",
            "--env", "BACKUP_SITES", "--env", "NOTIFY_HUB_DOMAIN",
            "--entrypoint", "python3", image, "-B", "-m", "deployment.de.de_backup",
            "--verify", "/archive", "--identity", "/identity", "--restore-to", "/tmp/restored"]
    if notify:
        args.append("--require-notify-hub")
    if drop:
        args.append("--require-mobile-drop")
    return args


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--image", default="vps-restore:1")
    parser.add_argument("--require-notify-hub", action="store_true")
    parser.add_argument("--require-mobile-drop", action="store_true")
    args = parser.parse_args()
    subprocess.run(command(args.archive, args.identity, args.image, notify=args.require_notify_hub,
                           drop=args.require_mobile_drop), check=True)


if __name__ == "__main__":
    main()
