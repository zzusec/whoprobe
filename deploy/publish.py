"""Linux 端发布入口，由 publish-mac.sh 从隔离的临时目录运行。"""

import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import shutil
import subprocess
import sys
import tempfile
import time


def systemd(unit, key):
    return subprocess.check_output(
        ["systemctl", "show", "-p", key, "--value", unit], text=True
    ).strip()


def service_port(unit):
    pid = int(systemd(unit, "MainPID"))
    args = Path(f"/proc/{pid}/cmdline").read_bytes().decode().split("\0")
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--port", type=int, default=8899)
    return parser.parse_known_args(args)[0].port


def check_origin(unit, port, app):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", "/who/api/who/ping")
        res = conn.getresponse()
        if res.status != 200 or not json.loads(res.read()).get("ok"):
            raise RuntimeError("健康接口未通过")
        conn.request("GET", "/who/assets/app.js")
        res = conn.getresponse()
        if res.status != 200 or res.read() != app:
            raise RuntimeError("源站 app.js 与预期文件不符")
        subprocess.run(["systemctl", "is-active", "--quiet", unit], check=True)
    finally:
        conn.close()


def restart(unit, port, app):
    subprocess.run(["systemctl", "restart", unit], check=True)
    for attempt in range(15):
        time.sleep(1)
        try:
            check_origin(unit, port, app)
            return
        except (OSError, http.client.HTTPException, RuntimeError, ValueError, subprocess.CalledProcessError):
            if attempt == 14:
                raise


def git_update(root, rev, known, check):
    # 使用仓库所有者的权限，避免以 root 运行服务用户的 Git 钩子。
    owner = pwd.getpwuid((root / ".git").stat().st_uid)

    def git(*args):
        return subprocess.check_output(
            ["git", *args], cwd=root, text=True, user=owner.pw_uid, group=owner.pw_gid,
            extra_groups=[] if os.getuid() == 0 else None,
            env=dict(os.environ, HOME=owner.pw_dir, GIT_TERMINAL_PROMPT="0"),
        ).strip()

    old = git("rev-parse", "HEAD")
    if git("rev-parse", "--abbrev-ref", "HEAD") != "main" or git("status", "--porcelain"):
        raise RuntimeError("服务器 Git 仓库必须在 main 且工作区干净")
    if old not in known:
        raise RuntimeError("服务器提交不在本次 main 历史中，停止发布")
    print(f"Git 目录：{root}，回滚点：{old}")
    if check or old == rev:
        return None
    git("fetch", "--no-tags", "origin", "main")
    if git("rev-parse", "FETCH_HEAD") != rev:
        raise RuntimeError("服务器 origin/main 与发布提交不一致，请检查远端或重新运行")

    def restore():
        if git("rev-parse", "HEAD") == rev:
            git("reset", "--keep", old)

    return lambda: git("merge", "--ff-only", rev), restore


def install(source, dest):
    owner = (dest if dest.exists() else dest.parent).stat()
    with tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as tmp:
        name = Path(tmp.name)
    try:
        shutil.copyfile(source, name)
        os.chown(name, owner.st_uid, owner.st_gid)
        name.chmod(dest.stat().st_mode & 0o777 if dest.exists() else 0o644)
        os.replace(name, dest)
    finally:
        name.unlink(missing_ok=True)


def file_update(root, known, check):
    # 仅覆盖本次运行包中的文件，未知内容（含直接在服务器上做的修改）不覆盖。
    changes = []
    for rel in sorted([*Path().glob("*.py"), *Path("static").rglob("*")]):
        if not rel.is_file():
            continue
        dest = root / rel
        if dest.is_symlink() or dest.resolve() != dest:
            raise RuntimeError(f"拒绝通过符号链接发布：{dest}")
        if dest.exists():
            data = dest.read_bytes()
            if data == rel.read_bytes():
                continue
            blob = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()
            if blob not in known:
                raise RuntimeError(f"文件存在未提交的改动：{dest}")
        changes.append(rel)
    print(f"普通目录：{root}，待更新 {len(changes)} 个文件")
    if check or not changes:
        return None
    backup = Path(tempfile.mkdtemp(prefix=f"{root.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}-",
                                   dir=root.parent))
    for rel in changes:
        if (root / rel).exists():
            (backup / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root / rel, backup / rel)
    print(f"已备份将被替换的文件：{backup}")

    def apply():
        for rel in changes:
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            install(rel, root / rel)

    def restore():
        for rel in changes:
            if (backup / rel).exists():
                install(backup / rel, root / rel)
            else:
                (root / rel).unlink(missing_ok=True)

    return apply, restore


def main(unit, mode, rev):
    directory = Path(systemd(unit, "WorkingDirectory"))
    if not directory.is_absolute() or not (directory / "probe.py").is_file():
        raise RuntimeError(f"{unit} 未配置有效的 WhoProbe 工作目录")
    root = directory.resolve()
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    port = service_port(unit)
    old_app = (root / "static/app.js").read_bytes()
    check_origin(unit, port, old_app)
    subprocess.run([sys.executable, "-B", "probe.py", "--self-test"], check=True, timeout=90)
    known = {line.split(maxsplit=1)[0] for line in Path("known").read_text().splitlines()}
    check = mode == "check"
    if (root / ".git").exists():
        update = git_update(root, rev, known, check)
    else:
        update = file_update(root, known, check)
    if check:
        print("预检通过，未更新或重启服务")
        return
    if update:
        apply, restore = update
        try:
            apply()
            restart(unit, port, Path("static/app.js").read_bytes())
        except BaseException:
            print("发布失败，正在恢复旧版本…", file=sys.stderr)
            restore()
            restart(unit, port, old_app)
            print("已回滚，旧版本源站验证通过", file=sys.stderr)
            raise
    print(f"源站验证通过：{rev}")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, RuntimeError, subprocess.SubprocessError, http.client.HTTPException, ValueError) as exc:
        sys.exit(f"服务器发布失败：{exc}")
