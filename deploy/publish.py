"""Linux 端发布入口，由 publish-mac.sh 从隔离的临时目录运行。"""

import argparse
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import time

HTTP_PORT = 18899
BRIDGE_PORT = 18449
PROC = Path("/proc")


def systemd(unit, key):
    return subprocess.check_output(
        ["systemctl", "show", "-p", key, "--value", unit], text=True
    ).strip()


def listener(port):
    """仅核对 Nginx 配置中的本机端口，不从服务名或 Python 进程名猜测。"""
    if not shutil.which("ss"):
        return None
    lines = subprocess.check_output(["ss", "-Hlntp", f"sport = :{port}"], text=True)
    if not lines.strip():
        return None
    pids = set(re.findall(r"\bpid=(\d+)", lines))
    if len(pids) != 1:
        raise RuntimeError(f"无法确定端口 {port} 的唯一监听进程")
    return int(pids.pop())


def service_target(unit):
    expected = listener(HTTP_PORT) if unit == "auto" else None
    if unit == "auto":
        unit = "who-probe"
        if expected:
            groups = (PROC / str(expected) / "cgroup").read_text()
            match = re.search(r"/([\w.@:-]+\.service)(?:/|$)", groups, re.M)
            if not match:
                raise RuntimeError(f"端口 {HTTP_PORT} 未关联到 systemd 服务")
            unit = match[1]

    pid = int(systemd(unit, "MainPID") or 0)
    if not pid or (expected and pid != expected):
        raise RuntimeError(f"{unit} 没有运行，或主进程与端口 {HTTP_PORT} 不符")
    proc = PROC / str(pid)
    cwd = (proc / "cwd").resolve(strict=True)
    configured = systemd(unit, "WorkingDirectory")
    if configured and Path(configured).resolve() != cwd:
        raise RuntimeError(f"{unit} 配置的工作目录与当前进程不一致")
    args = (proc / "cmdline").read_bytes().decode(errors="replace").split("\0")
    entry = next((arg for arg in args if arg.endswith(".py")), "")
    if (Path(entry).name not in ("probe.py", "admin_runner.py")
            or (cwd / entry).resolve() != cwd / Path(entry).name
            or not all((cwd / name).is_file() for name in (entry, "probe.py", "static/app.js", "static/index.html"))):
        raise RuntimeError(f"{unit} 的入口或目录 {cwd} 与 WhoProbe 不符，停止发布")

    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False, exit_on_error=False)
    parser.add_argument("--port", type=int)
    port = parser.parse_known_args(args)[0].port
    if port is None:
        port = HTTP_PORT if expected or listener(HTTP_PORT) == pid else 8899
    if not 0 < port <= 65535 or (expected and port != HTTP_PORT):
        raise RuntimeError(f"{unit} 的 --port 与 Nginx 后端端口不符")
    bridge = port == HTTP_PORT and listener(BRIDGE_PORT) == pid
    print(f"服务：{unit}  入口：{cwd / entry}  HTTP：127.0.0.1:{port}"
          + (f"  TLS 桥：{BRIDGE_PORT}" if bridge else ""))
    return unit, cwd, port, bridge


def check_origin(unit, port, app, bridge):
    pid = int(systemd(unit, "MainPID") or 0)
    if not pid or (shutil.which("ss") and listener(port) != pid):
        raise RuntimeError(f"{unit} 的主进程未监听 HTTP 端口 {port}")
    if bridge and listener(BRIDGE_PORT) != pid:
        raise RuntimeError(f"{unit} 未恢复 TLS 桥端口 {BRIDGE_PORT}")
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


def restart(unit, port, app, bridge):
    subprocess.run(["systemctl", "restart", unit], check=True)
    for attempt in range(15):
        time.sleep(1)
        try:
            check_origin(unit, port, app, bridge)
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
    status = git("status", "--porcelain").splitlines()
    if (git("rev-parse", "--abbrev-ref", "HEAD") != "main"
            or any(line != "?? admin_runner.py" for line in status)):
        raise RuntimeError("服务器 Git 仓库必须在 main 且无本地改动（允许额外的 admin_runner.py）")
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

    return lambda: git("merge", "--ff-only", "--no-overwrite-ignore", rev), restore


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
    unit, root, port, bridge = service_target(unit)
    if (root / "admin_runner.py").exists() and Path("admin_runner.py").exists():
        raise RuntimeError("发布包包含服务器专用的 admin_runner.py，停止发布")
    lock = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    old_app = (root / "static/app.js").read_bytes()
    check_origin(unit, port, old_app, bridge)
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
            restart(unit, port, Path("static/app.js").read_bytes(), bridge)
        except BaseException:
            print("发布失败，正在恢复旧版本…", file=sys.stderr)
            restore()
            restart(unit, port, old_app, bridge)
            print("已回滚，旧版本源站验证通过", file=sys.stderr)
            raise
    print(f"源站验证通过：{rev}")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, RuntimeError, subprocess.SubprocessError, http.client.HTTPException, ValueError,
            argparse.ArgumentError) as exc:
        sys.exit(f"服务器发布失败：{exc}")
