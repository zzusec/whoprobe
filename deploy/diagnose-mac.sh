#!/bin/bash
# Read-only remote diagnostics for macOS Bash 3.2.
set -euo pipefail

DEFAULT_TARGET=root@100.84.185.29
target=
ssh_args=(-T -o ConnectTimeout=12 -o ServerAliveInterval=15)

usage() {
  cat <<EOF
用法：bash $0 [-p 端口] [-i 私钥路径] [-J 跳板机] [用户@主机或 SSH 别名]
默认目标：$DEFAULT_TARGET。只读检查 systemd 服务和常见代码目录。
EOF
}

die() { echo "错误：$*" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -p|-i|-J)
      [ "$#" -ge 2 ] || die "$1 缺少参数"
      ssh_args+=("$1" "$2")
      shift ;;
    -*) die "未知选项：$1" ;;
    *) [ -z "$target" ] || die "只能指定一台服务器"; target=$1 ;;
  esac
  shift
done
target=${target:-$DEFAULT_TARGET}

command -v ssh >/dev/null || die "找不到 ssh"
remote='
set -u
show_process_paths() {
  local process_pid="$1"
  printf "cwd="
  readlink -f "/proc/$process_pid/cwd" 2>/dev/null || true
  printf "exe="
  readlink -f "/proc/$process_pid/exe" 2>/dev/null || true
  python3 - "$process_pid" <<PY
import os
import sys
pid = sys.argv[1]
cwd = os.path.realpath("/proc/" + pid + "/cwd")
try:
    argv = open("/proc/" + pid + "/cmdline", "rb").read().split(b"\0")
except OSError:
    argv = []
paths = []
modules = []
for index, raw in enumerate(argv):
    arg = raw.decode("utf-8", "replace")
    if arg in ("-m",) and index + 1 < len(argv):
        modules.append(argv[index + 1].decode("utf-8", "replace"))
    if not arg.endswith((".py", ".sh", ".js", ".mjs", ".cjs")):
        continue
    path = arg if os.path.isabs(arg) else os.path.join(cwd, arg)
    if os.path.isfile(path):
        path = os.path.realpath(path)
        if path not in paths:
            paths.append(path)
for path in paths:
    print("script=" + path)
for module in modules:
    print("module=" + module)
if not paths and not modules:
    print("script=not found in process arguments")
PY
}
echo "=== 匹配的 systemd 服务 ==="
units=$(systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk "tolower(\$1) ~ /(who|probe)/ && tolower(\$1) !~ /^modprobe/ {print \$1}")
if [ -z "$units" ]; then
  echo "未找到名称含 who 或 probe 的服务"
else
  printf "%s\n" "$units"
  while IFS= read -r unit; do
    [ -n "$unit" ] || continue
    echo "=== $unit 属性 ==="
    systemctl show "$unit" -p LoadState -p ActiveState -p SubState -p FragmentPath -p WorkingDirectory -p MainPID --no-pager 2>&1 || true
    pid=$(systemctl show "$unit" -p MainPID --value 2>/dev/null || true)
    case "$pid" in
      ""|0|*[!0-9]*) ;;
      *)
        echo "=== $unit 进程路径 ==="
        show_process_paths "$pid"
        ;;
    esac
  done <<EOF
$units
EOF
fi
echo "=== 常见目录中的 probe.py ==="
for base in /opt /srv /var/www /var/lib /root /home /usr/local; do
  if [ -d "$base" ]; then
    find "$base" -maxdepth 5 -type f -name probe.py -print 2>/dev/null
  fi
done
echo "=== Docker 容器（名称 / 镜像 / 状态 / 端口）==="
if command -v docker >/dev/null 2>&1; then
  docker ps -a --format "{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}" 2>&1 || true
else
  echo "未安装 Docker"
fi
echo "=== Podman 容器（名称 / 镜像 / 状态 / 端口）==="
if command -v podman >/dev/null 2>&1; then
  podman ps -a --format "{{.Names}} | {{.Image}} | {{.Status}} | {{.Ports}}" 2>&1 || true
else
  echo "未安装 Podman"
fi
echo "=== TCP 监听端口 ==="
if command -v ss >/dev/null 2>&1; then
  ss_output=$(ss -lntp 2>&1 || true)
  printf "%s\n" "$ss_output"
  listener_pids=$(printf "%s\n" "$ss_output" | sed -n "s/.*pid=\([0-9][0-9]*\).*/\1/p" | sort -un)
  for listener_pid in $listener_pids; do
    line=$(printf "%s\n" "$ss_output" | grep -m1 "pid=$listener_pid," || true)
    endpoint=$(printf "%s\n" "$line" | awk "{print \$4}")
    echo "=== 监听进程 $endpoint PID $listener_pid ==="
    show_process_paths "$listener_pid"
  done
else
  echo "未找到 ss"
fi
echo "=== Nginx 中 who.llkan.com 的路由 ==="
if command -v nginx >/dev/null 2>&1; then
  routes=$(nginx -T 2>/dev/null | grep -E -B 3 -A 120 "server_name[[:space:]].*who[.]llkan[.]com" | grep -E "configuration file|listen[[:space:]]|server_name[[:space:]]|location[[:space:]]|proxy_pass[[:space:]]|root[[:space:]]|alias[[:space:]]|include[[:space:]]" || true)
  if [ -n "$routes" ]; then
    printf "%s\n" "$routes"
  else
    echo "未找到 who.llkan.com 的 server_name 配置"
  fi
else
  echo "未安装 Nginx"
fi
'
printf -v remote_q '%q' "$remote"

echo "只读检查服务器：$target"
ssh "${ssh_args[@]}" "$target" \
  "if [ \"\$(id -u)\" = 0 ]; then exec bash -c $remote_q; else exec sudo -n bash -c $remote_q; fi"
