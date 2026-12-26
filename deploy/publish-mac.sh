#!/bin/bash
# macOS 自带 Bash 3.2 即可；也可单独下载本文件运行。
set -euo pipefail

DEFAULT_TARGET=root@100.84.185.29
target=
mode=publish
site=${SITE:-https://who.llkan.com/who/}
unit=${UNIT:-auto}
repo=${WHOPROBE_REPO:-https://github.com/zzusec/whoprobe.git}
ssh_args=(-T -o ConnectTimeout=12 -o ServerAliveInterval=15)

usage() {
  cat <<EOF
用法：bash $0 [--check] [-p 端口] [-i 私钥路径] [-J 跳板机] [用户@主机或 SSH 别名]
默认目标：$DEFAULT_TARGET；可指定其他用户或 SSH 别名。使用 ~/.ssh/config。
--check 只预检，不更新或重启服务。需要 root 登录或免密 sudo。
自动识别 18899 端口的 WhoProbe 服务；其他端口可指定 UNIT=服务名。
发布 GitHub main，保留服务配置与数据。UNIT=$unit  SITE=$site
EOF
}

die() { echo "错误：$*" >&2; exit 1; }
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --check) mode=check ;;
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
[[ "$unit" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.@-]*$ ]] || die 'UNIT 格式不正确'
for tool in git tar ssh curl; do
  command -v "$tool" >/dev/null || die "请先安装 $tool"
done

tmp=$(mktemp -d "${TMPDIR:-/tmp}/whoprobe.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
echo "从 GitHub 读取 main，目标：$target ($unit)"
git clone -q --single-branch --branch main --bare -- "$repo" "$tmp/source.git"
src() { git --git-dir="$tmp/source.git" "$@"; }
rev=$(src rev-parse refs/heads/main)
src log -1 --oneline "$rev"
src archive --format=tar -o "$tmp/release.tar" "$rev" -- ':(top,glob)*.py' static deploy/publish.py
src rev-list --objects --no-object-names "$rev" > "$tmp/known"
asset=$(src show "$rev:static/index.html" | grep -Eo 'app\.js\?v=[0-9.]+' )
[ -n "$asset" ] || die '找不到前端版本'

# 单次 SSH 连接。先在 Mac 打包完毕，传输不完整时不执行发布。
COPYFILE_DISABLE=1 tar -czf "$tmp/upload.tgz" -C "$tmp" release.tar known
remote='
set -eu
stage=$(mktemp -d /tmp/whoprobe.XXXXXXXX)
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT
cd "$stage"
tar -xzf -
tar -xf release.tar
python3 -Bu deploy/publish.py "$@"
'
# SSH 登录 shell 可能是 /bin/sh，不能依赖 Bash 的 $'...' 转义。
ssh "${ssh_args[@]}" "$target" \
  "if [ \"\$(id -u)\" = 0 ]; then exec bash -c '$remote' -- $unit $mode $rev; else exec sudo -n bash -c '$remote' -- $unit $mode $rev; fi" \
  < "$tmp/upload.tgz"
[ "$mode" = publish ] || exit 0

# 远端已验证源站。外部缓存或网络异常时不回滚已通过检查的源站。
site=${site%/}/
echo "验证公网：$site ($asset)"
for attempt in 1 2 3; do
  if curl -qfsS --max-time 12 -H 'Cache-Control: no-cache' "${site}?release=$rev" -o "$tmp/home" &&
     grep -Fq "assets/$asset\"" "$tmp/home" &&
     curl -qfsS --max-time 12 "${site}assets/$asset" -o "$tmp/app.js" &&
     src show "$rev:static/app.js" | cmp -s - "$tmp/app.js"; then
    echo "发布成功：$site  $asset  ($rev)"
    exit 0
  fi
  [ "$attempt" = 3 ] || sleep 2
done
die "源站已更新，但公网版本未验证通过。请检查 $site 的域名、反代及 CDN 缓存。"
