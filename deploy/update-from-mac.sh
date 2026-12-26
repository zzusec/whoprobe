#!/usr/bin/env bash
# 在 Mac 上执行：把 origin/main 的运行文件更新到服务器（目录不是 git 克隆时使用），并启用查询 token。
#
#   ./deploy/update-from-mac.sh root@<服务器>
#
# 先检查、确认后再改；备份原代码，启动失败自动恢复，不删除服务器文件。
# 已有 token 会沿用（ROTATE=1 换新），结束时复制到剪贴板，不打印。
# 兼容 macOS bash 3.2：变量后紧跟中文时必须写成 ${VAR}。
set -euo pipefail

HOST="${1:?用法：$0 root@<服务器>}"
UNIT="${UNIT:-who-probe}"
SITE="${SITE:-https://who.llkan.com}"
ENV_FILE="${ENV_FILE:-/etc/who-probe-query.env}"
UNIT_ROOT="${UNIT_ROOT:-/etc/systemd/system}"
# 反向测距会把访客 IP 发送给 Globalping；GLOBALPING=0 关闭。
GLOBALPING="${GLOBALPING:-1}"
REPO="$(cd "$(dirname "$0")/.." && pwd)"

say() { printf '\n\033[1;32m==> %s\033[0m\n' "$*"; }
die() { printf '\033[1;31m[x] %s\033[0m\n' "$*" >&2; exit 1; }

# 远端以 root 执行标准输入里的脚本。
remote() {
  local body
  body="$(cat)"
  # shellcheck disable=SC2016
  { printf 'set -euo pipefail\nmain() {\n%s\n}\nmain </dev/null\n' "$body"; } |
    ssh -o ConnectTimeout=10 "$HOST" 'if [ "$(id -u)" = 0 ]; then exec bash -s; else exec sudo -n bash -s; fi'
}

# 服务器运行文件的 git blob 哈希，用来判断是否有人直接改过服务器代码。
server_hashes() {
  remote <<EOF
systemctl cat '$UNIT' >/dev/null 2>&1 || { echo '找不到 systemd 服务 ${UNIT}，可用 UNIT=名称 指定' >&2; exit 1; }
cd "\$(systemctl show -p WorkingDirectory --value '$UNIT')"
test -f probe.py || { echo "服务目录 \$PWD 里没有 probe.py" >&2; exit 1; }
test ! -d .git || { echo "\$PWD 是 git 克隆，请直接在服务器上 git pull" >&2; exit 1; }
echo "目录：\$PWD" >&2
python3 -B -c '
import hashlib, pathlib
for p in [*pathlib.Path(".").glob("*.py"), *pathlib.Path("static").rglob("*")]:
    if p.is_file():
        b = p.read_bytes()
        print(hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest(), p.as_posix())
'
EOF
}

read_token() {
  remote <<EOF
if [ -f '$ENV_FILE' ]; then sed -n 's/^WHOPROBE_QUERY_TOKEN=//p' '$ENV_FILE' | tail -n 1; fi
EOF
}

say "检查 $HOST"
git -C "$REPO" fetch -q origin main || die "本地仓库无法 fetch"
FILES="$(git -C "$REPO" ls-tree -r --name-only origin/main | grep -E '^([^/]+\.py|static/.+)$')"
hashes="$(server_hashes)" || die "检查未通过，未做任何修改"
changed=""
while read -r sha path; do
  printf '%s\n' "$FILES" | grep -Fxq -- "$path" || continue
  git -C "$REPO" cat-file -e "$sha" 2>/dev/null || changed="$changed $path"
done <<LIST
$hashes
LIST
[ -z "$changed" ] || die "服务器上这些文件不属于任何已提交版本，可能被直接改过，已停止：$changed"
TOKEN=""
if [ "${ROTATE:-0}" != 1 ]; then TOKEN="$(read_token)"; fi
[ -n "$TOKEN" ] || TOKEN="$(openssl rand -hex 24)"
case "$TOKEN" in *[!A-Za-z0-9._-]*) die "现有 token 含特殊字符，请用 ROTATE=1 重新生成" ;; esac
echo "将更新到："
git -C "$REPO" --no-pager log --oneline -1 origin/main

printf '\n将更新代码、启用查询 token 并重启 %s。继续？[y/N] ' "$UNIT"
read -r answer
case "$answer" in y|Y|yes) ;; *) echo '已取消，未做任何修改'; exit 0 ;; esac

say "更新"
upload="$(ssh -n "$HOST" 'mktemp /tmp/whoprobe-release.XXXXXX')"
case "$upload" in /tmp/whoprobe-release.*) ;; *) die "无法创建远端临时文件" ;; esac
# 文件名来自仓库且不含空白，按行拆成参数。
# shellcheck disable=SC2086
git -C "$REPO" archive --format=tar origin/main $FILES | ssh "$HOST" "cat > '$upload'"
remote <<EOF || die "更新失败，见上方输出"
dir="\$(systemctl show -p WorkingDirectory --value '$UNIT')"
conf='$UNIT_ROOT/$UNIT.service.d/query-token.conf'
stage="\$(mktemp -d)"
tar -xf '$upload' -C "\$stage"
(cd "\$stage" && python3 -B probe.py --self-test)
backup="\$dir.bak-\$(date +%Y%m%d-%H%M%S).tar"
umask 077
(cd "\$dir"; find . -maxdepth 1 -name '*.py' -print0 | tar -cf "\$backup" --null -T - ./static)
echo "已备份：\$backup"
old_env=''
if [ -f '$ENV_FILE' ]; then old_env="\$(cat '$ENV_FILE')"; fi
had_conf=0
if [ -f "\$conf" ]; then had_conf=1; fi
printf 'WHOPROBE_QUERY_TOKEN=%s\nWHOPROBE_GLOBALPING=%s\n' '$TOKEN' '$GLOBALPING' > '$ENV_FILE'
chmod 600 '$ENV_FILE'
umask 022
mkdir -p "\$(dirname "\$conf")"
printf '[Service]\nEnvironmentFile=%s\n' '$ENV_FILE' > "\$conf"
tar -xf '$upload' -C "\$dir" --no-same-owner --no-same-permissions
(cd "\$dir"; tar -tf '$upload' | while read -r f; do chown --reference=. "\$f"; done)
rm -rf "\$stage" '$upload'
systemctl daemon-reload
systemctl restart '$UNIT' || true
sleep 3
if ! systemctl is-active '$UNIT'; then
  echo '启动失败，恢复原代码与配置'
  tar -xf "\$backup" -C "\$dir"
  if [ "\$had_conf" = 0 ]; then rm -f "\$conf"; fi
  if [ -n "\$old_env" ]; then printf '%s\n' "\$old_env" > '$ENV_FILE'; else rm -f '$ENV_FILE'; fi
  systemctl daemon-reload
  systemctl restart '$UNIT' || true
  systemctl is-active '$UNIT' || true
  exit 1
fi
EOF

say "验证 $SITE"
status() { curl -sS --max-time 25 -o /dev/null -w '%{http_code}' "$@"; }
anon="$(status "$SITE/api/who/intel?ip=8.8.8.8")" || anon="失败"
auth="$(printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" | status -K - "$SITE/api/who/intel?ip=8.8.8.8")" || auth="失败"
self="$(status "$SITE/api/who/intel")" || self="失败"
echo "无 token 查 8.8.8.8：${anon}（应为 401）"
echo "带 token 查 8.8.8.8：${auth}（应为 200）"
echo "无 token 查自己：${self}（应为 200）"
if command -v pbcopy >/dev/null 2>&1; then
  printf '%s' "$TOKEN" | pbcopy
  echo "token 已复制到剪贴板"
else
  echo "token 保存在服务器 ${ENV_FILE}"
fi
[ "$anon/$auth/$self" = 401/200/200 ] || die "验证结果不符合预期"
say "完成"
