#!/usr/bin/env bash
# warp-core 一键安装: 只装本模块, 不改路由/iptables/DNS, 不碰其他项目
# 用法一(一条命令): curl -fsSL https://raw.githubusercontent.com/mi1314cat/warp-core/main/install.sh | bash
# 用法二: 在解压/克隆目录里 bash install.sh
# 可选环境变量: WARP_CORE_HOME(安装目录, 默认 /root/catmi/warp-core)
#               WARP_CORE_LINK_DIR(命令链接目录, 默认 /usr/local/bin)
#               WARP_CORE_RAW_BASE(远程拉取基址, 默认 GitHub raw main)
set -euo pipefail
DEST="${WARP_CORE_HOME:-/root/catmi/warp-core}"
LINK_DIR="${WARP_CORE_LINK_DIR:-/usr/local/bin}"
RAW_BASE="${WARP_CORE_RAW_BASE:-https://raw.githubusercontent.com/mi1314cat/warp-core/main}"
SRC=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
TMP_SRC=""
cleanup_tmp() { if [ -n "$TMP_SRC" ]; then rm -rf "$TMP_SRC"; fi; return 0; }
trap cleanup_tmp EXIT
if [ -z "$SRC" ] || [ ! -f "$SRC/bin/warp-core" ]; then
  # 管道/远程模式: 从 raw 基址拉取完整项目文件到临时目录再装
  if ! command -v curl >/dev/null 2>&1; then
    echo "错误: 远程安装需要 curl, 请先安装 curl 或下载解压完整项目后运行 bash install.sh" >&2
    exit 2
  fi
  TMP_SRC="$(mktemp -d)"
  mkdir -p "$TMP_SRC/bin"
  for f in bin/warp-core uninstall.sh VERSION; do
    if ! curl -fsSL "$RAW_BASE/$f" -o "$TMP_SRC/$f" || [ ! -s "$TMP_SRC/$f" ]; then
      echo "错误: 远程拉取失败 $RAW_BASE/$f, 未安装, 未留半成品" >&2
      exit 2
    fi
  done
  if ! head -1 "$TMP_SRC/bin/warp-core" | grep -q 'python'; then
    echo "错误: 拉取到的 bin/warp-core 不是预期脚本(可能拉到网页/错误页), 未安装" >&2
    exit 2
  fi
  SRC="$TMP_SRC"
  echo "远程拉取: $RAW_BASE"
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "错误: 需要 python3, 请先安装 python3 再重跑" >&2
  exit 2
fi
mkdir -p "$DEST/bin" "$DEST/state" "$DEST/runtime"
chmod 700 "$DEST/state"
install -m 755 "$SRC/bin/warp-core" "$DEST/bin/warp-core"
if [ -f "$SRC/VERSION" ]; then
  install -m 644 "$SRC/VERSION" "$DEST/VERSION"
fi
if [ -f "$SRC/uninstall.sh" ]; then
  install -m 755 "$SRC/uninstall.sh" "$DEST/uninstall.sh"
fi
printf '%s\n' "$DEST" > "$DEST/.warp-core-install"
chmod 600 "$DEST/.warp-core-install"
LINK="$LINK_DIR/warp-core"
if [ -e "$LINK" ] || [ -L "$LINK" ]; then
  if [ "$(readlink "$LINK" 2>/dev/null || true)" = "$DEST/bin/warp-core" ]; then
    ln -sf "$DEST/bin/warp-core" "$LINK"
    echo "命令链接: $LINK"
  else
    echo "警告: $LINK 已存在且不指向本安装, 未覆盖; 请用完整路径调用 $DEST/bin/warp-core" >&2
  fi
elif [ -w "$LINK_DIR" ]; then
  ln -s "$DEST/bin/warp-core" "$LINK"
  echo "命令链接: $LINK"
else
  echo "警告: $LINK_DIR 不可写, 未创建命令链接; 请用完整路径调用 $DEST/bin/warp-core" >&2
fi
command -v curl >/dev/null 2>&1 || \
  echo "警告: 未找到 curl, health/watchdog 探活需要它" >&2
command -v sing-box >/dev/null 2>&1 || \
  echo "警告: 未找到 sing-box, health/egress-ip 需要它(或设 WARP_CORE_SINGBOX_BIN); 注册与生成片段不受影响" >&2
echo "warp-core 已安装: $DEST/bin/warp-core"
if [ "$DEST" != "/root/catmi/warp-core" ]; then
  echo "自定义目录: 每次调用前先 export WARP_CORE_HOME=\"$DEST\""
  echo "否则 warp-core 会去默认目录 /root/catmi/warp-core 找凭据"
fi
echo "调用: warp-core capabilities --json / warp-core register / warp-core menu"
echo "卸载: bash \"$DEST/uninstall.sh\"(保留凭据) / 加 --purge 全删"
WARP_CORE_HOME="$DEST" "$DEST/bin/warp-core" status || true
