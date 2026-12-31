#!/usr/bin/env bash
# warp-core 卸载: 默认删程序与运行时、保留 state 凭据; --purge 全删安装目录
# 只删本安装的隔离物: 命令链接仅当它指向本安装时才删
set -euo pipefail
DEST="${WARP_CORE_HOME:-/root/catmi/warp-core}"
LINK_DIR="${WARP_CORE_LINK_DIR:-/usr/local/bin}"
PURGE=0; FORCE=0
for a in "$@"; do
  case "$a" in
    --purge) PURGE=1 ;;
    --force) FORCE=1 ;;
    *) echo "未知参数: $a(可用 --purge --force)" >&2; exit 2 ;;
  esac
done
case "$DEST" in
  ""|/|/root|/usr|/usr/local|/etc|/var|/home|/tmp)
    echo "拒绝: WARP_CORE_HOME=$DEST 太危险, 不卸载" >&2; exit 2 ;;
esac
if [ ! -d "$DEST" ]; then
  echo "未安装(目录不存在): $DEST"; exit 0
fi
if [ ! -f "$DEST/.warp-core-install" ] && [ "$FORCE" != 1 ]; then
  echo "拒绝: $DEST 没有 .warp-core-install 标记, 不像 warp-core 安装目录" >&2
  echo "确认无误后加 --force 重跑" >&2
  exit 2
fi
LINK="$LINK_DIR/warp-core"
if [ "$(readlink "$LINK" 2>/dev/null || true)" = "$DEST/bin/warp-core" ]; then
  rm -f "$LINK"
  echo "已删命令链接: $LINK"
fi
if [ "$PURGE" = 1 ]; then
  rm -rf "$DEST"
  echo "已全删(含凭据): $DEST"
else
  rm -rf "$DEST/bin" "$DEST/runtime"
  echo "已删程序与运行时, 凭据保留在 $DEST/state"
  echo "全删含凭据: bash \"$DEST/uninstall.sh\" --purge"
fi
