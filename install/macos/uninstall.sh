#!/bin/bash
# AI Guard - macOS 解除安裝程式
#     bash install/macos/uninstall.sh            # 移除，保留紀錄
#     bash install/macos/uninstall.sh --purge    # 連同紀錄與巡檢狀態一起刪除
set -euo pipefail

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1
[ "$(id -u)" -ne 0 ] || { echo "請不要用 sudo 執行。"; exit 1; }

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
PY=/usr/bin/python3
HELPERS="$REPO/install/common/helpers.py"
GUARD_DIR="/Library/Application Support/AIGuard"

echo "▶ 停止背景巡檢"
launchctl bootout "gui/$(id -u)/com.aiguard.guardian" >/dev/null 2>&1 || true
rm -f "$HOME/Library/LaunchAgents/com.aiguard.guardian.plist"

echo "▶ 移除系統規範與核心檔案（需要輸入一次密碼）"
sudo -v
sudo rm -f "/Library/Application Support/ClaudeCode/managed-settings.d/50-ai-guard.json"
sudo rm -f "/Library/Application Support/ClaudeCode/managed-settings.d/60-ai-guard-sandbox.json"
sudo rmdir "/Library/Application Support/ClaudeCode/managed-settings.d" 2>/dev/null || true
sudo rmdir "/Library/Application Support/ClaudeCode" 2>/dev/null || true
for f in /etc/codex/requirements.toml /etc/codex/hooks.json /etc/codex/managed_config.toml; do
  if [ -f "$f" ] && grep -q "AI Guard" "$f"; then sudo rm -f "$f"; fi
done
sudo rmdir /etc/codex 2>/dev/null || true
sudo rm -rf "$GUARD_DIR"
sudo rm -f /usr/local/bin/aiguard

echo "▶ 移除 AI 工具全域指示中的安全守則"
"$PY" "$HELPERS" agent-rules remove "$HOME/.claude/CLAUDE.md" || true
"$PY" "$HELPERS" agent-rules remove "$HOME/.codex/AGENTS.md" || true
"$PY" "$HELPERS" codex-unfix "$HOME/.codex/config.toml" || true

if [ "$PURGE" = 1 ]; then
  rm -rf "$HOME/Library/Application Support/AIGuard" "$HOME/Library/Logs/AIGuard"
  echo "  已刪除紀錄與巡檢狀態"
else
  echo "  紀錄保留在 ~/Library/Application Support/AIGuard（要一起刪除請加 --purge）"
fi
echo "✅ 已解除安裝。請重開 Claude Code 與 Codex。"
