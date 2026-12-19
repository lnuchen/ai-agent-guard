#!/bin/bash
# AI Guard - macOS 安裝程式
#
# 用一般身分執行（不要加 sudo），需要系統管理員權限的步驟會自己問一次密碼：
#     bash install/macos/install.sh
#
# 選項：
#   --no-claude                不安裝 Claude Code 控制檔
#   --no-codex                 不安裝 Codex 控制檔
#   --no-guardian              不安裝背景巡檢
#   --no-agent-rules           不在 ~/.claude/CLAUDE.md、~/.codex/AGENTS.md 加入安全守則
#   --with-codex-deny-profile  （選用）安裝 Codex「禁讀憑證」權限設定檔
#   --fix-codex-config         自動註解 ~/.codex/config.toml 裡與系統規範衝突的設定（會先備份）
#   --dry-run                  只列出會做的事，不實際變更
set -euo pipefail

INSTALL_CLAUDE=1; INSTALL_CODEX=1; INSTALL_GUARDIAN=1; INSTALL_RULES=1
DENY_PROFILE=0; CLAUDE_SANDBOX=0; FIX_CODEX=0; DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --no-claude) INSTALL_CLAUDE=0 ;;
    --no-codex) INSTALL_CODEX=0 ;;
    --no-guardian) INSTALL_GUARDIAN=0 ;;
    --no-agent-rules) INSTALL_RULES=0 ;;
    --with-codex-deny-profile) DENY_PROFILE=1 ;;
    --with-claude-sandbox) CLAUDE_SANDBOX=1 ;;
    --fix-codex-config) FIX_CODEX=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "不認得的選項：$arg（用 --help 查看）"; exit 2 ;;
  esac
done

say()  { printf '%s\n' "$*"; }
step() { printf '\n▶ %s\n' "$*"; }
die()  { printf '\n✖ %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY_RUN" = 1 ]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

[ "$(uname -s)" = "Darwin" ] || die "這是 macOS 安裝程式。Windows 請用 install/windows/install.ps1。"
[ "$(id -u)" -ne 0 ] || die "請不要用 sudo 執行，安裝程式會在需要時自己詢問密碼。"

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
PY=/usr/bin/python3
GUARD_DIR="/Library/Application Support/AIGuard"
CLAUDE_DIR="/Library/Application Support/ClaudeCode"
CODEX_DIR="/etc/codex"
AGENT_PLIST="$HOME/Library/LaunchAgents/com.aiguard.guardian.plist"
LOG_DIR="$HOME/Library/Logs/AIGuard"
HELPERS="$REPO/install/common/helpers.py"

step "檢查環境"
xcode-select -p >/dev/null 2>&1 || die "找不到 Xcode 命令列工具（內含 /usr/bin/python3）。請先執行：xcode-select --install，完成後再跑一次。"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' || die "/usr/bin/python3 版本太舊（需要 3.9 以上）。"
say "  Python：$("$PY" --version 2>&1)"

step "檢查設定檔格式與規則測試"
AIGUARD_POLICY="$REPO/policy/policy.json" "$PY" -I -S "$REPO/guard/guard.py" --validate-policy || die "AI Guard 政策結構錯誤。"
"$PY" "$HELPERS" check-json "$REPO/policy/policy.json" "$REPO/claude-code/managed-settings.d/50-ai-guard.macos.json" "$REPO/claude-code/managed-settings.d/60-ai-guard-sandbox.macos.json" "$REPO/codex/hooks.macos.json"
"$PY" "$HELPERS" check-toml "$REPO/codex/requirements.toml" "$REPO/codex/optional/requirements.strict.unix.toml"
PYTHONUTF8=1 PYTHONIOENCODING=utf-8 "$PY" -m unittest discover -s "$REPO/tests" >/dev/null 2>&1 || die "內建測試沒有通過，為了安全先停止安裝。請執行：$PY -m unittest discover -s tests -v 查看原因。"
say "  ✅ 測試通過"

step "檢查會不會覆蓋到別人的設定"
for f in "$CODEX_DIR/requirements.toml" "$CODEX_DIR/hooks.json"; do
  if [ "$INSTALL_CODEX" = 1 ] && [ -f "$f" ] && ! grep -q "AI Guard" "$f"; then
    die "$f 已經存在而且不是 AI Guard 的（可能是公司裝的）。為避免覆蓋，請手動合併，或加上 --no-codex。"
  fi
done
if [ "$DENY_PROFILE" = 1 ] && [ -f "$CODEX_DIR/managed_config.toml" ] && ! grep -q "AI Guard" "$CODEX_DIR/managed_config.toml"; then
  die "$CODEX_DIR/managed_config.toml 已存在而且不是 AI Guard 的，請手動合併，或拿掉 --with-codex-deny-profile。"
fi
if [ "$INSTALL_CODEX" = 1 ] && [ -f "$HOME/.codex/config.toml" ]; then
  if ! "$PY" "$HELPERS" codex-conflicts "$HOME/.codex/config.toml"; then
    say "  ↑ 這些 Codex 設定會和新的權限規範衝突。"
    if [ "$FIX_CODEX" = 1 ]; then
      run "$PY" "$HELPERS" codex-fix "$HOME/.codex/config.toml"
    elif [ -t 0 ]; then
      read -r -p "  要我先備份，再把這幾行註解掉嗎？[y/N] " ans
      if [[ "$ans" =~ ^[Yy] ]]; then run "$PY" "$HELPERS" codex-fix "$HOME/.codex/config.toml"
      else die "請自行處理上面幾行，或重新執行並加上 --fix-codex-config（或 --no-codex）。"; fi
    else
      die "請重新執行並加上 --fix-codex-config（或 --no-codex）。"
    fi
  fi
fi
say "  ✅ 檢查完成"

step "安裝核心檔案（需要輸入一次電腦密碼）"
[ "$DRY_RUN" = 1 ] || sudo -v
run sudo install -d -m 755 -o root -g wheel "$GUARD_DIR"
run sudo install -m 644 -o root -g wheel "$REPO/guard/guard.py" "$GUARD_DIR/guard.py"
run sudo install -m 755 -o root -g wheel "$REPO/guard/guardian.py" "$GUARD_DIR/guardian.py"
run sudo install -m 644 -o root -g wheel "$REPO/policy/policy.json" "$GUARD_DIR/policy.json"
run sudo install -m 644 -o root -g wheel "$REPO/agent-instructions/SECURITY-RULES.md" "$GUARD_DIR/SECURITY-RULES.md"
MANAGED_FILES=("$GUARD_DIR/guard.py" "$GUARD_DIR/guardian.py" "$GUARD_DIR/policy.json")

if [ "$INSTALL_CLAUDE" = 1 ]; then
  step "安裝 Claude Code 系統規範"
  run sudo install -d -m 755 -o root -g wheel "$CLAUDE_DIR/managed-settings.d"
  run sudo install -m 644 -o root -g wheel "$REPO/claude-code/managed-settings.d/50-ai-guard.macos.json" \
      "$CLAUDE_DIR/managed-settings.d/50-ai-guard.json"
  MANAGED_FILES+=("$CLAUDE_DIR/managed-settings.d/50-ai-guard.json")
  if [ "$CLAUDE_SANDBOX" = 1 ]; then
    run sudo install -m 644 -o root -g wheel "$REPO/claude-code/managed-settings.d/60-ai-guard-sandbox.macos.json" "$CLAUDE_DIR/managed-settings.d/60-ai-guard-sandbox.json"
    MANAGED_FILES+=("$CLAUDE_DIR/managed-settings.d/60-ai-guard-sandbox.json")
  elif [ -f "$CLAUDE_DIR/managed-settings.d/60-ai-guard-sandbox.json" ]; then
    MANAGED_FILES+=("$CLAUDE_DIR/managed-settings.d/60-ai-guard-sandbox.json")
  fi
fi

if [ "$INSTALL_CODEX" = 1 ]; then
  step "安裝 Codex 系統規範與 hooks"
  run sudo install -d -m 755 -o root -g wheel "$CODEX_DIR"
  REQ="$REPO/codex/requirements.toml"
  if [ "$DENY_PROFILE" = 1 ]; then REQ="$REPO/codex/optional/requirements.strict.unix.toml"; fi
  run sudo install -m 644 -o root -g wheel "$REQ" "$CODEX_DIR/requirements.toml"
  run sudo install -m 644 -o root -g wheel "$REPO/codex/hooks.macos.json" "$CODEX_DIR/hooks.json"
  MANAGED_FILES+=("$CODEX_DIR/requirements.toml" "$CODEX_DIR/hooks.json")
  # A v1.0 optional managed_config may conflict with the new centrally defined profile.
  if [ -f "$CODEX_DIR/managed_config.toml" ] && grep -q "AI Guard" "$CODEX_DIR/managed_config.toml"; then
    run sudo rm -f "$CODEX_DIR/managed_config.toml"
  fi
fi

step "記錄檔案指紋（之後用來偵測竄改）"
if [ "$DRY_RUN" = 1 ]; then
  say "  [dry-run] manifest: ${MANAGED_FILES[*]}"
else
  TMP_MANIFEST="$(mktemp)"
  "$PY" "$HELPERS" manifest "$TMP_MANIFEST" "${MANAGED_FILES[@]}"
  sudo install -m 644 -o root -g wheel "$TMP_MANIFEST" "$GUARD_DIR/manifest.json"
  rm -f "$TMP_MANIFEST"
fi

step "安裝 aiguard 指令"
run sudo install -d -m 755 /usr/local/bin
if [ "$DRY_RUN" = 0 ]; then
  printf '#!/bin/sh\nexec /usr/bin/python3 -I -S "/Library/Application Support/AIGuard/guardian.py" "$@"\n' \
    | sudo tee /usr/local/bin/aiguard >/dev/null
  sudo chmod 755 /usr/local/bin/aiguard
fi
say "  之後可在終端機輸入：aiguard status / aiguard selftest / aiguard log"

if [ "$INSTALL_RULES" = 1 ]; then
  step "在 AI 工具的全域指示中加入安全守則"
  if [ "$INSTALL_CLAUDE" = 1 ] && [ -d "$HOME/.claude" ]; then
    run "$PY" "$HELPERS" agent-rules add "$HOME/.claude/CLAUDE.md" "$REPO/agent-instructions/SECURITY-RULES.md"
  fi
  if [ "$INSTALL_CODEX" = 1 ] && [ -d "$HOME/.codex" ]; then
    run "$PY" "$HELPERS" agent-rules add "$HOME/.codex/AGENTS.md" "$REPO/agent-instructions/SECURITY-RULES.md"
  fi
fi

if [ "$INSTALL_GUARDIAN" = 1 ]; then
  step "安裝背景巡檢（每小時一次，有新狀況才通知）"
  run mkdir -p "$LOG_DIR" "$HOME/Library/LaunchAgents"
  if [ "$DRY_RUN" = 0 ]; then
    cat > "$AGENT_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.aiguard.guardian</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>-I</string><string>-S</string>
    <string>/Library/Application Support/AIGuard/guardian.py</string>
    <string>run</string>
  </array>
  <key>StartInterval</key><integer>3600</integer>
  <key>RunAtLoad</key><true/>
  <key>Nice</key><integer>10</integer>
  <key>LowPriorityIO</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$LOG_DIR/guardian.out.log</string>
  <key>StandardErrorPath</key><string>$LOG_DIR/guardian.err.log</string>
</dict>
</plist>
PLIST
    plutil -lint "$AGENT_PLIST" >/dev/null
    launchctl bootout "gui/$(id -u)/com.aiguard.guardian" >/dev/null 2>&1 || true
  fi
  step "建立基準（目前已有的 MCP、開機項目都視為你已知道的，不會通知）"
  run "$PY" "$GUARD_DIR/guardian.py" baseline --initialize
  if [ "$DRY_RUN" = 0 ]; then
    launchctl bootstrap "gui/$(id -u)" "$AGENT_PLIST"
  fi
  say "  macOS 可能會跳出一次「已加入背景項目」的通知，這是正常的。"
else
  run "$PY" "$GUARD_DIR/guardian.py" baseline --initialize
fi

step "自我檢查"
if [ "$DRY_RUN" = 0 ]; then
  "$PY" "$GUARD_DIR/guardian.py" selftest || die "自我檢查失敗，請檢查安裝並重新執行。不要把目前狀態視為已受保護。"
fi

if [ "$DRY_RUN" = 1 ]; then say ""; say "（dry-run：以上只是預覽，沒有做任何變更）"; exit 0; fi
cat <<'DONE'

✅ 安裝完成。接下來：
  1. 完全關掉再重開 Claude Code（含桌面版）與 Codex，讓新規範生效。
  2. Claude Code 裡輸入 /status，「Setting sources」應出現 Enterprise managed settings。
  3. Codex 第一次啟動若詢問是否信任新的 hook，輸入 /hooks 檢視後信任一次即可。
  4. Muse、ChatGPT dots、iPhone 是雲端／手機設定，照 docs/ 裡的指南做一次。
  5. 想看 AI 被問過或擋過什麼：aiguard log；巡檢報告：aiguard status。
DONE
