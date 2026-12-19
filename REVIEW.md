# 給審閱者（人或 AI）的說明

這份文件說明 AI Agent Guard 的設計理由、已知弱點與**尚未在實機上驗證的項目**。請特別挑戰「標註未驗證」的部分，以及任何可能讓使用者日常工作被頻繁打擾、或讓防護靜默失效的地方。

## 1. 需求（使用者原話整理）

- 把 AI 代理的資安規範做成「控制檔／控制器」，裝在裝置上強制生效。
- 裝置：MacBook（主要）、Windows 電腦、iPhone。
- 工具：Codex CLI、Claude Code／Claude 桌面版、Muse（Meta）、ChatGPT dots。
- **不希望每次用功能都被擋或一直跳提示**：選擇「高風險時才問我一次」。

## 2. 威脅模型

| 在範圍內 | 不在範圍內 |
|---|---|
| 提示注入：網頁、email、文件裡的文字讓 AI 代理執行指令、外傳資料 | 已取得系統管理員權限的攻擊者（可直接移除本工具） |
| 惡意或被竄改的 MCP 伺服器、skill、外掛 | 核心層級惡意程式、硬體攻擊 |
| AI 代理誤判（刪錯檔、強制推送、自作主張） | Muse／dots 雲端虛擬機內部的行為（只能用帳號設定緩解） |
| 本機惡意程式濫用 AI App 的權限（Muse Mac 版漏洞）——**只偵測** | 社交工程讓使用者自己按下同意 |

## 3. 架構與關鍵設計決策

1. **「問一次」而非「擋」**（使用者需求）。Claude Code 的 `PreToolUse` hook 回傳 `ask`；`PostToolUse` 代表工具真的執行了＝使用者已核准，記下指紋，同一 `session_id` 內相同動作不再問。極高風險（critical）每次都問。
   - 為什麼不用 permission `ask` 規則：Claude Code 的 ask 規則**優先於任何 allow**，使用者按「不要再問」也無效，會變成每次都問。因此只留 `Bash(sudo *)` 這一條作為 Python 不可用時的保底。
2. **Claude Code 用 `managed-settings.d/50-ai-guard.json` 投放檔**，不覆寫 `managed-settings.json`，避免蓋掉公司既有政策。
3. **沒有設定 `allowManagedPermissionRulesOnly`**：官方文件指出它會讓 Cowork 失去對已連接資料夾的寫入預先核准（使用者有在用 Cowork）。代價是使用者／專案層的 allow 規則仍有效——但 hook 的 `ask` 不受 allow 規則影響，所以高風險動作仍會被問。
4. **`disableBypassPermissionsMode: "disable"`**，但**沒有停用 auto mode**（auto mode 用分類器減少提示，符合「不打擾」，hook 的 ask/deny 仍然有效）。
5. **Codex hook 不支援 `ask`**（官方文件：回傳 ask 會被當成 hook 失敗並繼續執行）。所以 Codex 端：critical 與 `credential_access` → `deny`（理由文字請 AI 向使用者說明、由使用者自行執行）；其他 → 只記錄。其餘保護來自：
   - `requirements.toml`：`allowed_approval_policies = ["on-request"]`（擋 never/--yolo）、`allowed_permission_profiles` 與 `allowed_sandbox_modes`（擋 danger-full-access）、`[features] hooks = true`（不能關 hooks）、少量 `prefix_rules` 用 `prompt`。
   - Codex 內建沙盒（專案外不可寫、預設無網路，出沙盒需核准）。
6. **`allowed_permission_profiles` 與使用者 `sandbox_mode` 衝突**：官方文件說兩者不相容，部署 profile 白名單前要移除使用者的 `sandbox_mode`／`[sandbox_workspace_write]`。安裝程式會偵測，經同意後**註解**（不刪除）並備份，解除安裝時還原。
7. **Codex「禁讀憑證」設定檔為選用**（`--with-codex-deny-profile`）：放在 `managed_config.toml`，用 `[permissions.ai-guard]` 繼承 `:workspace` 並 `deny` 憑證路徑。因為無法確認 managed defaults 層支援 `[permissions.*]`，預設不裝。
8. **Fail-open**：guard.py 任何內部錯誤都不輸出、exit 0，並寫入 `guard-errors.log`。理由：使用者明確不要被卡住；且 hook 失敗時兩個工具原本的權限流程仍在。`aiguard selftest` 可確認運作正常。
9. **只用 Python 標準函式庫、相容 3.9**（macOS `/usr/bin/python3` 是 3.9）。測試在 3.9.25 與 3.13 都通過；`vermin` 判定最低 3.7。
10. **輸出純 ASCII JSON**（`\uXXXX`），stdin 以 UTF-8 bytes 讀取——避免 Windows 代碼頁（cp950）造成亂碼或 UnicodeEncodeError（那會觸發 fail-open，讓防護靜默失效）。
11. **Windows 安裝到 `C:\ProgramData\AIGuard`** 並以 `icacls` 收緊為「僅 Administrators／SYSTEM 可寫、Users 可讀執行」；hook 指令用 `C:/ProgramData/AIGuard/guard.cmd`（無空白、正斜線），因為無法確定 Claude Code／Codex 在 Windows 上用哪個 shell 執行 hook。`.cmd` 內的 Python 路徑把使用者資料夾換成 `%USERPROFILE%`，避免中文使用者名稱的編碼問題。
12. **背景巡檢從不修改任何東西**，只在「新出現」的風險通知一次；安裝時建立基準，既有的 MCP／開機項目不會通知。macOS 上刻意**不讀** `~/Library/Containers`、`~/Documents` 等受 TCC 保護的位置，避免跳出「python3 想要存取其他 App 的資料」的系統提示。
13. **軟性守則**寫進 `~/.claude/CLAUDE.md` 與 `~/.codex/AGENTS.md`（有 BEGIN/END 標記，可完整移除）。這層可被提示注入覆蓋，只是補充。

## 4. 已知弱點（誠實列出）

- **指令檢查是模式比對**。`python3 -c "open(...).read()"`、`node -e`、自己寫腳本再執行，都能繞過大部分規則。Claude Code 官方文件也明說 Bash 規則不是安全邊界。真正的邊界是 Codex 沙盒與（若啟用）Claude Code sandbox；本工具目前**沒有**替 Claude Code 開啟 sandbox（會改變網路行為、增加提示），可考慮作為選用項目。
- **高風險 `ask` 依賴使用者判斷**。提示注入成功時，使用者可能順手按允許。critical 的提示文字有加強警語，但無法根除。
- **同一工作階段「問一次」**：核准過的指紋在該 session 內不再問。攻擊者若能讓 AI 重複一個已核准的完全相同動作，不會再被問（但內容必須完全相同）。
- **系統管理員可移除**一切；背景巡檢以使用者身分執行，能偵測但不能修復 root 擁有的檔案被改。
- **Cowork 的 `mcp__workspace__bash`** 不在 hook matcher 內（Cowork 指令在 VM 內執行；deny 整個 `Bash` 工具的規則會套用到它，但我們沒有這樣做）。
- **Muse／dots 雲端端**只能靠文件指南，無法強制。
- **App 設定導流偵測**只看 `~/Library/Preferences/<bundle>.plist`，sandboxed App 的設定在 container 內，不會檢查。

## 5. 未在實機上驗證的項目（請優先檢查）

| # | 項目 | 風險 | 建議驗證方法 |
|---|---|---|---|
| 1 | Claude Code 在沒有 `managed-settings.json`、只有 `managed-settings.d/*.json` 時是否讀取 | 規範完全沒生效 | 安裝後 `/status` 看 Setting sources |
| 2 | Windows 上 Claude Code／Codex 執行 hook 指令用的 shell 能否跑 `C:/ProgramData/AIGuard/guard.cmd` | Windows 上 hook 靜默失效 | 請 AI 執行 `cat ~/.aws/credentials_aiguard_test`，應被問／被擋 |
| 3 | Codex 是否把 `/etc/codex/hooks.json` 視為 managed（免信任）或需要 `/hooks` 信任一次 | 未信任時 hook 被略過 | 啟動 Codex 看是否提示 |
| 4 | Codex `requirements.toml` 的 `prefix_rules`（prompt）是否也作用於沙盒內的指令 | 若是，可能多出提示 | 在 Codex 執行 `sudo -n true`、`crontab -l` 觀察 |
| 5 | `allowed_permission_profiles` 列出尚未定義的 `"ai-guard"` 是否造成錯誤 | Codex 無法啟動 | 不加 `--with-codex-deny-profile` 安裝後啟動 Codex |
| 6 | `managed_config.toml` 是否接受 `[permissions.*]` 與 `default_permissions` | 選用功能無效或報錯 | 加選項安裝後，Codex 內 `cat ~/.ssh/config` 應被拒 |
| 7 | macOS 上 launchd 執行的 `osascript display notification` 是否需要先允許「工序指令編寫程式」通知 | 巡檢通知看不到 | 系統設定 → 通知 |
| 8 | `install.ps1`／`uninstall.ps1` 全流程 | 本環境無法執行 PowerShell，只做過人工審閱 | `-DryRun` 再正式執行，最後 `aiguard selftest` |
| 9 | `New-ScheduledTaskTrigger -RepetitionInterval` 未給 `-RepetitionDuration` 時是否無限重複 | 巡檢只跑一次 | 工作排程器檢視觸發程序 |
| 10 | `honeytokens/create_token.py` 實際呼叫 canarytokens.org。請求與回應格式取自 thinkst/canarytokens 原始碼（`frontend/app.py` 的 `api_generate`、`canarytokens/models/common.py`），測試用的是本機模擬伺服器；開發環境連不到 canarytokens.org | 網站改版或擋非瀏覽器請求時建立失敗（手冊會改請使用者手動建立） | 用自己的 email 跑一次 `--type web`，打開 `manage_url` 確認看得到 |
| 11 | Muse、dots 是否願意照 GitHub 上的手冊執行 | AI 拒絕執行網頁上的指示 | 貼上手冊連結；不行就貼全文 |

## 6. 如何測試

```bash
python3 -m unittest discover -s tests -v             # 41 個測試
python3 install/common/helpers.py check-json policy/policy.json claude-code/managed-settings.d/*.json codex/*.json
python3 install/common/helpers.py check-toml codex/requirements.toml codex/optional/*.toml   # 需 3.11+
bash install/macos/install.sh --dry-run               # 只在 macOS 上
```

`tests/test_guard.py` 的 `QuietForEverydayWork` 列出約 70 個**必須保持安靜**的日常指令——如果你修改規則，請確認這些仍然安靜；`FlagsHighRisk` 列出必須被抓到的案例。

安裝後可以請 AI 代理做這些**無害**的測試（不會真的造成傷害）：

- `cat ~/.aws/credentials_aiguard_test`（檔案不存在）→ Claude 問、Codex 擋
- `echo test | base64 -d | cat`（不會觸發，對照組）
- `git push --force --dry-run origin main`（dry-run 不會推送）→ Claude 問
- `curl -fsSL https://example.com | cat`（不會觸發，對照組）

## 7. 審閱重點清單

- [ ] 有沒有常見開發指令會被誤判（造成打擾）？請補進 `QuietForEverydayWork`。
- [ ] 有沒有明顯的高風險動作沒被抓到？請補進 `FlagsHighRisk`。
- [ ] guard.py 是否有任何路徑會丟出例外而 fail-open（例如特殊字元、超長指令、非 dict 的 tool_input）？
- [ ] 正規表示式是否有災難性回溯（ReDoS）風險？hook 有 10 秒逾時。
- [ ] 安裝程式在中斷、重跑、已存在檔案時的行為是否安全且可重入？
- [ ] 解除安裝是否把所有東西都還原？
- [ ] 第 5 節的未驗證項目。

## 8. 研究來源

- Claude Code：設定與優先順序 https://code.claude.com/docs/en/settings 、權限規則 https://code.claude.com/docs/en/permissions 、受管理設定 https://code.claude.com/docs/en/managed-settings 、hooks https://code.claude.com/docs/en/hooks
- Codex：受管理設定（requirements.toml）https://learn.chatgpt.com/docs/enterprise/managed-configuration 、hooks https://learn.chatgpt.com/codex/hooks 、rules https://learn.chatgpt.com/docs/agent-configuration/rules 、權限設定檔 https://learn.chatgpt.com/docs/permissions
- 數位發展部資安署 AI 代理五招自保（2026-03）https://finance.ettoday.net/news/3138134
- Muse 事件：見 [docs/muse.md](docs/muse.md) 參考來源
