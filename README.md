# AI Agent Guard — AI 代理資安控制器

為 Claude Code、Codex 提供本機、低成本的輔助安全政策、操作檢查與完整性巡檢。

**v1.1（安全強化預覽版）**。不等於防毒、DLP、OS 沙盒或完整的安全邊界；不要僅靠本工具處理生產機密、病歷或金融資產。

## 防護範圍

| 層級 | 作用 |
|---|---|
| 系統政策 | 管理員配置，限制危險權限模式、強制受管理 hooks；拒絕一般使用者與專案 hooks（可能停用你原有的自訂 hooks） |
| Guard | 檢查 Shell、檔案操作與 MCP 呼叫；正常開發指令不增加提示；格式或政策錯誤回傳 deny |
| Guardian | 比對 MCP 設定內容、開機項目內容、啟動檔與受管理檔案指紋；巡檢失敗或過久未執行時提醒 |
| 選用 OS 沙盒 | Codex 管理員定義禁讀憑證的 profile；macOS Claude Code 原生 sandbox |

Claude Code 預設 balanced 模式：高風險 ask，政策竄改 deny；critical 每次問。Codex 不支援由 PreToolUse 發出 ask，所以重大風險、憑證、資料上傳、專案外遞迴刪除等 deny，其他高風險 log。**只有具名、經管理員審核的 MCP 工具可直接使用**。未知 MCP 在 Claude 每次 ask、Codex deny；如需啟用，請修改受管理政策的 `trusted_mcp_tools`，不得使用萬用字元。

不再把 PostToolUse 或使用者可寫入的 Session JSON 視為核准證明。高風險操作每次依原生權限流程處理。這是有意識的安全取捨，普通工作仍維持安靜。

## 安裝（先在測試機驗證）

macOS：

```bash
git clone https://github.com/lnuchen/ai-agent-guard.git
cd ai-agent-guard
bash install/macos/install.sh --dry-run
bash install/macos/install.sh
```

Windows（管理員 PowerShell；需要可信的 Python 3.9+）：

```powershell
.\install\windows\install.ps1 -DryRun
.\install\windows\install.ps1
```

macOS 使用系統 Python；需安裝 Xcode 命令列工具。Windows 安裝器要求 python.org 的系統級 Python（Install for all users，位於 Program Files），避免以管理員權限執行可由一般帳戶修改的 Python。

選項：

| macOS | Windows | 用途 |
|---|---|---|
| `--no-claude` | `-NoClaude` | 跳過 Claude |
| `--no-codex` | `-NoCodex` | 跳過 Codex |
| `--no-guardian` | `-NoGuardian` | 跳過巡檢排程 |
| `--no-agent-rules` | `-NoAgentRules` | 不修改全域代理指示 |
| `--fix-codex-config` | `-FixCodexConfig` | 備份並註解相衝突的使用者設定 |
| `--with-codex-deny-profile` | `-WithCodexDenyProfile` | Codex 0.138+ 管理員嚴格沙盒 profile：只允許 ai-guard、禁讀憑證與 .env、網路預設停用 |
| `--with-claude-sandbox` | 不支援原生 Windows | 啟用 macOS Claude Code sandbox 並限制 unsandboxed retry |

Codex 常規 profile 白名單僅使用既有 `:workspace` 與 `:read-only`；選用 hardened profile 則由同一個系統 requirements.toml 直接定義，不再依賴使用者可修改的 managed_config.toml。舊版 Codex 不支援 profile 白名單，務必升級後驗證。

### 安裝後驗證

1. 重啟 Claude Code 與 Codex；在 Claude `/status`、Codex `/hooks` 檢查受管理設定是否實際載入。
2. `aiguard selftest`：測試規則及完整性（不是實際 hook 連線測試）。
3. 在測試專案用不存在的憑證測試檔進行安全 canary：Claude 應詢問、Codex 應擋下。
4. `aiguard status` 確認巡檢報告與時間；`aiguard log` 查閱規則和操作指紋。
5. 若檢查器出錯、設定缺失或執行工具未載入 hook，立即停止授與敏感權限並調查。

### 模式與調整

在 `policy/policy.json` 設定 `mode: "balanced"`（預設）或 `"strict"`（所有命中規則 deny），再重新安裝以保護政策檔。這是**規則模式**，與上面的 OS 沙盒部署選項獨立。詳見 [docs/policy.md](docs/policy.md)。

巡檢首次安裝前請確認既有 MCP、背景項目；首次建立的是信任基準，不是惡意程式掃描。版本升級會保留 v2 基準；1.0 的舊基準需本人重新檢查。巡檢資料與稽核記錄仍在使用者資料夾，僅是輔助記錄，不能作為授權證據。Critical 警告不可透過 ack 靜默忽略。

## 解除安裝

```bash
bash install/macos/uninstall.sh
```
```powershell
.\install\windows\uninstall.ps1
```

加 `--purge` / `-Purge` 才刪除紀錄。解除安裝後重啟代理。

## 邊界與風險

- 指令辨識仍是啟發式解析，不是完整 Shell 直譯器。不應宣稱能阻擋所有腳本、子程序、外掛、直接網路或外部工具。
- 已明確信任的 MCP 工具及其伺服器是高權限信任對象；伺服器本身的副作用不受 Shell hook 控制。請限制 MCP 伺服器權限並定期審查。
- hook 自身回傳 deny 不代表宿主程式保證 fail-closed：未載入、逾時、崩潰或不支援的執行路徑可能繼續操作。應採原生沙盒、最小權限與隔離帳戶。
- Claude 原生 Windows 不支援原生 sandbox；需要真正隔離時改用 WSL2／VM。Codex 的 glob 禁讀規則有平台限制與執行期快照限制；不能用來保障所有新建立的祕密檔。
- Muse、ChatGPT dots、iPhone 不是本機 hook 的控制範圍，見 [Muse 指南](docs/muse.md)、[dots 指南](docs/dots.md)、[iPhone 指南](docs/iphone.md)。
- Windows 與 macOS 的實際安裝、排程通知、CLI/app hook 整合仍需測試機驗證；不要以單元測試通過代替實機驗收。
- 管理員或與代理同帳戶執行的任意程式仍可能更改使用者層巡檢狀態。真正隔離需要不同 OS 身分或受保護的服務。

## 開發

```bash
python -X utf8 -m unittest discover -s tests -v
python install/common/helpers.py check-toml codex/requirements.toml codex/optional/requirements.strict.unix.toml codex/optional/requirements.strict.windows.toml
```

詳細設計、測試限制與升級注意事項：[REVIEW.md](REVIEW.md)。
