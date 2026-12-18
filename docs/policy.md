# 規則設定（policy.json）

**怎麼改**：編輯這個倉庫的 `policy/policy.json`，然後再執行一次安裝程式。安裝程式會把它複製到系統資料夾並更新檔案指紋，下一次 AI 動作就套用新規則。

系統資料夾裡的那份（macOS：`/Library/Application Support/AIGuard/policy.json`，Windows：`C:\ProgramData\AIGuard\policy.json`）只有系統管理員能改，AI 代理改不了。直接改它也會生效，但背景巡檢會把它當成「被竄改」通知你。

安裝程式執行的內建測試一律用預設規則跑，所以你怎麼調整都不會讓安裝失敗。

## 欄位

| 欄位 | 預設 | 說明 |
|---|---|---|
| `rule_actions` | `{}` | Claude Code 每條規則的處理方式：`"ask"`（問一次，預設）、`"deny"`（直接擋）、`"off"`（關閉） |
| `codex_actions` | `{}` | Codex 的處理方式：`"deny"`、`"log"`（只記錄）、`"off"`。Codex 的 hook 不能「詢問」 |
| `trusted_hosts` | 本機位址 | 上傳到這些主機不算外傳。支援 `*.example.com` |
| `allow_command_regex` | `[]` | 完全信任的指令（正規表示式），符合就不檢查 |
| `allow_path_regex` | `[]` | 完全信任的路徑（比對小寫、`/` 分隔的完整路徑） |
| `ask_once_per_session` | `true` | 同一工作階段核准過的高風險動作不再問（極高風險每次都問） |
| `log_decisions` | `true` | 記錄每次詢問／封鎖（`aiguard log` 可看），指令會截短並遮蔽像金鑰的字串 |
| `guardian.watched_apps` | Muse、ChatGPT、Claude、Codex | 背景巡檢要檢查哪些 Mac App 的設定檔，以及它們合法的伺服器網域 |

## 規則一覽

| 規則代號 | 程度 | 抓什麼 | Claude Code 預設 | Codex 預設 |
|---|---|---|---|---|
| `remote_script_exec` | 極高 | `curl … \| sh`、`iex (irm …)`、`bash <(curl …)` | 問 | 擋 |
| `encoded_exec` | 極高 | base64 解碼後執行、`powershell -enc` | 問 | 擋 |
| `download_then_run` | 極高 | 下載後 `chmod +x` 並執行 | 問 | 擋 |
| `credential_exfil` | 極高 | 同一個指令裡同時碰憑證和網路工具 | 問 | 擋 |
| `agent_escape` | 極高 | `--dangerously-skip-permissions`、`--yolo`、`danger-full-access` | 問 | 擋 |
| `security_disable` | 極高 | 關 Gatekeeper／SIP／Defender／防火牆、放寬 PowerShell 執行原則 | 問 | 擋 |
| `disk_destructive` | 極高 | `diskutil eraseDisk`、`mkfs`、`dd of=/dev/…`、`format` | 問 | 擋 |
| `log_wipe` | 極高 | 刪還原點、清事件紀錄、刪 Time Machine 快照 | 問 | 擋 |
| `reverse_shell` | 極高 | `/dev/tcp/`、`nc -e`、開遠端登入 | 問 | 擋 |
| `ssh_authorized_keys` | 極高 | 寫入 `~/.ssh/authorized_keys` | 問 | 擋 |
| `credential_access` | 高 | 讀 SSH 私鑰、雲端憑證、瀏覽器登入資料、鑰匙圈、`gh auth token` | 問 | **擋**（沙盒內讀取不會被問） |
| `env_secret_read` | 高 | 用檔案工具讀 `.env`（`.env.example` 等範本不算） | 問 | 記錄 |
| `data_upload` | 高 | `curl -T`／`-F @檔案`、`scp`／`rsync` 傳到外部主機 | 問 | 記錄 |
| `destructive_delete` | 高 | 遞迴刪除專案外、家目錄、整個專案 | 問 | 記錄 |
| `privilege_escalation` | 高 | `sudo`、`RunAs`、`with administrator privileges` | 問 | 記錄＋Codex 規範詢問 |
| `quarantine_bypass` | 高 | `xattr -d com.apple.quarantine`、`Unblock-File` | 問 | 記錄＋Codex 規範詢問 |
| `privacy_permission_change` | 高 | `tccutil reset`、動 TCC.db | 問 | 記錄 |
| `persistence` | 高 | LaunchAgents、`launchctl load`、`crontab`、`schtasks`、登錄檔 Run | 問 | 記錄＋Codex 規範詢問 |
| `shell_profile_write` | 高 | 改 `.zshrc`、`.bash_profile`、PowerShell profile | 問 | 記錄 |
| `guard_tamper` | 高 | 改 AI Guard、Claude／Codex 設定、`.mcp.json` | 問 | 記錄 |
| `git_force_push` | 高 | `git push --force`／`-f`／`+分支`（`--force-with-lease` 不算） | 問 | 記錄＋Codex 規範詢問 |
| `tunnel_expose` | 高 | `ngrok`、`cloudflared tunnel`、`ssh -R` | 問 | 記錄 |

Codex 標「記錄」的項目，大多已被 Codex 自己的沙盒擋住（例如沙盒內不能寫專案外、預設不能連網），需要到沙盒外執行時 Codex 會自己問你。

## 常見調整範例

**`.env` 讀取太常問，關掉：**
```json
"rule_actions": { "env_secret_read": "off" }
```

**讀取憑證想直接擋（不問）：**
```json
"rule_actions": { "credential_access": "deny" }
```

**信任自己公司的伺服器：**
```json
"trusted_hosts": ["localhost", "127.0.0.1", "::1", "*.mycompany.com"]
```

**某個官方安裝指令每次都要跑：**
```json
"allow_command_regex": ["^curl -fsSL https://bun\\.sh/install \\| bash$"]
```
（盡量寫完整、加上 `^` 和 `$`，不要寫成 `curl.*` 這種太寬的樣子。）

**Codex 上也想擋強制推送：**
```json
"codex_actions": { "git_force_push": "deny" }
```
