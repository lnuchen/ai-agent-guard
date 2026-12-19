# v1.1 政策使用說明

修改原始碼 `policy/policy.json` 後以管理員身分重新執行安裝程式；安裝後的政策必須位於管理員保護的系統目錄（macOS /Library/Application Support/AIGuard，Windows C:\ProgramData\AIGuard）。正式安裝不接受環境變數指定其他政策。

| 欄位 | 意義 |
|---|---|
| mode | balanced（預設）或 strict（命中規則全部 deny） |
| rule_actions | Claude 規則覆寫 ask/deny/off，balanced 才有效 |
| codex_actions | Codex 規則覆寫 deny/log/off，balanced 才有效 |
| trusted_mcp_tools | 已審核的完整工具名稱；不接受萬用字元 |
| trusted_hosts | 本機或受信任的上傳目的地主機；不代表遠端伺服器資料安全 |
| allow_command_regex、allow_path_regex | 完整豁免的正規表示式；僅 balanced；請保持空白或最小範圍 |
| log_decisions | 僅記錄規則與操作指紋，不記錄原始參數 |
| guardian | 背景巡檢的 App 與主機設定 |

例如（以下為示意，須先實際審核 MCP 伺服器及工具行為）：

```json
{
  "mode": "balanced",
  "trusted_mcp_tools": ["mcp__local_docs__search"],
  "rule_actions": {"git_force_push": "deny"},
  "codex_actions": {"git_force_push": "deny"}
}
```

重要：MCP 名稱不是強式身分認證，已信任工具也可能被伺服器更新；高敏感整合請以獨立服務帳號與伺服器端唯讀權限限制。未知 MCP 呼叫在 Claude 詢問、Codex 拒絕。工具的正常網路權限仍由宿主控制。

`ask_once_per_session` 已棄用並忽略。高風險 Claude 操作每次確認；不得利用 PostToolUse 推定使用者核准。嚴格模式的 hook 規則與 Codex/Claude 原生沙盒設定分別部署。
