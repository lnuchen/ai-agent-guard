# v1.1 安全強化審閱紀錄

## 已修正
- 例外、大小上限、不合法 hook 事件及政策錯誤明確 deny，不再無聲放行。
- 安裝後讀取固定系統政策；測試環境變數只在原始碼 checkout 可用。
- 不重放 Session 核准快取；稽核僅使用操作指紋，並非可靠的不可竄改稽核系統。
- MCP hook 覆蓋與完整名稱信任清單；預設拒絕未信任 Codex MCP。
- .env、相對憑證路徑、外部 POST、Windows Canonical Bash/PowerShell 等規則改善。
- 巡檢比對完整 MCP 配置指紋及既有開機項目指紋；已確認項目修改後再次警示。
- Critical 不可 ack，遺失清單或讀取失敗不再被視為健康。
- Windows Python UTF-8 測試、ACL 失敗處理、TOML/PowerShell 語法檢查與跨平台 CI。
- Codex 自訂 profile 直接定義於系統 requirements.toml；普通模式只允許標準 profile，hardened 模式僅允許 ai-guard。
- macOS 選用 Claude 原生 sandbox。原生 Windows Claude sandbox 不支援。

## 實機驗收（未完成）
- 在 macOS 與 Windows 測試機上驗證安裝、升級、解除安裝、hook 實際生效、背景巡檢通知與受管理設定的 ACL。
- Claude /status、/sandbox 及 Codex /hooks 驗證，而非只相信 selftest。
- 安裝 hardened Codex profile 前確認 0.138+，檢查真實的禁讀、網路及升級後啟動行為。
- 確認既有 Claude / Codex 自訂 hooks 停用不影響必要工作。
- 若批次安裝中途中止，檢查系統設定與備份並手動復原；安裝器不是完整交易式安裝。
- Hook 宿主可能在程式崩潰、超時或不支援的路徑時放行。不能宣稱安全邊界完整；對不可信代理請使用不同帳戶、VM 或可靠的 OS 沙盒。
- 巡檢資料亦可能被同一帳號的任意程式改動：狀態提示只是輔助訊號。對管理員信任政策的變更必須由本人操作。
- MCP 工具名稱是管理手段，不是加密身分；不能防止已信任 MCP 伺服器之後被替換。
- Regex 不等同 AST 或資料流分析；非 Shell、直接執行及其他互動路徑仍需原生權限控制。

## 參考
- Claude Code hooks：https://code.claude.com/docs/en/hooks
- Claude Code sandbox：https://code.claude.com/docs/en/sandbox-reference
- Codex hooks：https://learn.chatgpt.com/docs/hooks
- Codex managed configuration：https://learn.chatgpt.com/docs/enterprise/managed-configuration
- Codex permissions：https://learn.chatgpt.com/docs/permissions
