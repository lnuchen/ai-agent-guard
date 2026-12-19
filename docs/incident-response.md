# 懷疑出事了怎麼辦

收到 AI Guard 的通知、[誘餌警報](../honeytokens/README.md)響了、看到沒發過的貼文、陌生登入，或覺得 AI 做了你沒叫它做的事——照順序做，前三步最重要。

> **誘餌警報響了？** 先看信裡的 IP 和時間：如果剛好是你叫 AI 做事的時候、IP 屬於 AI 公司的伺服器，可能是 AI 自己開的，先查它的活動紀錄。陌生 IP、你沒在用的時間，就照下面全部做一遍，最後請 AI 重新部署一個新誘餌。

## 立刻（10 分鐘內）

1. **斷掉 AI 的權限**
   - Muse：設定 → 連接器 → 全部取消連結；權限改成「一律詢問」。
   - ChatGPT dots：暫停 dot，移除連結的 App 與本機存取。
   - Claude／Codex：結束正在跑的工作階段。
2. **換密碼、登出所有裝置**（從另一台乾淨的裝置做）
   - 先換 email 信箱的密碼（它能重設其他所有帳號），再換 Meta、Google、Apple、銀行。
   - 每個帳號都選「登出所有其他工作階段」，重新設定兩步驟驗證。
3. **檢查信箱有沒有被動手腳**：自動轉寄規則、篩選器、新加的復原 email／電話——這些是帳號被盜後最常被留下的後門。

## 接著（當天）

4. **看 AI 做過什麼**：終端機輸入 `aiguard log`（被問過或擋過的動作）和 `aiguard status`（巡檢報告）。
5. **換掉可能外流的金鑰**：GitHub token（`gh auth refresh`／到 GitHub 設定撤銷）、AWS／GCP、OpenAI／Anthropic API key、SSH 金鑰（重新產生並更新到 GitHub）。
6. **檢查開機自動執行項目**：
   - macOS：`~/Library/LaunchAgents`、`/Library/LaunchAgents`、`/Library/LaunchDaemons`，以及 系統設定 → 一般 → 登入項目。
   - Windows：工作管理員 → 啟動應用程式；工作排程器。
7. **檢查終端機啟動檔**（`~/.zshrc` 等）有沒有陌生的指令。
8. **掃毒**：macOS 可用 Malwarebytes；Windows 用 Microsoft Defender 完整掃描。
9. **金融帳戶**：看最近交易，有異常立刻打給銀行；必要時凍結信用卡。

## 通報

- 遇到詐騙或被冒名：撥打 **165 反詐騙專線**。
- 帳號被盜：Meta 帳號可到 facebook.com/hacked、instagram.com/hacked 申請復原。
- 發現 AI 產品的漏洞：回報給該公司（Meta、OpenAI、Anthropic 都有漏洞回報計畫）。
