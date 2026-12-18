# ChatGPT dots（OpenAI）一次性安全設定

dots 是 OpenAI 在 2026 年 9 月推出的常駐型個人代理，會在背景持續替你做事，在雲端有自己的電腦和瀏覽器，也能透過外掛連上數千個 App，經你同意後還能操作你的 Mac／PC。權限都存在 ChatGPT 帳號裡，所以要在 ChatGPT 裡設定一次。

> dots 的介面名稱以 OpenAI 說明中心與第三方整理為準，實際文字可能略有不同；原則是一樣的。

## 1. 帳號

- ChatGPT 帳號用**獨一無二的密碼＋兩步驟驗證**（通行金鑰最好）。
- 設定 → 資料控制：在連接任何敏感帳號**之前**，先決定是否允許拿你的內容訓練模型（個人方案建議關閉）。
- 只用 OpenAI 官方 App 和網址；對「搶先體驗」「dots 邀請碼」之類的訊息和瀏覽器擴充功能保持懷疑。

## 2. 每個連結的 App：能唯讀就唯讀

dots 對每個連接的 App 可以設成「唯讀」或「可執行動作」，也能設自訂規則：

| 規則 | 意思 | 建議用在 |
|---|---|---|
| 允許（Allow） | 不問就做 | 查行事曆、搜尋、摘要 |
| 需要核准（Require approval） | 先問你 | **寄訊息、花錢、分享檔案、聯絡外部的人** |
| 封鎖（Block） | 永遠不做 | 刪除資料、改密碼、轉帳 |

- 背景研究預設是唯讀，保持這樣。
- 改密碼這類敏感操作 dots 會留給你自己做，不要改成讓它代勞。

## 3. 本機電腦存取：預設關閉

- 不需要就不要開「操作我的 Mac／PC」。
- 真的要開，**只給特定資料夾**，不要給整個使用者資料夾。
- 如果你的電腦裝了 AI Guard：OpenAI 文件說同一套受管理設定（`requirements.toml`）也涵蓋 ChatGPT 桌面 App 的部分本機功能（依版本而異），但 dots 的雲端電腦用的是另一套設定，**要分開測試**，不要假設已經受保護。

## 4. 定期看「活動紀錄」

- 每週打開一次 dots 的活動檢視（Activity View），看它最近做了什麼，不對就直接修正或停止。
- 移除用不到的外掛與連結的 App。

## 5. 工作與私人分開

- 不要把公司的信箱、Slack、雲端硬碟接到私人的 dot。資安業者已建議企業禁止員工在工作電腦上使用私人 dots。
- 據報導 OpenAI 正在測試讓 dots 擁有自己的 email 地址：如果開放，**寄給 dot 的信等於陌生人可以直接對你的代理下指令**，請把它的權限縮到最小。

## 6. 讓它做事時的習慣

- 寄信、付款、分享檔案前看清楚內容與對象。
- 不要把卡號、身分證、病歷、密碼交給它。
- 它讀到的網頁、信件、文件裡可能藏有操控 AI 的指令（提示注入），所以「需要核准」那一步不要隨手按掉。

## 參考來源

- OpenAI：dots 隱私、安全與保護措施 FAQ — https://help.openai.com/en/articles/20001529-dots-privacy-security-and-safety-faqs
- NordVPN：dots 是什麼、如何安全使用 — https://nordvpn.com/blog/openai-dots/
- GovInfoSecurity：dots 進入企業 — https://www.govinfosecurity.com/openai-dots-pushes-always-on-agents-into-enterprise-a-32970
- Cybernews：dots 將有自己的 email — https://cybernews.com/ai-news/openai-dots-email-addresses/
- OpenAI：Codex 受管理的設定（requirements.toml 適用範圍）— https://learn.chatgpt.com/docs/enterprise/managed-configuration
