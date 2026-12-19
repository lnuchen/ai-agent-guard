# Muse（Meta）一次性安全設定

Muse 的權限存在你的 Meta 帳號和雲端虛擬機裡，電腦上的控制檔管不到。下面的設定**做一次就好**，之後照常使用，只有重要動作會問你。預計 10 分鐘。

> 介面名稱以 2026 年 12 月台灣中文版為準，之後改版可能略有不同。

## 1. 帳號：先別拿主帳號試

- Meta 表示可以**註冊新帳號試用**，不連結既有的 Facebook、Instagram、Threads。如果這些帳號在同一個「帳號管理中心」，預設會**自動連到 Muse**。
- 台灣 12 月 10 日上線後，有使用者回報 FB／IG／Threads 反覆被要求改密碼、出現沒發過的貼文或陌生登入；拒絕連動或用獨立 email 註冊的人則沒遇到（屬使用者回報，Meta 未證實與 Muse 有關）。
- 主要帳號（Meta、Google、Apple）一律開兩步驟驗證，優先用**通行金鑰或驗證器 App**，不要用簡訊。

## 2. Muse App 內的設定

開啟 Muse → 左上角選單 → 左下角「設定」齒輪：

| 位置 | 設成 | 為什麼 |
|---|---|---|
| 權限 → 連接器預設權限 | **一律詢問** | 讀信、寫草稿等動作前先問你（「部分動作詢問」比較不安全） |
| 權限 → 網路存取預設權限 | **一律詢問** | 11 月的研究顯示，一個惡意網頁就可能偷走對話與記憶 |
| 連接器 | 逐一點開「已連結」的服務，**用不到的按取消連結** | 權限越少，出事時損失越小 |
| 資料控制項 → 協助改善我們的 AI 模型 | **關閉** | 預設是開的；去識別化也可能從上下文認出你 |

另外兩件事：

- **記憶**：點代理圖示 → 指紋圖示「身分」→「記憶」，刪掉不想讓它記住的內容（例如身分證、帳號、病歷）。
- **取消連結不等於刪除**：取消連結社群帳號後，已經收集的資料不會自動刪掉，要自己手動刪。

> 隨時可以直接在 Muse 對話裡問：「目前正在執行哪些操作？」「目前可以存取哪些資料？」

## 3. 不要用「分享對話」分享任何私人內容

10 月 Claroc 發現，Muse 的分享連結會把對話標題放進網址，透過公開的 DNS 紀錄就能找出約 6,800 個分享頁面，裡面有貸款申請、銀行詐騙警示、內部營收資料等。Meta 已暫停分享功能，但舊網址仍可能留在 DNS 紀錄裡。**把任何「分享連結」都當成公開網頁。**

## 4. Mac 版 Muse（如果有安裝）

9 月 Patrick Wardle 發現，Mac 上幾乎任何程式都能改掉 Muse 的本機設定，把你的語音導到攻擊者的伺服器並偷走登入權杖，進而接管 Muse 和它所有的權限（Meta 已修補）。

- **不需要 Mac 版就別裝**，用手機或網頁版即可。
- 有裝的話，到「系統設定 → 隱私權與安全性」，以下項目沒必要就關掉 Muse 的權限：**完整磁碟取用、輔助使用、螢幕錄製、自動化、麥克風、相機**。
- 保持最新版。
- AI Guard 的背景巡檢會每小時檢查 Muse 的設定檔，**一旦出現陌生伺服器就通知你**（這正是 Wardle 示範的攻擊手法）。
- 絕對不要執行網頁、email 或彈窗叫你貼進終端機的指令（ClickFix 手法，這類攻擊常用它開頭）。

## 5. 手機版

- **iPhone**：設定 → 隱私權與安全性，逐項檢查 Muse 能用的照片、聯絡人、定位、麥克風、相機。詳見 [iphone.md](iphone.md)。
- **Android**：設定 → 應用程式 → Muse → 權限。**「通知存取權」不要給**——11 月路透社報導，有員工發現 Muse 讀到了她沒授權的 Signal 訊息，推測是透過通知內容。
- 只從官方商店下載；香港上線後就出現名稱和圖示都很像的山寨 App。

## 6. 讓它做事時的習慣

- 付款、寄信、發文前，**看清楚它要做什麼、寄給誰、多少錢**再按同意。
- 不要把身分證字號、卡號、密碼、病歷貼給它。
- 美聯社報導過：有使用者授權 Muse 讀 Marketplace 資料，結果 Muse 自己和買家談成交易，還把住址傳給對方。**授權讀取的資料，它就可能拿去用。**

## 7. 放一個誘餌警報（推薦）

不限制任何功能，又能在帳號被盜或 Muse 被騙時馬上知道：把 [誘餌警報](../honeytokens/README.md) 裡那段話貼給 Muse，它會自己在文件庫放好一份假的「帳密備份」，有人去開就寄信通知你。實測 Muse 平常整理文件時不會自己開裡面的連結，所以不會有假警報。

## 參考來源

- Meta 說明中心：Muse 如何處理你的隱私、網路安全和帳號安全 — https://www.meta.com/zh-tw/help/superintelligence/1047255454427887/
- 自由時報（2026-12-16）：Meta 官方五招檢查設定 — https://ec.ltn.com.tw/article/breakingnews/5674383
- Kaspersky：Muse 漏洞與隱私設定建議 — https://www.kaspersky.com/blog/muse-ai-vulnerabilities-and-privacy/56687/
- Malwarebytes（2026-09-22）：Wardle 零日漏洞 — https://www.malwarebytes.com/blog/bugs/2026/09/metas-muse-ai-assistant-has-a-zero-day-that-can-turn-it-into-a-mac-backdoor
- TechNews（2026-10-22）：分享連結 GhostShares — https://technews.tw/2026/10/22/meta-muse-closes-dangerous-privacy-loophole-after-researchers-exploit-it/
- The Hacker News（2026-11-21）：惡意網頁竊取對話與記憶 — https://thehackernews.com/2026/11/a-single-malicious-webpage-let.html
- 9to5Mac（2026-11-19）：訊息存取與 Signal 事件 — https://9to5mac.com/2026/11/19/major-privacy-breaches-reported-in-muse-ai-includ
- 遠見（2026-12）：台灣上線後帳號異常與 Marketplace 事件 — https://www.gvm.com.tw/article/135378
- unwire.hk（2026-12-11）：反覆改密碼與鎖帳回報 — https://unwire.hk/2026/12/11/meta-muse-taiwan-account-lockout-password-resets/tech-secure/
