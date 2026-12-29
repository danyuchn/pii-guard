# Changelog

本檔案記錄對使用者可見的變更。格式參考 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/)，
版號依 [Semantic Versioning](https://semver.org/lang/zh-TW/)。

## [未發布]

### 新增

- **加強稽核加入「控制個資」偵測指令壓制。** 每個送進本機模型的視窗前後各放一組文件裡不存在的
  合成聯絡人（姓名＋手機）；模型若漏報任一個，該次取樣以 `LOCAL_AUDIT_SUPPRESSED` 判定為被
  壓制而非「這段沒有個資」，並沿用既有的視窗切半重試把嵌入指令的段落隔離出來。控制值在對齊前
  剝除，不會進入私有對照表。原本只靠規則比對的中文注入偵測仍保留為便宜的前置過濾。
- **第二階段文字型 PDF 本機快審。** localhost 入口接受 `.pdf`，在記憶體中以既有
  `pdfplumber` 選用依賴抽取文字，沿用 quick 私有工作核心、人工補遮、還原與手動刪除。
  可分別下載去識別化 UTF-8 文字或固定模板的安全獨立 HTML；不保存上傳 PDF 或原始檔名。
- **第一階段快速模式與完整 localhost 入口。** 新增 `pii_guard quick`、`web`／`local-web`
  與 `benchmark` 指令；快速模式沿用 Presidio、台灣規則與 CKIP，完全不啟動 Ollama。
  本機網頁提供選檔、模式選擇、去識別化快審、人工補遮、下載與單一工作手動刪除。
- CLI、網頁與 `pii-safe-documents` skill 的快速路徑共用私有工作目錄、mapping、
  anonymize／restore 核心；新增固定中文 fixture 與 cold/warm 可重跑 benchmark。
- 新增 `quick-restore` job-based CLI 入口；編輯後的去識別化文字可透過工作編號走共用
  restore core，輸出檔以 `0600` 建立，回執不含還原內容、mapping、digest 或私有路徑。

- README 補上一段人工補標介面的實際操作動畫（`docs/annotate-demo.gif`），
  示範文件是虛構判決書。靜態截圖保留在它下面。
- README 新增「還在做的事」：商用 agent 的越權與隔離（考慮走 proxy 配置）、
  批量與多格式文檔處理，並公開徵求試用者、意見與 PR。

### 修正

- **統一編號檢查碼改用財政部 2023 年 4 月起的規則（#5，感謝 @taiwancapex）。** 舊版只認「加總可被
  10 整除」，漏遮 2023 年 4 月後釋出、只能被 5 整除的新號；第 7 碼為 7 的特例正負號也寫反，漏掉部分
  舊號、又誤收無效號碼。現在照財政部附件判定：可被 5 整除，或第 7 碼為 7 且加總加 1 可被 5 整除。
  以 2026-12-29 財政部稅籍檔 1,717,403 個統編核對零漏判，舊規則有效的號碼全數仍判有效。
- **Windows 的 hookd session 對照表原本只靠 NTFS 繼承。** 私有工作目錄（jobs root）建立時會移除
  繼承、限定目前使用者／SYSTEM／Administrators 並讀回驗證，但 Phase 7 的 hookd home 沒跟上：
  `ensure_home()` 只做 `mkdir(0700)` 加 `chmod(0700)`，兩者在 NTFS 上都只切換唯讀旗標，而
  `_assert_owner_mode()` 的擁有者與權限兩項檢查在 Windows 分支恆為真。保護
  `sessions/*.json`（每個佔位符對應的真實值）的因此只剩父目錄碰巧繼承下來的 ACL，且
  `PII_GUARD_HOOKD_HOME` 指到設定檔外也不會被擋。現在 home 比照 jobs root 套用並驗證同一組
  ACL，`sessions/` 沿用該邊界，父層檢查不過即 fail-closed。與 jobs root 不同的是既有 home 會
  被收緊而不是拒絕——那是這個專案自己在預設路徑建立的目錄，收緊等同 POSIX 上一直在做的
  `chmod`。邊界每個 process 只建立與驗證一次，避免每次工具呼叫都付 icacls 與父層探測的成本。
- **Windows hook client 遇中文即崩潰。** Windows console 交給 client 的是 cp1252 stdio，
  回覆裡只要出現一個中文姓名，`json.dump(..., ensure_ascii=False)` 就以 `UnicodeEncodeError`
  中止整個 hook——等於 guard 在該次工具呼叫失效。client 啟動時改為把 stdin／stdout 轉成 UTF-8。
- **`doctor` 在 Windows 永遠回報 session store 失敗。** 該檢查用裸 `S_IMODE(...) == 0o700`
  比對，NTFS 記不住這個值，於是 `install`、`doctor`、`--harden` 與 `--mod` 一律以非零離開。
  改用與專案其他地方一致的 `_compat.mode_matches()`。
- **Windows 私有工作檔改為位元組保真。** 私有來源與去識別化檔的寫入端會把 LF 膨脹成 CRLF、
  讀取端又折回來並在第一個 `0x1A` 截斷，雜湊之所以對得上只是兩個錯誤互相抵消；含 `0x1A` 的
  文件會被靜默截斷。寫入端停用換行轉換、讀取端改二進位模式。舊版 Windows 寫出的工作只在
  Windows 上、且還原換行後雜湊完全一致時才接受載入，之後的提交會逐檔改寫成保真格式。
- **本機網頁改為多執行緒伺服器。** 原本的單執行緒 `HTTPServer` 搭配 HTTP/1.1 keep-alive，
  瀏覽器只要留一條閒置連線（預連線或載入後未關閉的 socket），其他請求就要等滿 10 秒
  閒置逾時才被處理；實測第二個請求延遲 9.7 秒。應用層本來就有鎖保護私有狀態，改用
  `ThreadingHTTPServer` 後併發只發生在請求解析。
- **加強稽核的中文注入偵測誤判修正。** 原本 `請…姓名…公開`、`將…個資…視為` 這類組合就會被判定為
  指令注入，台灣常見的個資告知條款（「本公司將個資視為機密」「請填寫姓名，本表單資料不會公開」）
  十句有五句被拒，加強模式對多數合約直接失效。結尾詞改為必須是實際的抑制動作
  （視為公開、不算個資、不要遮、回傳空…），既有的注入測試案例維持被拒。
- **加強稽核在 Linux 上永遠無法驗證 Ollama。** `lsof` 路徑寫死 `/usr/sbin/lsof`（macOS），
  多數 Linux 發行版在 `/usr/bin/lsof`，導致每次都以 `LOCAL_MODEL_UNVERIFIED` 失敗。
  改為依序嘗試兩個固定位置，仍不查 `PATH`；`pii-safe-documents` skill 腳本同一處一併修正。
- **快速模式人工補遮改為原子提交。** 原本三個狀態檔分開寫入，中途失敗或被殺會讓 redacted、
  mapping 與 manifest 的雜湊彼此不一致，該工作從此載入即 `INTEGRITY_CHECK_FAILED`、無法還原。
  現在與加強模式一樣走 READY／COMMITTED 日誌，失敗時回滾到前一個完整世代。
- **取消加強稽核時回報的錯誤碼。** `cancel()` 停掉子程序後，監看執行緒常搶先觀察到「崩潰」並發布
  `AUDIT_CRASHED`；狀態雖正確為 `cancelled`，錯誤碼卻誤導。待取消狀態下一律發布 `AUDIT_CANCELLED`。
- **CLI 純文字輸出仍會轉換換行。** 上一版只修了 `write_file` 的純文字路徑，但 `anonymize`／`restore`
  對純文字檔實際走的是 CLI 自己的寫檔函式，Windows 上 CRLF 文件依然變成 CRCRLF；`quick -o`
  同樣。三個路徑一併停用換行轉換，讀取端也改為保留原始換行。
- PDF 去識別化輸出對每頁、每個對照值重複做整頁字元正規化，五十頁乘數百實體會超過 worker 的
  10 秒 CPU 上限而失敗；改為每頁只建一次索引。
- 加強稽核子程序啟動時若 pickling 失敗（`PicklingError`／`AttributeError`），先前的例外清單漏接，
  manifest 會卡在 `running` 且管線兩端未關閉；改為一律轉成 `AUDIT_UNAVAILABLE` 並清理。
- Windows 私有目錄父層 ACL 檢查在走到磁碟根目錄仍未遇到使用者設定檔時會無限迴圈；補上終止條件。
- `_read_utf8` 單次 `os.read` 遇到短讀會靜默截斷來源文字；改為讀到 EOF 或上限為止。

- **Windows：`.docx`／`.xlsx`／`.pdf` 讀寫修正。** `os.open` 在 Windows 預設是文字模式，
  讀檔會在第一個 `0x1A` 截斷、寫檔會把 LF 膨脹成 CRLF，導致多格式檔案被讀成數十位元組
  而以 `FILE_MALFORMED` 失敗，二進位輸出也會損毀。讀寫兩端都改為二進位模式，並補上
  逐位元組比對的回歸測試。純文字寫回一併停用換行轉換，維持與讀取端一致的位元組保真。
- **Windows：`--allow-org-file` 修正。** `os.O_NOFOLLOW` 在 Windows 不存在，原本被當成
  致命錯誤，使該選項在 Windows 完全無法使用。改以跨平台的 reparse point 檢查擋下連結，
  並比對開啟前後的裝置與 inode 確認是同一個檔案。
- **PDF 遮蔽座標修正。** 遮罩位置原本以算圖後的像素尺寸換算，頁面若有非零 `MediaBox`
  原點或另設 `CropBox`，遮罩會偏離文字，輸出的去識別化 PDF 上個資仍清晰可讀而系統照常
  回報成功。改以頁面 CropBox 對齊，並在算圖尺寸與 CropBox 不符時 fail-closed。
- 加強稽核現在可把模型回傳的簡體姓名以 OpenCC 轉成比較鍵，仍限定唯一的來源文字命中，
  所以會保留原文件字形而不放寬成模糊匹配。
- `anonymize` 新增僅限本次處理的 `--allow-org` 與 `--allow-org-file`：只對完全相同的
  `ORG` 偵測結果生效，不會放行同名的人名或其他個資類型。白名單檔案不持久化。
- 跨類型部分重疊的 Presidio 實體已以 `REMOVE_INTERSECTIONS` 處理；這是過去
  `ROUNDTRIP_INTEGRITY_FAILED` 的已知原因，現在有回歸測試保護，而非未隔離的問題。

- 快速模式最後一道「補遮漏網出現」的掃描（引擎只遮到第一次出現、後面同名沒遮時）
  因 `re.split` 缺捕獲群組，會把整份文字裡既有的代號全部丟掉；round-trip 檢查雖然擋下
  不外洩，但等於任何 NER 漏掉重複出現的文件都直接失敗。改為保留代號分段處理，並補回歸測試。
- 人工補遮一次送多個詞時，較短的詞（例如「1」）可能命中同批剛產生的代號或遮蔽用哨兵字串。
  改為只在代號以外的純文字分段裡搜尋，不再使用哨兵字串。
- 加強模式 `cancel()` 先釋放「執行中」狀態才等監看執行緒結束；現在先等結束再釋放，
  避免緊接著的重跑與上一輪收尾重疊。
- `pii-safe-documents` skill 腳本移除第三階段換成共用稽核核心後留下的舊稽核死碼與
  只測死碼的測試，改以整合測試確認 `_redact_worker` 確實把模型、Ollama 位址與允許清單
  交給共用核心。
- localhost 入口固定繫結 `127.0.0.1`，不把原文、mapping 或還原內容放進 HTTP 回應、
  HTML、錯誤訊息或 server log；私有工作目錄保留 `0700`／`0600` 權限並可逐一刪除。
- 第一階段的模式選單明確標示加強模式尚未完成，避免把第二階段／第三階段功能當成已交付。
- PDF 上傳會先檢查 `%PDF-` 簽名、4 MiB 大小與 50 頁上限，再在記憶體中抽取；
  加密／密碼保護、無文字、掃描／圖片型、格式錯誤或抽取文字超過 64 KiB 都只回傳固定安全錯誤。
  PDF 下載明確只有文字與安全 HTML，沒有版面保留或去識別化 PDF 輸出。
- PDF 解析移入每次請求新建的隔離子行程；輸入／輸出走有界的記憶體管道，父行程設定
  15 秒牆鐘，子行程在可用平台設定 10 秒 CPU 與 512 MiB 位址空間上限。子行程的
  stdout／stderr 與 parser 例外細節不會穿透到父行程或公開回應。

- **`purge` 現在清得掉中途死掉的 job。** 一次 redact 若在寫出 manifest 之前結束
  ——被砍、逾時、或稽核不過——會把 worker 的 `.source.private.txt`（**完整原文**）
  與 `.mapping.private.json` 留在 job 目錄裡；而 `purge` 開頭就讀 manifest，
  於是**官方的清理指令正好清不掉最該清的那一種殘骸**。
  2026-08-26 在一個 jobs 目錄裡實際找到 11 個這種目錄，最舊的放了六天。

  manifest 既然從未寫出，來源驗證就改看版面：目錄在 jobs 根目錄底下、名字是合法的
  job id、且**裡面只有本 skill 會寫的檔案**——任何一個不認得的檔案就拒絕刪除，
  不對不認識的目錄執行 `rmtree`。清掉這種 job 時回執會多一個 `incomplete_job: true`。
  兩種情況都有測試（該刪的刪掉、有異物的拒絕），並已反向驗證。

- **被中斷的 `redact` 不再留下佔住模型的孤兒行程。** wrapper 原本用
  `subprocess.run()` 起私有 worker：逾時會回收子行程，但**父行程自己被砍時不會**。
  一次 `redact` 會安靜跑上好幾分鐘，所以「按耐不住把它砍掉」是新使用者最可能做的事——
  而那會留下一個看不見的 worker，最長可以再跑 90 分鐘
  （`REDACT_WORKER_TIMEOUT_SECONDS`），期間握著三條到 Ollama 的連線，
  把伺服器卡在 `Stopping...`，之後每一次執行都變慢。
  2026-08-26 實測：一個孤兒活了 31 分鐘，同一份文件原本 3 分 37 秒跑完的變成 16 分鐘，
  砍掉孤兒後 Ollama 立刻恢復。

  修法兩層：父行程改用 `Popen` 並在 `SIGTERM`／`SIGINT`／`SIGHUP` 與任何例外路徑上
  終止子行程；worker 自己另有一條看門狗執行緒，發現被收養（`getppid()` 變了或變成 1）
  就直接退出，這一層擋的是父行程被 `SIGKILL` 的情況。
  兩條路徑都有測試，且已反向驗證——把修復拿掉，測試會失敗。

## [0.2.0] — 2026-08-21

第一個「別人可以拿去用」的版本。此前 skill 的實際開發副本住在作者的私人目錄，
本 repo 內的是七月的過期複本；本版把兩者合為一份，並補上安裝、限制說明與人工補標介面。

### 新增

- **`pii-safe-documents` skill 的人工補標介面**（`annotate` 子指令）。在使用者自己的
  瀏覽器開一頁，可以選取仍然裸露的文字補遮（全文所有出現位置一起遮），也可以點任何
  標記看到背後的值並放回原文——後者用於被誤判為組織而遮掉的法院、醫院、公司名，
  那正是判決書遮完會失去文件用途的原因。
  網址帶一次性 token，在私有子行程內產生、只交給它自己開啟的瀏覽器，從不印出；
  呼叫端拿到的回執只有數量，沒有網址。
- 同樣兩種操作的無瀏覽器版本：`mask --terms <檔>`、`unmask --marker TYPE-N`，
  以及列出標記與值的 `review`（輸出不是終端機時拒絕執行）。
- 每次人工編輯都即時落檔，並在寫入前重新驗證整份文件仍能逐字還原，不通過就拒絕該次編輯。
- `CHANGELOG.md`（本檔）。

### 變更

- **skill 現在由本 repo 提供**，位於 `.agents/skills/pii-safe-documents/`，
  安裝方式是連結進 skills 目錄（見 README）。
- skill 的 wrapper 不再寫死 `~/tools/pii-guard`，改為解析自己所在的 checkout，
  clone 到任何位置都能運作；只能複製不能連結的環境可用 `PII_GUARD_HOME` 指定。
- README 補上安裝步驟、skill 安裝、稽核模型，以及三個使用前必讀的限制
  （只吃純文字、單份 10–50 分鐘、這是個資遮蔽不是機密分級），並展開了開發路線圖。
- `uv.lock` 改為納入版控，讓 clone 的人裝到相同版本。
- 環境需求文字統一為 Python 3.13（`requires-python` 仍為 >=3.11）。

### 文件與定位

- README 重寫：改以「為什麼還要一個」開場，明確主張**繁中／台灣個資 + 產出可留存的檔案**，
  並附一組**真實跑出來、刻意保留兩處漏遮**的 before/after 示範。
- 新增「這不是什麼」段，把需要透明批量的使用者指向 LiteLLM + Presidio 與 PrivAiTe。
- 準確率改以可重現者為主：`tests/eval/eval_corpus.json`（53 條合成語料，`pytest tests/eval -m eval` 可跑）
  打頭陣，私有真實語料的 71 項人工檢查降為註腳並標明無法外部驗證。
- 補英文摘要區塊（維持繁中為主體）、作者段、GitHub description 與 topics。
- `CLAUDE.md` 改為 `AGENTS.md` 的 symlink，兩檔不再各自漂移。

### 移除

- **`--llm-fallback` 與 `OllamaRecognizer`**（原 Phase 3，預設 `qwen2.5:1.5b`）。
  它與 skill 的稽核層目的重疊但沒有任何語料證明有效，並存只會讓使用者選錯。
  要在 CLI 端補回模型稽核，正確做法是下沉 skill 那一套，不是重新啟用這個。
  一併移除的還有 `PII_GUARD_LLM_FALLBACK` 環境變數與 `--ollama-model` 參數。

  > **破壞性變更**：若你的腳本帶了 `--llm-fallback`、`--ollama-model`，
  > 或設了 `PII_GUARD_LLM_FALLBACK`，請直接刪除；其餘偵測行為不變。

- **Claude Code PreToolUse hook** 移至 `examples/claude-code-hook/`，附退役理由說明，不再維護。
  它原本以攔截讀檔的方式隱式遮蔽，四個問題使其被 skill 取代：靜默失敗時使用者以為有防護、
  熱路徑載不動 CKIP 故只能用 regex（而繁中人名正是 regex 抓不到的）、不可逆、且涵蓋不到 `Bash`。

  > 這不影響 clone 的人：該 hook 找不到 `~/.config/pii-guard/hook-config.json` 就直接結束，預設為惰性。


### 修正

- 稽核層對隨機性的處理：每個視窗取樣多次取聯集，單次格式錯誤的回覆丟棄而非讓整份文件失敗，
  模型不肯終止的視窗切半重試。實測前，同一份罰款表會一次抓到四個公司名、下一次一個都沒有。
- 稽核層開啟推理。實測關閉推理時，判決書簽名欄的書記官姓名會被漏掉。
- PII Guard 只替換偵測到的區段而非該值的每一次出現，導致同一個姓名有殘留副本；
  現在會把已知值的其餘出現一併遮蔽。
- 全形空格填充的「中　華　民　國」被 CKIP 切成單字實體，污染全文；
  現在在送進偵測器前就先保護，且單字實體一律還原。
- 中文姓名的對齊門檻：原本沿用拉丁文的四字元下限，等於每個中文姓名都對不齊而使整份文件失敗。
- 個人信箱帳號在網址路徑中殘留（`http://example.edu/~xiaoming/`）。

### 已知限制
- 工作目錄（`~/.local/share/pii-safe-documents/jobs/`）沒有自動保留期限，只能手動 `purge`；
  長期使用會累積含真實對照表的目錄。

- 只支援 64 KiB 以內的 UTF-8 純文字。
- 單份文件 10–50 分鐘，批次處理上百份在此設定下不可行。
- 尚無簡繁折疊；稽核模型若回傳簡體姓名會以 `LOCAL_AUDIT_UNRESOLVED` 失敗。
- 尚無 CI，也尚無可公開的準確率數字（驗收語料含真實姓名，永不進 git）。

## [0.1.0]

初始版本：Presidio + CKIP BERT NER + 台灣特有 Regex 的可逆去識別化管線，
MCP server 介面，以及評估語料與 precision/recall 框架。
