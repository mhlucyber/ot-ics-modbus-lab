# OT/ICS 安全實作與分析：Modbus TCP 感測值竄改、Zeek 暫存器語意規則偵測與威脅驅動風險重估

**Author**: MH.Lu  
**Date**: 2026-11-30  

本儲存庫為同名技術報告的公開實作與重現環境，收錄模擬現場物理設備、OpenPLC Runtime 4.4.0 專案設定、FUXA HMI 匯出檔、三代 Zeek 偵測規則、實測封包（`run.pcap`）與對照日誌（`sample_logs/`）。

> **使用範圍與免責聲明（Authorized Lab Use Only）**  
> 本儲存庫的程式碼與測試腳本（特別是 `modbus_ops.py`）僅供隔離虛擬實驗環境、資安防禦研究與偵測規則驗證使用，嚴禁在未經明確書面授權的真實工控系統、公用設施或第三方網路執行。水池與抽水機均為軟體模擬模型，非實際工業設備。本專案依現狀（AS IS）提供，程式碼與設定詳見 [LICENSE](LICENSE)、封包與日誌授權詳見 [DATA_LICENSE](DATA_LICENSE)，安全政策詳見 [SECURITY.md](SECURITY.md)（英文）。

---

## 一、實驗架構與軟體版本

本實驗於隔離 Docker 虛擬網段 `otnet`（`172.30.0.0/24`，Linux 橋接介面 `br-otlab`）中建置。實驗時容器時間即為 UTC；下列重現指令另以 `-e TZ=UTC` 明確指定，確保輸出時間不受本機時區影響。

```text
[field 172.30.0.10] <-- FC3 讀 HR0 / FC5 寫 Coil 0 --> [plc 172.30.0.20] <-- FC1 / FC3 唯讀 --> [fuxa .30 / hmi .31]
```

| 元件 | 版本 / 映像固定資訊 | 角色說明 |
|---|---|---|
| 主機環境 | Kali Linux（Kernel `7.1.5`，2026-11-28 查詢）、Docker `28.5.2` | 容器執行與 `br-otlab` 封包側錄（需 Linux 主機） |
| 模擬容器（`otlab-py`） | `python:3.12-slim` + `pymodbus==3.6.9` | 常駐：`field`（`.10`）、`hmi`（`.31`）；一次性測試：工程師站（`.40`）、攻擊者（`.66`） |
| PLC 控制核心 | OpenPLC Runtime `4.4.0`（`ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba`） | 開源軟體 PLC，執行 IEC 61131-3 ST 遲滯邏輯（內部掃描週期 `20 ms`、Modbus 輪詢 `500 ms`） |
| PLC 開發工具 | OpenPLC Editor `4.4.0`（桌面版） | 編譯並透過 HTTPS REST API（`8443`）上傳 `openPLC_DEMO1/` |
| 圖形化 HMI | FUXA（容器內 `package.json` 版本 `1.3.6-3098`，實測映像 `frangoteam/fuxa@sha256:c2d8d718d0398e07396512a4eb347a34402d35c2e1f141bf2675f80408864a31`） | SCADA/HMI 監控介面（匯入 `fuxa-project.json`） |
| 網路入侵偵測 | `zeek/zeek:9.0.1`（指定 `TZ=UTC`） | 離線解析 `run.pcap` 並執行 `detect_writes.zeek` 三代規則 |

> **物理模型說明（`field_device.py`）**：每秒自然進水 `+1 cm/s`，抽水機運轉時再 `-3 cm/s`（淨降幅 `-2 cm/s`）；水位 ≥ 200 cm 觸發溢流；進水口位於 `5 cm`，水位 ≤ 5 cm 且抽水機持續運轉達 `15` 秒觸發永久性「抽水機過熱毀損」。  
> **實測封包雜湊值**：`run.pcap` SHA-256 為 `ee0410a5d91db732a16e8ae1e1c8a3273e208dc5f269c015b21a67328b48ff10`。

---

## 二、快速重現（第一層：離線重跑 Zeek 規則驗證報告數字）

無須架設完整工控容器，只要本機安裝 Docker 即可直接以 `run.pcap` 與 `detect_writes.zeek` 重現報告第三節的所有統計結果。**執行時請務必加上 `-e TZ=UTC`**（`run.pcap` 本身不含時區資訊，未指定時將依本機時區顯示，例如台灣 UTC+8 會快 8 小時）。

### 1. 規則 v1（IP 白名單 + FC5 / FC6 / FC15）

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek
```

* **預期結果**：stdout 共輸出 **9 行** `[ALERT]`（7 TP + 2 筆工程師站維護誤報；漏報 FC16 與 PLC 主機遭入侵攻擊）；產出之 `notice.log` 留存 **6 筆**（v1 鍵值含寫入值）。

### 2. 規則 v2（新增 FC16 多暫存器寫入監控）

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T
```

* **預期結果**：stdout 共輸出 **11 行** `[ALERT]`（9 TP + 2 筆工程師站維護誤報；補齊 `15:14:02 UTC` 的 2 筆 FC16）；產出之 `notice.log` 留存 **8 筆**。
* **驗證 PLC 遭入侵仍漏報（預期回傳 `0`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T \
  | grep -c "src=172.30.0.20.*fc=6"
```

### 3. 規則 v3（由正常通訊基準線歸納之暫存器語意規則）

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek \
  OTLab::watch_multi=T OTLab::watch_sensor_writes=T
```

* **預期結果**：
  * stdout 共輸出 **12 行**告警（12 TP / 0 FP）：檢出 `172.30.0.20`（PLC IP）對 `HR0`/`HR1` 的 3 筆異常寫入，並消除 `172.30.0.40`（工程師站）之 2 筆誤報。
  * **結構化日誌 `notice.log` 僅留存 4 筆（其餘 8 筆遭抑制）**：腳本 v3 自訂之 `$identifier` 鍵值為 `cat(c$id$orig_h, "sensor", reg)` 與 `cat(c$id$orig_h, "config", reg)`（已含來源 IP 與暫存器編號，但未含寫入值與功能碼），搭配 Zeek 預設 `3600` 秒 `$suppress_for` 抑制時間後，同一來源於 1 小時內再次寫入同一暫存器即不會再寫入 `notice.log`。最終僅留存 `15:01:50 UTC`（`.66` → HR1/HR0）與 `15:14:51 UTC`（`.20` → HR1/HR0）共 4 筆；遭抑制的 8 筆包含攻擊二（2 筆）、FC16 繞過（2 筆）、攻擊者復原（3 筆）與 PLC 來源復原（1 筆），可對照 `sample_logs/notice.log`。
* **驗證檢出 PLC 來源之高風險感測值竄改（預期回傳 `1`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_sensor_writes=T \
  | grep -c "ALERT-HIGH.*src=172.30.0.20"
```

* **驗證取消預設抑制時間後 `notice.log` 完整留存全部 12 筆**：

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek \
  OTLab::watch_sensor_writes=T Notice::default_suppression_interval=0secs

grep -cv '^#' notice.log
```

> *註：上述指令會在當前目錄產生新的 `./notice.log`（已被 `.gitignore` 忽略），不會覆蓋 `sample_logs/notice.log`（保留預設抑制 4 筆對照檔）。*

### 4. 重現 `modbus.log` 通訊基準線統計

```bash
# 可直接統計上方重跑產生的 ./modbus.log，或改用隨附的 sample_logs/modbus.log 對照
docker run --rm -i zeek/zeek:9.0.1 \
  zeek-cut id.orig_h id.resp_h func < modbus.log | sort | uniq -c
```

* 說明：`modbus.log` 將每次交易的請求（REQ）與回應（RESP）分開記錄為兩列，因此表 2 之筆數為 `modbus.log` 列數（例如 PLC 正常輪詢 FC3 3,625 列＝1,813 請求＋1,812 回應，於 908 秒內約每秒 2 次，對應 500 ms 輪詢週期；缺少的 1 筆回應為 `15:12:33 UTC` 重啟時中斷之請求）。

---

## 三、實測操作時序表與情境對照（UTC）

下表完整記錄 `2026-11-27` 實驗過程與封包錄製區間（`run.pcap` 範圍：`15:00:21`–`15:15:29 UTC`）的事件時序，可與 `sample_logs/field_log_20261127_1406_1516_utc.txt`、`sample_logs/hmi_log_20261127_1406_1516_utc.txt` 及報告內截圖逐秒對照。

| 時間（UTC） | 來源角色 / 操作主體 | 執行動作 / 事件說明 | 報告對應位置 |
|---|---|---|---|
| `14:06:33` | 本機維運 | 執行 `sudo docker restart field` 重置實際水位為 120 cm（`14:07–14:09` 觀察正常遲滯循環） | 第一節（圖 5 正常控制循環） |
| `15:00:21` | 本機側錄 | 啟動 `tcpdump` 開始錄製 `run.pcap` | 封包側錄起點 |
| `15:01:17` | 攻擊者（`.66`） | `modbus_ops.py recon`（FC1／FC3 唯讀偵察） | 第二節前置偵察（圖 7） |
| `15:01:50` | 攻擊者（`.66`） | `modbus_ops.py attack`（FC6 寫 `HR1=65535`、`HR0=90`） | 情境一：攻擊一（圖 8） |
| `15:03:04` | 現場物理模型 | 實際水位達 `200 cm` 觸發溢流（HMI 持續顯示 `90 cm` 正常） | 情境一實體後果（圖 9、圖 10） |
| `15:05:31` | 攻擊者（`.66`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`） | 攻擊一後復原（計入非授權寫入） |
| `15:07:52` | 攻擊者（`.66`） | `modbus_ops.py overdrive`（FC6 寫 `HR1=65535`、`HR0=160`，當時實際水位 `115 cm`） | 情境二：攻擊二（圖 11、圖 12） |
| `15:08:47` | 現場物理模型 | 實際水位降至 `5 cm`（進水口高度），開始累計乾抽秒數（`1s`）；`15:08:50` 抽乾至 `0 cm`（`4s`） | 情境二乾抽起點（`field_log`） |
| `15:09:01` | 現場物理模型 | 連續乾抽達 `15 s`，觸發永久性「抽水機過熱毀損」；`15:09:02` 起水位以 `+1 cm/s` 回升 | 情境二實體毀損（圖 13） |
| `15:11:53` | 攻擊者（`.66`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`；取樣恢復但抽水機仍處永久毀損態） | 攻擊二後復原（計入非授權寫入） |
| `15:12:01–15:12:02` | HMI / 現場物理模型 | 現場在 `15:12:01` 回報水位達 `180 cm`，文字 HMI 在 `15:12:02` 觸發「高水位警報」（仍顯示抽水機運轉）；`15:12:21` 實際水位達 `200 cm` 發生二次溢流 | 情境二複合溢流實證（`field_log`／`hmi_log`） |
| `15:12:33` | 本機維運 | `sudo docker restart field`（`172.30.0.10` 送出 TCP RST 中斷 732.25 秒長連線，清除永久毀損狀態並重置水位為 `120 cm`） | 環境重置進入偵測測試階段 |
| `15:13:17` | 工程師站（`.40`） | `modbus_ops.py maint`（FC6 寫 `HR1=5`，合法維護） | 工程師站維護（v1/v2 誤報測試） |
| `15:13:44` | 工程師站（`.40`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`） | 工程師站復原（v1/v2 誤報測試） |
| `15:14:02` | 攻擊者（`.66`） | `modbus_ops.py --fc16 attack`（FC16 寫 `HR1=65535`、`HR0=90`） | FC16 多暫存器寫入繞過測試 |
| `15:14:31` | 攻擊者（`.66`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`） | FC16 測試後復原（計入非授權寫入） |
| `15:14:51` | PLC 命名空間（`.20`） | `--network container:plc` 執行 `modbus_ops.py attack` | 模擬 PLC 主機遭入侵攻擊 |
| `15:15:17` | PLC 命名空間（`.20`） | `--network container:plc` 執行 `modbus_ops.py restore` | PLC 遭入侵測試後復原 |
| `15:15:29` | 本機側錄 | 停止 `tcpdump`（共錄得 `19,182` 筆純 Modbus TCP 封包） | 封包側錄終點 |

> **腳本輸出用語註記**：`modbus_ops.py` 的終端機輸出字串保留實驗當下的「保持寄存器」寫法，未事後改寫，以維持程式碼與報告截圖（圖 8、圖 11）完全一致。

---

## 四、從零重建完整實驗環境（第二層重現）

> **環境需求**：於 `br-otlab` 橋接介面直接側錄封包需在 **Linux 主機**（含執行於虛擬機器中的 Linux）操作；macOS／Windows Docker Desktop 亦可啟動容器與執行攻擊測試，但須改於容器網路命名空間內側錄。

### 步驟 1：建置與啟動核心容器

> **前置需求與注意事項**：
> * 使用 Docker Compose 重建需具備 **Docker Compose v2**（`docker compose` 子指令）；若於 **Debian／Kali** 主機遇到 `unknown shorthand flag: 'd'`，可先執行 `sudo apt install docker-compose`（或安裝 Compose v2 外掛）。
> * 方式 A 與方式 B **請擇一使用**。若主機先前已手動執行 `docker network create ... otnet` 建立同名網路（非 Compose 建立），Compose 嘗試建立或接管同名網路時可能因標籤不符而停擺，切換前請先清理舊容器與 `otnet` 網路；亦可在 GitHub Actions（`.github/workflows/compose-test.yml`）於全新環境驗證 4 個容器能否順利建置與啟動。

#### 方式 A：使用 Docker Compose（建議）

```bash
docker compose build
docker compose up -d
docker ps --format "table {{.Names}}\t{{.Status}}"
```

#### 方式 B：手動以 Docker CLI 啟動（與實驗當時操作方式一致）

```bash
# 1. 建立固定網段與橋接介面名稱
docker network create --subnet 172.30.0.0/24 \
  -o com.docker.network.bridge.name=br-otlab otnet

# 2. 建置 Python 模擬映像檔
docker build -t otlab-py .

# 3. 啟動現場設備、OpenPLC Runtime 4.4.0、FUXA、文字版 HMI
docker run -d --name field --network otnet --ip 172.30.0.10 -e TZ=UTC \
  otlab-py python3 -u field_device.py

docker run -d --name plc --network otnet --ip 172.30.0.20 -e TZ=UTC \
  -p 127.0.0.1:8443:8443 \
  --cap-add=SYS_NICE --cap-add=SYS_RESOURCE --cap-add=NET_BIND_SERVICE \
  -v openplc-runtime-data:/var/run/runtime \
  ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba

docker run -d --name fuxa --network otnet --ip 172.30.0.30 -e TZ=UTC \
  -p 127.0.0.1:1881:1881 \
  frangoteam/fuxa@sha256:c2d8d718d0398e07396512a4eb347a34402d35c2e1f141bf2675f80408864a31

docker run -d --name hmi --network otnet --ip 172.30.0.31 -e TZ=UTC \
  otlab-py python3 -u hmi_console.py --plc 172.30.0.20
```

### 步驟 2：透過 OpenPLC Editor 4.4.0 初始化並上傳控制邏輯

1. 安裝並開啟 **OpenPLC Editor 4.4.0**，載入本儲存庫的 `openPLC_DEMO1/` 專案資料夾（本機基底映像為 `python:3.12-slim` 搭配 `pymodbus==3.6.9`）。
2. 連線目標指向 `127.0.0.1:8443`（HTTPS 自簽憑證由 Editor 自動處理）。
3. **首次初始化建帳**：全新 Runtime 啟動後，於 Editor 介面建立首位管理員帳號與密碼（本儲存庫不含預設密碼；首位建帳後管理 API 均受 JWT 身分鑑別保護）。
4. 執行 **Compile & Transfer** 編譯上傳，並點擊 **Start PLC** 確認進入 `RUNNING` 狀態（內部掃描週期 `20 ms`、Modbus 輪詢 `500 ms`）。

### 步驟 3：匯入 FUXA HMI 畫面

1. 於瀏覽器開啟 `http://127.0.0.1:1881` 進入 FUXA 編輯器。
2. 選擇 **Project → Open / Import** 匯入本儲存庫根目錄的 `fuxa-project.json`（已設定連線 `172.30.0.20:502`、保持暫存器位址 1 與線圈位址 1）。
3. 切換至監控畫面，可搭配 `docker logs -f field` 與 `docker logs -f hmi` 觀察正常遲滯循環。

### 步驟 4：側錄封包並依序重跑測試情境

> 注意：以下攻擊與復原指令**請勿一次整段複製執行**；送出攻擊後須依註解等待現場物理模型演化，再執行 `restore` 復原。

```bash
# 終端機 A（Linux 主機）：側錄 br-otlab 上之 Modbus TCP 流量
sudo tcpdump -Z root -i br-otlab -w ./run_new.pcap tcp port 502
```

```bash
# 終端機 B：1) 前置唯讀偵察
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 recon
```

```bash
# 2) 攻擊一：偽造低水位 90 cm
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack

# → 請等待約 75～90 秒，於 docker logs -f field 觀察實際水位超過 200 cm 溢流後，再執行復原：
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
```

```bash
# 3) 攻擊二：偽造高水位 160 cm
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 overdrive

# → 請等待約 70～120 秒（視起始水位而定），觀察水池抽乾至 0 cm 並連續乾抽達 15 秒觸發過熱毀損後，再執行復原與容器重置：
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
docker restart field
```

```bash
# 4) 工程師站合法維護與復原（中間間隔約 20～30 秒）
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 maint
sleep 25
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 5) 攻擊者改用 FC16 寫入繞過與復原
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 --fc16 attack
sleep 25
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 6) 模擬 PLC 主機遭入侵（共用 plc 容器網路命名空間，來源 IP 為 172.30.0.20）
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack
sleep 25
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
```

---

## 五、儲存庫檔案清單（共 26 檔）

| 檔案 / 目錄 | 說明 | 授權 |
|---|---|---|
| `Dockerfile` / `docker-compose.yml` | 實驗容器映像檔與快速部署設定 | MIT |
| `field_device.py` | 現場設備模擬（水位物理模型與乾抽過熱毀損模型） | MIT |
| `hmi_console.py` | 文字版 HMI 輪詢用戶端 | MIT |
| `modbus_ops.py` | 隔離實驗用 Modbus 偵察、偽造與維護測試腳本 | MIT |
| `detect_writes.zeek` | Zeek 三代偵測規則（v1 白名單／v2 FC16／v3 暫存器語意規則） | MIT |
| `openPLC_DEMO1/` | OpenPLC Editor 4.4.0 原始專案檔（`project.json`、`main.st`、Modbus Master/Server 設定；不含 `build/` 建置目錄與編譯輸出檔） | MIT |
| `fuxa-project.json` | FUXA HMI 專案匯出檔 | MIT |
| `run.pcap` | 實測 Modbus TCP 封包（經典 libpcap v2.4，19,182 筆純內網封包，無主機 metadata） | CC BY 4.0 |
| `sample_logs/` | Zeek 輸出日誌（`conn.log`、`modbus.log`、`notice.log`、`packet_filter.log`）與裁切至實驗時段（`2026-11-27 14:06:33–15:16:00 UTC`）之現場／HMI 容器逐秒紀錄 | CC BY 4.0 |
| `README.md` / `SECURITY.md` | 專案說明（中文）與安全政策（英文） | MIT |
| `.github/workflows/compose-test.yml` | GitHub Actions 自動化驗證 4 個容器建置與啟動之工作流程設定 | MIT |
| `LICENSE` / `DATA_LICENSE` | 程式碼授權（MIT）與資料集授權（CC BY 4.0 官方全文） | — |

---

## 六、授權與第三方聲明

* **程式碼、設定與說明文件**（`*.py`、`*.zeek`、`Dockerfile`、`docker-compose.yml`、`openPLC_DEMO1/`、`fuxa-project.json`、`README.md`、`SECURITY.md`）：採用 **MIT License**（Copyright © 2026 MH.Lu），詳見 [LICENSE](LICENSE)。
* **實驗封包與日誌資料**（`run.pcap`、`sample_logs/`）：採用 **Creative Commons Attribution 4.0 International（CC BY 4.0）**，詳見 [DATA_LICENSE](DATA_LICENSE)；引用時請署名 `MH.Lu` 並附上本儲存庫網址。
* **技術報告 PDF**：保留所有權利（All Rights Reserved）。報告 PDF 不存放於本儲存庫，隨求職文件提供；授權收件人與面試審閱者閱讀、下載、為審閱評估目的列印與分享連結，未經授權不得公開轉載或作商業用途。
* **第三方開源軟體**：本實驗使用之開源軟體（OpenPLC Runtime / Editor 採 GPLv3、FUXA 採 MIT、Zeek 採 BSD-3-Clause、pymodbus 採 BSD-3-Clause）各自遵循其原專案授權條款。
* **MITRE ATT&CK® 聲明**：MITRE ATT&CK® 為 The MITRE Corporation 之註冊商標。© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
