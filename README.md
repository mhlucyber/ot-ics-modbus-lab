# OT/ICS Modbus TCP 感測值詐欺與 Zeek 行為基準偵測實驗室

**Author**: MH.Lu  
**Date**: 2026-11-29  

本儲存庫為工控資安研究報告《**OT/ICS 安全實作與分析：Modbus TCP 感測值詐欺、Zeek 行為基準偵測與威脅驅動風險重估**》之完整實驗重現資料集與程式碼，包含模擬現場物理設備、OpenPLC Runtime v4 專案檔、FUXA HMI 匯出檔、三代 Zeek 偵測規則、實測封包（`run.pcap`）與對照日誌（`sample_logs/`）。

> **使用範圍與免責聲明（Authorized Lab Use Only）**  
> 本儲存庫之程式碼與測試腳本（特別是 `modbus_ops.py`）**僅供隔離虛擬實驗環境、資安防禦研究與偵測規則驗證使用**。嚴禁在未經明確書面授權之真實工業控制系統、公用設施或第三方網路上執行。使用者須自行承擔未授權使用所衍生之一切法律與安全責任。詳細安全指引請見 [SECURITY.md](SECURITY.md)。

---

## 一、實驗架構與軟體版本

本實驗於隔離 Docker 虛擬網段 `otnet`（`172.30.0.0/24`，Linux 橋接介面 `br-otlab`）中建構，所有時間紀錄與封包分析皆統一採用 **`TZ=UTC`**。

```text
[field 172.30.0.10] <-- FC3 讀 HR0 / FC5 寫 Coil 0 --> [plc 172.30.0.20] <-- FC1 / FC3 唯讀 --> [fuxa .30 / hmi .31]
```

| 元件 | 實測版本 / 映像固定資訊 | 角色說明 |
|---|---|---|
| 主機環境 | Kali Linux（kernel `7.1.5`）、Docker `28.5.2` | 容器執行與 `br-otlab` 封包側錄（需 Linux 主機） |
| 模擬容器（`otlab-py`） | `python:3.12-slim` + `pymodbus==3.6.9` | `field`（`.10`）、`hmi`（`.31`）、工程師站（`.40`）、攻擊者（`.66`） |
| PLC 控制核心 | OpenPLC Runtime v4（`ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba`） | 執行 IEC 61131-3 ST 遲滯邏輯（內部掃描週期 `20 ms`、Modbus 輪詢 `500 ms`） |
| PLC 開發工具 | OpenPLC Editor `4.4.0` | 編譯並透過 HTTPS REST API（`8443`）上傳 `openPLC_DEMO1/` |
| 圖形化 HMI | `frangoteam/fuxa:1.3.6-3098` | SCADA/HMI 監控介面（匯入 `fuxa-project.json`） |
| 網路入侵偵測 | `zeek/zeek:9.0.1`（環境變數 `TZ=UTC`） | 離線解析 `run.pcap` 並執行 `detect_writes.zeek` 三代規則 |

> **物理模型說明（`field_device.py`）**：每秒自然進水 `+1 cm/s`，抽水機運轉時抽水 `-3 cm/s`（**淨 `-2 cm/s`**）；水位 ≥ 200 cm 觸發溢流；進水口位於 `5 cm`，水位 ≤ 5 cm 且抽水機持續運轉達 `15` 秒觸發永久性「抽水機過熱毀損」。

---

## 二、快速重現（第一層：離線重跑 Zeek 規則驗證報告數據）

無須架設完整工控容器，只要本機安裝 Docker 即可直接以本儲存庫的 `run.pcap` 與 `detect_writes.zeek` 逐行重現報告第三節的所有數字。**請務必指定 `-e TZ=UTC`**，否則輸出時間將依本機時區偏移（例如台灣 UTC+8 會差 8 小時）。

### 1. 規則 v1（IP 白名單 + FC5 / FC6 / FC15）

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek
```

* **預期結果**：stdout 共輸出 **9 行** `[ALERT]`（7 TP + 2 筆工程師維護誤報；漏報 FC16 與 PLC 淪陷攻擊）。

### 2. 規則 v2（新增 FC16 多寄存器寫入監控）

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T
```

* **預期結果**：stdout 共輸出 **11 行** `[ALERT]`（9 TP + 2 筆工程師維護誤報；補齊 `15:14:02 UTC` 的 2 筆 FC16）。
* **驗證 PLC 淪陷仍漏報（預期回傳 `0`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T \
  | grep -c "src=172.30.0.20.*fc=6"
```

### 3. 規則 v3（寄存器語意行為基準）

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek \
  OTLab::watch_multi=T OTLab::watch_sensor_writes=T
```

* **預期結果**：
  * stdout 共輸出 **12 行**告警（12 TP / 0 FP）：檢出 `172.30.0.20`（PLC IP）對 `HR0`/`HR1` 的 3 筆異常寫入，並消除 `172.30.0.40`（工程師站）之 2 筆誤報。
  * **結構化日誌 `notice.log` 僅留存 4 筆**：因 Zeek `NOTICE` 預設 `3600` 秒抑制視窗與固定 `$identifier`，同來源發動之攻擊二（`15:07:52 UTC`）與 FC16 繞過（`15:14:02 UTC`）未再寫入 `notice.log`（可對照 `sample_logs/notice.log`）。
* **驗證檢出 PLC 來源之高危感測值竄改（預期回傳 `1`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD":/w -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_sensor_writes=T \
  | grep -c "ALERT-HIGH.*src=172.30.0.20"
```

### 4. 重現 `modbus.log` 流量行為基線統計

```bash
docker run --rm -i zeek/zeek:9.0.1 \
  zeek-cut id.orig_h id.resp_h func < sample_logs/modbus.log | sort | uniq -c
```

---

## 三、實測操作時序表與情境編號對照（UTC）

下表完整記錄 `2026-11-27` 實驗錄製窗口（`run.pcap` 範圍：`15:00:21`–`15:15:29 UTC`）內的所有操作事件，可與 `sample_logs/field_log_20261127_1406_1516_utc.txt`、`sample_logs/hmi_log_20261127_1406_1516_utc.txt` 及報告內截圖逐秒對照。

| 時間（UTC） | 來源角色 / 操作主體 | 執行動作 / 事件說明 | 報告對應情境 |
|---|---|---|---|
| `14:06:33` | 本機維運 | `docker restart field`（重置水位至 120 cm，錄製正常循環驗證） | 第一章正常遲滯控制驗證 |
| `15:00:21` | 本機側錄 | 啟動 `tcpdump` 開始錄製 `run.pcap` | 封包側錄起點 |
| `15:01:17` | 攻擊者（`.66`） | `modbus_ops.py recon`（FC1／FC3 唯讀偵察） | 第二章前置偵察 |
| `15:01:50` | 攻擊者（`.66`） | `modbus_ops.py attack`（FC6 寫 `HR1=65535`、`HR0=90`） | 攻擊一：偽造低水位 |
| `15:03:04` | 現場物理模型 | 實際水位達 `200 cm` 觸發溢流（HMI 仍顯示 `90 cm` 正常） | 攻擊一物理災害 |
| `15:05:31` | 攻擊者（`.66`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`） | 攻擊一後復原（計入非授權寫入） |
| `15:07:52` | 攻擊者（`.66`） | `modbus_ops.py overdrive`（FC6 寫 `HR1=65535`、`HR0=160`） | 攻擊二：偽造高水位 |
| `15:09:01` | 現場物理模型 | 水池抽乾至 `0 cm` 並連續乾抽達 `15 s`，觸發永久性過熱毀損 | 攻擊二物理災害與複合溢流 |
| `15:11:53` | 攻擊者（`.66`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`；泵浦仍處永久毀損態） | 攻擊二後復原（計入非授權寫入） |
| `15:12:33` | 本機維運 | `sudo docker restart field`（清除永久毀損狀態、水位重置為 120 cm） | 環境重置進入偵測評估階段 |
| `15:13:17` | 工程師站（`.40`） | `modbus_ops.py maint`（FC6 寫 `HR1=5`，合法維護） | 工程師合法維護（v1/v2 誤報測試） |
| `15:13:44` | 工程師站（`.40`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`） | 工程師維護復原（v1/v2 誤報測試） |
| `15:14:02` | 攻擊者（`.66`） | `modbus_ops.py --fc16 attack`（FC16 寫 `HR1=65535`、`HR0=90`） | FC16 多寄存器寫入繞過測試 |
| `15:14:31` | 攻擊者（`.66`） | `modbus_ops.py restore`（FC6 還原 `HR1=2`） | FC16 測試後復原（計入非授權寫入） |
| `15:14:51` | PLC 命名空間（`.20`） | `--network container:plc` 執行 `modbus_ops.py attack` | 模擬 PLC 主機淪陷攻擊 |
| `15:15:17` | PLC 命名空間（`.20`） | `--network container:plc` 執行 `modbus_ops.py restore` | PLC 淪陷測試後復原 |
| `15:15:29` | 本機側錄 | 停止 `tcpdump`（共錄得 `19,182` 筆純 Modbus TCP 封包） | 封包側錄終點 |

---

## 四、從零重建完整實驗環境（第三層再現）

> **環境需求**：完整封包側錄需於 **Linux 主機**執行（以監聽 Docker 建立之 `br-otlab` 橋接介面）；macOS／Windows Docker Desktop 亦可執行容器與攻擊模擬，但須改於容器網路命名空間內側錄。

### 步驟 1：建置與啟動核心容器

#### 方式 A：使用 Docker Compose（推薦）

```bash
docker compose up -d --build
docker ps --format "table {{.Names}}\t{{.Status}}"
```

#### 方式 B：手動以 Docker CLI 啟動

```bash
# 1. 建立固定網段與橋接網卡名稱
docker network create --subnet 172.30.0.0/24 \
  -o com.docker.network.bridge.name=br-otlab otnet

# 2. 建置 Python 模擬映像檔
docker build -t otlab-py .

# 3. 啟動現場設備、OpenPLC Runtime v4（固定 digest）、FUXA、文字版 HMI
docker run -d --name field --network otnet --ip 172.30.0.10 -e TZ=UTC \
  otlab-py python3 -u field_device.py

docker run -d --name plc --network otnet --ip 172.30.0.20 -e TZ=UTC \
  -p 127.0.0.1:8443:8443 \
  --cap-add=SYS_NICE --cap-add=SYS_RESOURCE --cap-add=NET_BIND_SERVICE \
  -v openplc-runtime-data:/var/run/runtime \
  ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba

docker run -d --name fuxa --network otnet --ip 172.30.0.30 -e TZ=UTC \
  -p 127.0.0.1:1881:1881 frangoteam/fuxa:1.3.6-3098

docker run -d --name hmi --network otnet --ip 172.30.0.31 -e TZ=UTC \
  otlab-py python3 -u hmi_console.py --plc 172.30.0.20
```

### 步驟 2：透過 OpenPLC Editor 4.4.0 初始化並上傳控制邏輯

1. 安裝並啟動 **OpenPLC Editor 4.4.0**，開啟本儲存庫的 `openPLC_DEMO1/` 專案資料夾。
2. 於連線設定指向 `127.0.0.1:8443`（HTTPS 自簽憑證由 Editor 自動處理）。
3. **首次初始化建帳**：於全新 Runtime 啟動後，依 Editor 介面建立首位管理員帳號與密碼（本儲存庫不含預設密碼；首位建帳後所有管理 API 均受 JWT 認證保護）。
4. 執行 **Compile & Transfer** 編譯上傳，並點擊 **Start PLC** 確認進入 `RUNNING` 狀態（內部掃描週期 `20 ms`、Modbus 輪詢 `500 ms`）。

### 步驟 3：匯入 FUXA HMI 畫面

1. 於瀏覽器開啟 `http://127.0.0.1:1881` 進入 FUXA 編輯器。
2. 選擇 **Project → Open / Import** 匯入本儲存庫根目錄的 `fuxa-project.json`（已預先配置連線 `172.30.0.20:502`、Holding Register 位址 1 與 Coil 位址 1）。
3. 切換至執行畫面，可與 `docker logs -f field` 及 `docker logs -f hmi` 對照正常遲滯循環。

### 步驟 4：開始側錄封包並重跑全套測試

```bash
# 終端機 A（Linux 主機）：側錄 br-otlab 上之 Modbus TCP 流量
sudo tcpdump -Z root -i br-otlab -w ./run_new.pcap tcp port 502

# 終端機 B：依序執行偵察、攻擊一、攻擊二、維護、FC16 與 PLC 淪陷模擬
# 1) 偵察
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 recon

# 2) 攻擊一：偽造低水位 90 cm（等待約 1~2 分鐘觀察溢流，再復原）
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 3) 攻擊二：偽造高水位 160 cm（等待約 75 秒觀察乾抽 15 秒過熱毀損，隨後復原並重啟 field）
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 overdrive
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
docker restart field

# 4) 工程師合法維護與復原
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 maint
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 5) 攻擊者改用 FC16 寫入繞過與復原
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 --fc16 attack
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 6) 模擬 PLC 主機淪陷（共用 plc 容器網路命名空間，來源 IP 為 172.30.0.20）
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
```

---

## 五、儲存庫檔案清單

| 檔案 / 目錄 | 說明 | 授權 |
|---|---|---|
| `Dockerfile` / `docker-compose.yml` | 實驗容器映像檔與一鍵編排設定 | MIT |
| `field_device.py` | 現場設備模擬（水位物理模型與乾抽過熱毀損模型） | MIT |
| `hmi_console.py` | 文字版 HMI 輪詢客戶端 | MIT |
| `modbus_ops.py` | 隔離實驗用 Modbus 偵察、偽造與維護測試腳本 | MIT |
| `detect_writes.zeek` | Zeek 三代偵測規則（v1 白名單／v2 FC16／v3 寄存器行為基準） | MIT |
| `openPLC_DEMO1/` | OpenPLC Editor 4.4.0 原始專案檔（`project.json`、`main.st`、Modbus Master/Server 設定；不含 `build/` 編譯產物） | MIT |
| `fuxa-project.json` | FUXA `1.3.6-3098` HMI 專案匯出檔 | MIT |
| `run.pcap` | 實測 Modbus TCP 封包（經典 libpcap v2.4，19,182 筆純內網封包，無主機 metadata） | CC BY 4.0 |
| `sample_logs/` | Zeek 輸出日誌（`conn.log`、`modbus.log`、`notice.log`、`packet_filter.log`）與裁切至實驗視窗（`2026-11-27 14:06:33–15:16:00 UTC`）之現場／HMI 容器日誌 | CC BY 4.0 |
| `LICENSE` / `DATA_LICENSE` / `SECURITY.md` | 授權條款與安全政策 | — |

---

## 六、授權與第三方聲明

* **程式碼與專案設定檔**（`*.py`、`*.zeek`、`Dockerfile`、`docker-compose.yml`、`openPLC_DEMO1/`、`fuxa-project.json`）：採用 **MIT License**（Copyright © 2026 MH.Lu），詳見 [LICENSE](LICENSE)。
* **實驗封包與日誌資料**（`run.pcap`、`sample_logs/`）：採用 **Creative Commons Attribution 4.0 International（CC BY 4.0）**，詳見 [DATA_LICENSE](DATA_LICENSE)。
* **技術報告／作品集 PDF**：保留所有權利（All Rights Reserved），未經授權不得任意重製或商業使用。
* **第三方開源軟體**：本實驗引用之 OpenPLC Runtime / Editor（GPLv3）、FUXA（MIT）、Zeek（BSD-3-Clause）與 pymodbus（BSD-3-Clause）均歸屬各原專案授權條款管轄。
* **MITRE ATT&CK® 聲明**：MITRE ATT&CK® 為 The MITRE Corporation 之註冊商標；本專案報告引用之 ATT&CK for ICS v20 技術分類與描述係依 MITRE 授權條款標註（© 2026 The MITRE Corporation）。
