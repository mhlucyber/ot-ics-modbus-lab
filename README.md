# OT/ICS 安全實作與分析：Modbus TCP 感測值竄改、Zeek 行為基準偵測與威脅驅動風險重估

> **作者**：MH.Lu ｜ **版本日期**：2026-11-29  
> 本儲存庫為技術報告《OT/ICS 安全實作與分析：Modbus TCP 感測值竄改、Zeek 行為基準偵測與威脅驅動風險重估》之公開實作與重現環境，提供完整離線封包、三代 Zeek 偵測規則、OpenPLC 原始專案、FUXA HMI 匯出檔與 Docker 環境重建設定。

---

## 合法使用範圍與免責聲明

本儲存庫內含之所有腳本（特別是 `modbus_ops.py`）、封包與設定檔，**僅供授權之隔離實驗環境進行工控資安研究、防禦驗證與教學用途**。嚴禁未經書面授權對任何外部網路、公共設施或實體工業控制系統執行掃描、寫入或干擾測試。使用者須自行承擔一切操作與法律責任，詳見 [`SECURITY.md`](SECURITY.md)。

---

## 一、實驗環境與軟體版本

本實驗全程於隔離 Docker 虛擬網段 `otnet`（`172.30.0.0/24`，橋接網卡 `br-otlab`）執行，所有容器與 Zeek 輸出均固定採 **`TZ=UTC`** 時區，避免跨時區比對產生 8 小時落差。

| 元件 | 版本／映像鎖定 | 角色說明 |
|---|---|---|
| **宿主機** | Kali Linux（Kernel `7.1.5`）、Docker `28.5.2` | 執行 Docker 容器與 `tcpdump` 橋接封包錄製 |
| **OpenPLC Runtime v4** | `ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba` | 真實 PLC 控制核心（內部掃描週期 20 ms；遠端 Modbus 輪詢 500 ms） |
| **OpenPLC Editor** | `4.4.0`（桌面端） | 編寫 IEC 61131-3 ST 邏輯、設定 Remote Device／Modbus Server 並經 HTTPS `8443` 上傳 |
| **FUXA HMI** | `frangoteam/fuxa:1.3.6-3098` | 圖形化 SCADA/HMI（對 PLC 唯讀輪詢，1-based 位址） |
| **Zeek NSM** | `zeek/zeek:9.0.1` | 離線解析 `run.pcap` 並執行三代偵測規則 |
| **Python 模擬容器** | Python 3 + `pymodbus==3.6.9`（由本目錄 `Dockerfile` 建置為 `otlab-py`） | 執行 `field_device.py`、`hmi_console.py`、`modbus_ops.py` |

### 網路拓樸與物理模型摘要

* **`field`（`172.30.0.10`）**：現場設備模擬（自然進水 +1 cm/s、抽水 -3 cm/s［淨 -2 cm/s］、溢流門檻 200 cm；進水口 5 cm，連續乾抽達 15 秒觸發永久性過熱毀損）。暫存器配置：`HR0`＝回報水位、`HR1`＝取樣間隔（預設 2 秒）、`Coil 0`＝抽水機啟停。
* **`plc`（`172.30.0.20`）**：OpenPLC Runtime v4，水位 $\ge 150$ cm 啟動抽水機、$\le 100$ cm 停止抽水機。
* **`fuxa`（`172.30.0.30`）**／**`hmi`（`172.30.0.31`）**：圖形化與文字版 HMI 用戶端。
* **`172.30.0.40`（工程站）**／**`172.30.0.66`（攻擊者）**：一次性測試容器。

---

## 二、快速離線驗證（第一層再現：`run.pcap` → Zeek → 報告數字）

無須架設完整容器環境，只要本機安裝 Docker，即可直接以 `zeek/zeek:9.0.1` 離線重現報告表 2 與表 3 的所有數據（請務必帶入 `-e TZ=UTC`）：

### 1. 規則 v1（基礎 IP 白名單＋FC5／FC6／FC15）

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek
```

* **預期輸出**：終端機印出 **9 筆** `[ALERT]`（含 7 筆非授權來源寫入 TP 與 2 筆工程站 `172.30.0.40` 合法維護誤報 FP；漏報 FC16 與 PLC 來源寫入）。

### 2. 規則 v2（補齊 FC16 多暫存器寫入）

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T
```

* **預期輸出**：終端機印出 **11 筆** `[ALERT]`（較 v1 補齊 `15:14:02 UTC` 之 2 筆 FC16 告警；工程站 2 筆誤報與 PLC 來源漏報仍在）。

**驗證 v2 漏報 PLC 淪陷攻擊（預期輸出 `0`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T \
  | grep -c "src=172.30.0.20.*fc=6"
```

### 3. 規則 v3（暫存器語意行為基準）

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T OTLab::watch_sensor_writes=T
```

* **預期輸出**：
  * 終端機 stdout 印出 **12 筆**告警（12 TP / 0 FP）：工程站 `172.30.0.40` 不再誤報，並檢出 PLC `172.30.0.20` 竄改 `HR0`（1 筆 `[ALERT-HIGH] SENSOR TAMPERING`）與 `HR1`（2 筆 `[ALERT] UNAUTHORIZED CONFIG WRITE`）。
  * 產出之 `notice.log` 因腳本預設 `$identifier` 搭配 Zeek 3600 秒抑制視窗，實際僅留存 **4 筆**事件紀錄（與 `sample_logs/notice.log` 一致）。

**驗證 v3 檢出 PLC 來源高風險感測值竄改（預期輸出 `1`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_sensor_writes=T \
  | grep -c "ALERT-HIGH.*src=172.30.0.20"
```

### 4. 流量行為基線統計（`modbus.log`）

```bash
docker run --rm -i zeek/zeek:9.0.1 \
  zeek-cut id.orig_h id.resp_h func < sample_logs/modbus.log | sort | uniq -c
```

* **預期結果**：正常輪詢與控制共 7,251 筆（PLC 對現場 `3,625` 筆 FC3 與 `3,626` 筆 FC5）；PLC 出現的 `6` 筆 FC6 全數來自模擬 PLC 淪陷之攻擊與復原測試。

---

## 三、物理時間軸間接驗證（第二層再現：`sample_logs/` 對照）

`sample_logs/` 已收錄裁切至完整實驗區間（`2026-11-27 14:06:33–15:16:00 UTC`）之現場設備與文字 HMI 原始輸出：

* `sample_logs/field_log_20261127_1406_1516_utc.txt`：可逐秒驗證正常遲滯循環、攻擊一溢流（`15:03:04 UTC` 達 200 cm）、攻擊二抽乾與過熱毀損（`15:09:01 UTC`），以及 `15:12:33 UTC` 重啟恢復。
* `sample_logs/hmi_log_20261127_1406_1516_utc.txt`：可對照同一時間軸下 HMI 持續回報「90 cm 停止正常」與「160 cm 運轉正常」之欺騙效果。

### 實驗操作時序表（2026-11-27，全為 UTC）

| 時間（UTC） | 情境分類 | 操作主體與動作 | 報告對應位置 |
|---|---|---|---|
| `14:06–14:09` | 正常基線 | 遲滯控制循環（100–150 cm 自動啟停抽水機） | 第一章 圖 4–6 |
| `15:01:50` | 攻擊一（偽造低水位） | `172.30.0.66` 以 FC6 寫入 `HR1=65535`、`HR0=90` | 第二章 場景一、表 3 |
| `15:02:37–15:03:08` | 物理災害一（溢流） | HMI 固定 90 cm 正常；現場自 173 cm 飆升並於 `15:03:04` 達 200 cm 溢流 | 第二章 圖 9–10 |
| `15:05:31` | 攻擊一復原 | `172.30.0.66` 以 FC6 寫入 `HR1=2` 還原取樣 | 表 3 註記（復原寫入） |
| `15:07:52` | 攻擊二（偽造高水位） | `172.30.0.66` 以 FC6 執行 `overdrive` 寫入 `HR1=65535`、`HR0=160` | 第二章 場景二、表 3 |
| `15:08:59–15:09:01` | 物理災害二（乾抽毀損） | 現場水位抽乾至 0 cm，乾抽達 15 秒觸發永久性「抽水機過熱毀損」 | 第二章 圖 12–13 |
| `15:11:53` | 攻擊二復原取樣 | `172.30.0.66` 以 FC6 寫入 `HR1=2` | 表 3 註記（復原寫入） |
| `15:12:33` | 現場容器重置 | 執行 `sudo docker restart field`，重置實際水位為 120 cm 並清除抽水機永久毀損狀態 | 實驗重置（非 Modbus 寫入） |
| `15:13:17` | 工程師合法維護 | `172.30.0.40` 以 FC6 寫入 `HR1=5`（測試 IDS 誤報） | 表 3 工程師合法維護 |
| `15:13:44` | 工程師維護復原 | `172.30.0.40` 以 FC6 寫入 `HR1=2` | 表 3 工程師合法維護 |
| `15:14:02` | FC16 功能碼繞過測試 | `172.30.0.66` 以 FC16 寫入 `HR1=[65535]`、`HR0=[90]`（測試 v1 漏報） | 表 3 FC16 繞過 |
| `15:14:31` | FC16 測試復原 | `172.30.0.66` 以 FC6 寫入 `HR1=2` | 表 3 註記（復原寫入） |
| `15:14:51` | 模擬 PLC 主機淪陷 | 透過 `--network container:plc` 以合法 PLC IP `172.30.0.20` 寫入 `HR1=65535`、`HR0=90` | 表 3 模擬 PLC 淪陷 |
| `15:15:17` | 模擬 PLC 淪陷復原 | 透過 `--network container:plc` 以 `172.30.0.20` 寫入 `HR1=2` | 表 3 模擬 PLC 淪陷 |

---

## 四、從零重建環境與攻擊重現（第三層再現）

### 方式 A：使用 `docker-compose.yml` 快速啟動（推薦）

```bash
docker compose up -d --build
docker ps --format "table {{.Names}}\t{{.Status}}"
```

> `docker-compose.yml` 已固定網段 `172.30.0.0/24`、橋接介面 `br-otlab`、`TZ=UTC`、`fuxa:1.3.6-3098`、OpenPLC 完整 SHA-256 digest，並將管理與網頁埠僅綁定於 `127.0.0.1:8443` 與 `127.0.0.1:1881`，避免誤對外暴露。

### 方式 B：手動 `docker run` 重建

```bash
# 1. 建立固定網段與橋接介面 br-otlab
docker network create --subnet 172.30.0.0/24 -o com.docker.network.bridge.name=br-otlab otnet

# 2. 建置 Python 模擬映像
docker build -t otlab-py .

# 3. 啟動現場設備、OpenPLC Runtime v4、文字 HMI、FUXA
docker run -d --name field --network otnet --ip 172.30.0.10 -e TZ=UTC \
  otlab-py python3 -u field_device.py

docker run -d --name plc --network otnet --ip 172.30.0.20 -e TZ=UTC \
  -p 127.0.0.1:8443:8443 \
  --cap-add=SYS_NICE --cap-add=SYS_RESOURCE --cap-add=NET_BIND_SERVICE \
  -v openplc-runtime-data:/var/run/runtime \
  ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba

docker run -d --name hmi --network otnet --ip 172.30.0.31 -e TZ=UTC \
  otlab-py python3 -u hmi_console.py --plc 172.30.0.20

docker run -d --name fuxa --network otnet --ip 172.30.0.30 -e TZ=UTC \
  -p 127.0.0.1:1881:1881 frangoteam/fuxa:1.3.6-3098
```

### 載入 PLC 邏輯與 FUXA 畫面

1. **OpenPLC Editor 4.4.0 上傳邏輯**：
   * 以 OpenPLC Editor `4.4.0` 開啟本儲存庫的 `openPLC_DEMO1/` 專案資料夾。
   * 連線至本機 Runtime `127.0.0.1:8443`。首次連線全新 Runtime 時，依畫面指引自行建立管理員帳號與密碼（本儲存庫不附預設帳密），登入後執行編譯上傳並點擊 **Start PLC**。
2. **FUXA 匯入專案**：
   * 瀏覽器開啟 `http://127.0.0.1:1881`，進入編輯器選單選擇 **Import Project**，匯入本儲存庫之 `fuxa-project.json` 並儲存即可即時顯示水位與抽水機狀態。

### 錄製封包與執行測試指令

> **注意**：監聽 Docker Linux 橋接介面 `br-otlab` 須於 **Linux 主機**執行（Windows／macOS 的 Docker Desktop 運行於虛擬機內，宿主機無法直接看到 `br-otlab`）。

```bash
# 開始錄製 Modbus TCP 封包（Linux 主機）
sudo tcpdump -Z root -i br-otlab -w run_repro.pcap tcp port 502

# 1. 前置偵察（攻擊者 172.30.0.66）
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 recon

# 2. 攻擊一：偽造低水位（90 cm）引發溢流 → 觀察後復原
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 3. 攻擊二：偽造高水位（160 cm）引發乾抽燒毀 → 復原並重啟 field 清除毀損
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 overdrive
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
docker restart field

# 4. 工程師合法維護與復原（172.30.0.40）
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 maint
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 5. FC16 多暫存器寫入繞過測試與復原（172.30.0.66）
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 --fc16 attack
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 6. 模擬 PLC 主機淪陷攻擊與復原（共用 plc 容器網路命名空間，來源 IP 為 172.30.0.20）
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
```

---

## 五、儲存庫檔案清單（共 25 檔）

```text
ot-ics-modbus-lab/
├── README.md                                  # 本說明文件
├── LICENSE                                    # MIT 授權全文（程式碼與專案組態）
├── DATA_LICENSE                               # CC BY 4.0 授權全文（封包與日誌資料）
├── SECURITY.md                                # 安全揭露與使用範圍政策
├── .gitignore                                 # 排除 build/、*.zip、.DS_Store 等暫存產物
├── Dockerfile                                 # 建置 Python / pymodbus 模擬映像檔
├── docker-compose.yml                         # 隔離實驗網段與核心容器快速部署設定
├── field_device.py                            # 現場水位與抽水機物理模型（含乾抽過熱毀損）
├── hmi_console.py                             # 文字版 HMI 輪詢用戶端（0-based）
├── modbus_ops.py                              # 測試腳本（recon / attack / overdrive / maint / restore）
├── detect_writes.zeek                         # 三代 Zeek Modbus 寫入偵測規則（v1 / v2 / v3）
├── fuxa-project.json                          # FUXA v1.3.6-3098 畫面與 Tag 匯出檔
├── run.pcap                                   # 完整實驗錄製封包（libpcap v2.4，19,182 筆，僅含隔離內網 TCP 502）
├── openPLC_DEMO1/                             # OpenPLC Editor v4.4.0 原始專案（不含本機編譯 build/）
│   ├── project.json                           # 專案與 20 ms 掃描任務設定
│   ├── pous/programs/main.st                  # IEC 61131-3 ST 遲滯控制邏輯
│   └── devices/
│       ├── configuration.json                 # 裝置組態
│       ├── pin-mapping.json                   # 腳位映射
│       ├── remote/field.json                  # Remote Device（500 ms 輪詢 FC3 / FC5）
│       └── servers/FotHMIRead_slave.json      # Modbus Server 與最小 Buffer Mapping 設定
└── sample_logs/                               # 實測對照日誌（UTC）
    ├── conn.log                               # Zeek 連線紀錄
    ├── modbus.log                             # Zeek Modbus 協定解析紀錄
    ├── notice.log                             # Zeek 規則 v3 產出之 4 筆 Notice 紀錄
    ├── packet_filter.log                      # Zeek 封包過濾紀錄
    ├── field_log_20261127_1406_1516_utc.txt   # 現場物理模型實測紀錄（裁切至實驗視窗）
    └── hmi_log_20261127_1406_1516_utc.txt     # 文字 HMI 實測紀錄（裁切至實驗視窗）
```

> 註：`openPLC_DEMO1/build/`（含 STruC++ 本機編譯產物 `configuration.cpp`）屬可由 Editor 重新編譯產生之構建目錄，依版本控管原則不納入公開儲存庫。

---

## 六、授權條款與第三方聲明

### 1. 本儲存庫授權
* **原創程式碼與專案組態檔**（`*.py`、`detect_writes.zeek`、`Dockerfile`、`docker-compose.yml`、`fuxa-project.json`、`openPLC_DEMO1/`）：採 **MIT License** 釋出（詳見 [`LICENSE`](LICENSE)，Copyright © 2026 MH.Lu）。
* **實驗封包與範例日誌資料**（`run.pcap`、`sample_logs/*`）：採 **Creative Commons Attribution 4.0 International（CC BY 4.0）** 釋出（詳見 [`DATA_LICENSE`](DATA_LICENSE)）。
* **配套技術報告文件（PDF）**：保留所有權利（All Rights Reserved），未經授權不得轉載或作為商業用途。

### 2. 第三方軟體與商標聲明
* 本實驗使用之開源軟體——**OpenPLC Runtime / Editor**（Autonomy Logic）、**FUXA**（Frango Team）、**Zeek**（The Zeek Project）與 **pymodbus**——均各自遵循其原專案授權條款。
* **MITRE ATT&CK®** 為 The MITRE Corporation 之註冊商標（© 2026 The MITRE Corporation），本專案引用 ATT&CK for ICS v20 係作技術對照與防禦分析用途。