# OT/ICS 安全實作與分析：Modbus TCP 感測值竄改、Zeek 暫存器語意規則偵測與威脅驅動風險重估

> **作者**：MH.Lu ｜ **版本日期**：2026-11-30
>
> 本儲存庫為同名技術報告的公開實作與重現環境，提供離線封包、三代 Zeek 偵測規則、OpenPLC 原始專案、FUXA HMI 匯出檔、Docker 重建設定與逐秒實測日誌。（註：完整報告 PDF 不放在本儲存庫，隨求職與審閱文件提供。）

## 合法使用範圍與免責聲明

本儲存庫內含的所有腳本（特別是 `modbus_ops.py`）、封包與設定檔，**僅供授權的隔離實驗環境用於工控資安研究、防禦驗證與教學用途**，並依「現狀（AS IS）」提供（詳見 [`LICENSE`](LICENSE)）。實驗中的蓄水池與抽水機皆為軟體模擬模型，非實體工控設備。嚴禁未經書面授權對任何外部網路、公共設施或實體工業控制系統執行掃描、寫入或干擾測試。使用者須自行承擔一切操作與法律責任，詳見 [`SECURITY.md`](SECURITY.md)（英文）。

## 一、實驗環境與軟體版本

本實驗在隔離 Docker 虛擬網段 `otnet`（`172.30.0.0/24`，橋接介面 `br-otlab`）執行。實驗時容器預設時間即為 **UTC**；下列重現指令另以 `-e TZ=UTC` 明確指定時區，確保跨主機重跑與比對 `run.pcap` 時不會因本機時區產生落差（使用 `tcpdump` 或 `zeek` 讀取 `run.pcap` 時亦請加上 `TZ=UTC`）。

| 元件 | 版本／映像設定 | 角色說明 |
|---|---|---|
| **主機環境** | Kali Linux（Kernel `7.1.5`）、Docker `28.5.2`（2026-11-28 查詢） | 執行 Docker 容器與 `tcpdump` 橋接封包錄製 |
| **OpenPLC Runtime 4.4.0** | `ghcr.io/autonomy-logic/openplc-runtime@sha256:b9f9ba95151c40a1eaa761145b71868379df75454453b1b238ce52893844a7ba`（實測映像） | 開源軟體 PLC 控制核心（內部掃描週期 20 ms；遠端 Modbus 輪詢 500 ms） |
| **OpenPLC Editor** | `4.4.0`（桌面版） | 編寫 IEC 61131-3 ST 邏輯、設定 Remote Device／Modbus Server 並經 HTTPS `8443`（JWT 身分鑑別）上傳 |
| **FUXA HMI** | `frangoteam/fuxa@sha256:c2d8d718d0398e07396512a4eb347a34402d35c2e1f141bf2675f80408864a31`（實測映像；容器內 `package.json` 版本 `1.3.6-3098`） | 圖形化 SCADA/HMI（對 PLC 唯讀輪詢，1-based 位址） |
| **Zeek NSM** | `zeek/zeek:9.0.1` | 離線解析 `run.pcap` 並執行三代偵測規則 |
| **Python 模擬容器** | `python:3.12-slim` + `pymodbus==3.6.9`（由本目錄 `Dockerfile` 建置為 `otlab-py`） | 執行 `field_device.py`、`hmi_console.py`、`modbus_ops.py` |

> *註：實測封包 `run.pcap` 的 SHA-256 雜湊值為 `ee0410a5d91db732225368a43e1961f845464616760d950e7356e57b3948ff10`（可以 `sha256sum run.pcap` 核對）。*

### 網路拓樸與物理模型摘要

* **`field`（`172.30.0.10`）**：現場設備模擬（自然進水 +1 cm/s、抽水 -3 cm/s［淨變化 -2 cm/s］、溢流門檻 200 cm；進水口 5 cm，水位小於等於 5 cm 且連續乾抽達 15 秒觸發永久性過熱毀損）。暫存器位址設定：`HR0` 為回報水位、`HR1` 為取樣間隔（預設 2 秒）、`Coil 0` 為抽水機啟停。
* **`plc`（`172.30.0.20`）**：OpenPLC Runtime 4.4.0，水位大於等於 150 cm 啟動抽水機、小於等於 100 cm 停止抽水機。
* **`fuxa`（`172.30.0.30`）**／**`hmi`（`172.30.0.31`）**：圖形化與文字版 HMI 用戶端。
* **`172.30.0.40`（工程師站）**／**`172.30.0.66`（攻擊者）**：一次性測試容器。

## 二、快速離線驗證（第一層：離線重跑 Zeek 規則驗證報告數字）

無須架設完整容器環境，只要本機安裝 Docker，即可直接以 `zeek/zeek:9.0.1` 離線重現報告表 2 與表 3 的所有統計數字（請務必帶入 `-e TZ=UTC`）：

### 1. 規則 v1（基礎 IP 白名單＋FC5／FC6／FC15）

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek
```

* **預期輸出**：終端機印出 **9 筆** `[ALERT]`（含 7 筆非授權來源寫入 TP 與 2 筆工程師站 `172.30.0.40` 合法維護誤報 FP；漏報 FC16 與 PLC 來源寫入）；產出的 `notice.log` 留存 **6 筆**（因 v1 鍵值含功能碼與寫入值）。

### 2. 規則 v2（補齊 FC16 多暫存器寫入）

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T
```

* **預期輸出**：終端機印出 **11 筆** `[ALERT]`（較 v1 補齊 `15:14:02 UTC` 的 2 筆 FC16 告警；工程師站 2 筆誤報與 PLC 來源漏報仍在）；產出的 `notice.log` 留存 **8 筆**。

**驗證 v2 漏報 PLC 遭入侵攻擊（預期輸出 `0`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T \
  | grep -c "src=172.30.0.20.*fc=6"
```

### 3. 規則 v3（暫存器語意靜態規則）

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T OTLab::watch_sensor_writes=T
```

* **預期輸出**（單獨啟用 `watch_sensor_writes=T` 即涵蓋 FC6／FC16，併開 `watch_multi=T` 無副作用）：
  * 終端機 stdout 印出 **12 筆**告警（12 TP / 0 FP）：工程師站 `172.30.0.40` 不再誤報，並檢出 PLC `172.30.0.20` 竄改 `HR0`（1 筆 `[ALERT-HIGH] SENSOR TAMPERING`）與 `HR1`（2 筆 `[ALERT] UNAUTHORIZED CONFIG WRITE`）。
  * 產出的 `notice.log` 僅留存 **4 筆**事件紀錄（與 `sample_logs/notice.log` 一致）。原因為腳本 v3 自訂的 `$identifier` 鍵值為 `cat(c$id$orig_h, "sensor", reg)` 與 `cat(c$id$orig_h, "config", reg)`（含來源 IP、類別與暫存器編號，不含功能碼與寫入值），搭配 Zeek 預設 3600 秒抑制時間後，同來源在 3600 秒內對同一暫存器的其餘 **8 筆後續寫入**均遭抑制（包含 2 筆 `HR0` 竄改與 6 筆 `HR1` 異動：攻擊二 2 筆、FC16 繞過 2 筆、攻擊者復原 3 筆、PLC 來源復原 1 筆）。

**驗證 v3 檢出 PLC 來源高風險感測值竄改（預期輸出 `1`）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek OTLab::watch_sensor_writes=T \
  | grep -c "ALERT-HIGH.*src=172.30.0.20"
```

**驗證取消預設抑制時間後 `notice.log` 完整留存全部 12 筆（報告第五節限制 1 實測）**：

```bash
docker run --rm -e TZ=UTC -v "$PWD:/w" -w /w zeek/zeek:9.0.1 \
  zeek -C -r run.pcap detect_writes.zeek \
  OTLab::watch_sensor_writes=T Notice::default_suppression_interval=0secs

grep -cv '^#' notice.log
# 預期輸出：12（4 筆 OTLab::Sensor_Value_Tampering + 8 筆 OTLab::Unauthorized_Config_Change）
```

> *註：上述指令會在當前目錄產生新的 `./notice.log`（已被 `.gitignore` 忽略），不會覆蓋 `sample_logs/notice.log`（保留預設抑制 4 筆對照檔）。*

### 4. 流量通訊基準線統計（`modbus.log`）

執行完上述 Zeek 指令後，可直接統計當前目錄剛生成的 `./modbus.log`（亦可改為 `< sample_logs/modbus.log` 對照）：

```bash
docker run --rm -i zeek/zeek:9.0.1 \
  zeek-cut id.orig_h id.resp_h func < ./modbus.log | sort | uniq -c
```

* **預期結果**（請求與回應各計一筆）：正常輪詢與控制共 7,251 筆（PLC 對現場 `3,625` 筆 FC3 與 `3,626` 筆 FC5）；PLC 出現的 `6` 筆 FC6 皆來自模擬 PLC 遭入侵的攻擊與復原測試。

## 三、物理時間軸間接驗證（第二層：`sample_logs/` 對照）

`sample_logs/` 收錄裁切至實驗區間（`2026-11-27 14:06:33–15:16:00 UTC`）的現場設備與文字 HMI 原始輸出（`run.pcap` 錄製區間為 `15:00:21–15:15:29 UTC`，共 19,182 筆 TCP 502 封包）：

* `sample_logs/field_log_20261127_1406_1516_utc.txt`：可逐秒驗證正常遲滯循環、攻擊一溢流（`15:03:04 UTC` 達 200 cm）、攻擊二乾抽起點（`15:08:47 UTC` 達 5 cm、`15:08:50 UTC` 歸零）、過熱毀損（`15:09:01 UTC`）、二次溢流（`15:12:21 UTC`），以及 `15:12:33 UTC` 重啟恢復。
* `sample_logs/hmi_log_20261127_1406_1516_utc.txt`：可對照同一時間軸下 HMI 在攻擊期間持續顯示「90 cm 停止正常」與「160 cm 運轉正常」的欺騙效果，以及復原取樣後 `15:12:02 UTC` 觸發高水位警報。

### 實驗操作時序表（2026-11-27，全為 UTC）

下表記錄 `sample_logs/` 與 `run.pcap` 對應的關鍵事件（註：報告第一節圖 4、圖 6 畫面另擷取於攻擊開始前，依檔名換算分別為 `13:58–14:07 UTC` 與 `14:50–14:52 UTC`）：

| 時間（UTC） | 情境分類 | 操作主體與動作 | 報告對應位置 |
|---|---|---|---|
| `14:06:33` | 環境重置 | 執行 `sudo docker restart field` 重置實際水位為 120 cm | `field_log` 區段起點 |
| `14:07–14:09` | 正常基準線 | 遲滯控制循環（100–150 cm 自動啟停抽水機） | 第一節 圖 5 |
| `15:01:17` | 前置偵察 | `172.30.0.66` 以 FC1／FC3 讀取水位、取樣間隔與抽水機狀態 | 第二節 圖 7 |
| `15:01:50` | 攻擊一（偽造低水位） | `172.30.0.66` 以 FC6 寫入 `HR1=65535`、`HR0=90` | 第二節 情境一、表 3 |
| `15:02:37–15:03:08` | 模擬物理後果一（溢流） | HMI 固定 90 cm 正常；現場自 173 cm 攀升並在 `15:03:04` 達 200 cm 溢流 | 第二節 圖 9–10 |
| `15:05:31` | 攻擊一復原 | `172.30.0.66` 以 FC6 寫入 `HR1=2` 還原取樣 | 表 3 註記（復原寫入） |
| `15:07:52` | 攻擊二（偽造高水位） | `172.30.0.66` 以 FC6 執行 `overdrive` 寫入 `HR1=65535`、`HR0=160` | 第二節 情境二、表 3 |
| `15:08:47–15:09:01` | 模擬物理後果二（乾抽毀損） | `15:08:47` 降至 5 cm 開始計乾抽（1s）、`15:08:50` 抽乾至 0 cm（4s），`15:09:01` 滿 15 秒觸發永久性「抽水機過熱毀損」 | 第二節 圖 12–13 |
| `15:11:53` | 攻擊二復原取樣 | `172.30.0.66` 以 FC6 寫入 `HR1=2` 還原取樣回報 | 表 3 註記（復原寫入） |
| `15:12:01–15:12:02` | 高水位警報恢復 | 現場在 `15:12:01` 回報水位達 180 cm，文字 HMI 在 `15:12:02` 觸發「高水位警報」（抽水機欄位仍顯示運轉） | 第二節 情境二 |
| `15:12:21` | 二次溢流實測 | 因抽水機已燒毀無法排水，實際水位回升達 200 cm 發生二次溢流（詳見 `field_log`） | 第二節 情境二 |
| `15:12:33` | 現場容器重置 | 執行 `sudo docker restart field` 重置實際水位為 120 cm 並清除毀損狀態（`15:12:33.856` 送出 TCP RST，PLC 隨即重連並自 `15:12:34` 建立新長連線） | 第二節 情境二、第三節 |
| `15:13:17` | 工程師合法維護 | `172.30.0.40` 以 FC6 寫入 `HR1=5`（測試 IDS 是否誤報） | 表 3 工程師合法維護 |
| `15:13:44` | 工程師維護復原 | `172.30.0.40` 以 FC6 寫入 `HR1=2` | 表 3 工程師合法維護 |
| `15:14:02` | FC16 功能碼繞過測試 | `172.30.0.66` 以 FC16 寫入 `HR1=[65535]`、`HR0=[90]`（測試 v1 漏報） | 表 3 FC16 繞過 |
| `15:14:31` | FC16 測試復原 | `172.30.0.66` 以 FC6 寫入 `HR1=2` | 表 3 註記（復原寫入） |
| `15:14:51` | 模擬 PLC 主機遭入侵 | 透過 `--network container:plc` 以合法 PLC IP `172.30.0.20` 寫入 `HR1=65535`、`HR0=90` | 表 3 模擬 PLC 遭入侵 |
| `15:15:17` | 模擬 PLC 遭入侵復原 | 透過 `--network container:plc` 以 `172.30.0.20` 寫入 `HR1=2` | 表 3 模擬 PLC 遭入侵 |

> *註：`modbus_ops.py` 終端機輸出字串保留原實驗字樣「保持寄存器」，以維持程式碼與報告實測截圖（圖 8、圖 11）一致；報告與程式碼註解均已統一為台灣慣用語「保持暫存器」。*

## 四、從零重建環境與攻擊重現（第三層：完整容器重建）

### 方式 A：使用 `docker-compose.yml` 快速啟動（建議）

```bash
docker compose up -d --build
docker ps --format "table {{.Names}}\t{{.Status}}"
```

> `docker-compose.yml` 已設定網段 `172.30.0.0/24`、橋接介面 `br-otlab`、`TZ=UTC`、OpenPLC Runtime 4.4.0 與 FUXA 完整 SHA-256 映像 digest，並將管理與網頁埠僅綁定在 `127.0.0.1:8443` 與 `127.0.0.1:1881`，避免誤對外暴露。

### 方式 B：手動 `docker run` 重建

```bash
# 1. 建立固定網段與橋接介面 br-otlab
docker network create --subnet 172.30.0.0/24 -o com.docker.network.bridge.name=br-otlab otnet

# 2. 建置 Python 模擬映像
docker build -t otlab-py .

# 3. 啟動現場設備、OpenPLC Runtime 4.4.0、文字 HMI、FUXA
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
  -p 127.0.0.1:1881:1881 \
  frangoteam/fuxa@sha256:c2d8d718d0398e07396512a4eb347a34402d35c2e1f141bf2675f80408864a31
```

### 載入 PLC 邏輯與 FUXA 畫面

1. **OpenPLC Editor 4.4.0 上傳邏輯**：
   * 以 OpenPLC Editor `4.4.0` 開啟本儲存庫的 `openPLC_DEMO1/` 專案資料夾。
   * 連線至本機 Runtime `127.0.0.1:8443`（採 JWT 身分鑑別）。首次連線全新 Runtime 時，依畫面指引自行建立管理員帳號與密碼（本儲存庫不附預設帳密），登入後執行編譯上傳並點選 **Start PLC**。
2. **FUXA 匯入專案**：
   * 瀏覽器開啟 `http://127.0.0.1:1881`，進入編輯器選單選擇 **Import Project**，匯入本儲存庫的 `fuxa-project.json` 並儲存即可即時顯示水位與抽水機狀態。

### 錄製封包與執行測試指令

> **注意**：監聽 Docker Linux 橋接介面 `br-otlab` 須在 **Linux 主機**執行（Windows／macOS 的 Docker Desktop 執行於虛擬機器中，主機端無法直接看到 `br-otlab`）。請分步執行以下指令並預留觀察時間，切勿整段貼上以免立即復原而無法觀察溢流或乾抽燒毀。

```bash
# 開始錄製 Modbus TCP 封包（Linux 主機）
sudo tcpdump -Z root -i br-otlab -w run_repro.pcap tcp port 502

# 1. 前置偵察（攻擊者 172.30.0.66）
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 recon
```

```bash
# 2. 攻擊一：偽造低水位（90 cm）引發溢流
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack

# 請等待約 75～90 秒（以 docker logs -f field 觀察水位達 200 cm 溢流）後，再執行復原：
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
```

```bash
# 3. 攻擊二：偽造高水位（160 cm）引發乾抽燒毀
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 overdrive

# 請等待約 70～120 秒（視起始水位而定），透過 docker logs -f field 觀察到「抽水機過熱毀損」後，再執行復原與容器重置：
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
docker restart field
```

```bash
# 4. 工程師合法維護與復原（172.30.0.40）
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 maint
sleep 25
docker run --rm --network otnet --ip 172.30.0.40 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 5. FC16 多暫存器寫入繞過測試與復原（172.30.0.66）
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 --fc16 attack
sleep 25
docker run --rm --network otnet --ip 172.30.0.66 -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore

# 6. 模擬 PLC 主機遭入侵攻擊與復原（共用 plc 容器網路命名空間，來源 IP 為 172.30.0.20）
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 attack
sleep 25
docker run --rm --network container:plc -e TZ=UTC otlab-py \
  python3 modbus_ops.py --field 172.30.0.10 restore
```

## 五、儲存庫檔案清單（共 25 檔）

```text
ot-ics-modbus-lab/
├── README.md                                  # 本專案說明文件（中文）
├── LICENSE                                    # MIT 授權全文（程式碼、專案組態與說明文件）
├── DATA_LICENSE                               # CC BY 4.0 官方授權全文（封包與日誌資料）
├── SECURITY.md                                # 安全揭露與使用範圍政策（英文）
├── .gitignore                                 # 排除 build/、*.zip、.DS_Store 等暫存檔
├── Dockerfile                                 # 建置 Python / pymodbus 模擬映像檔
├── docker-compose.yml                         # 隔離實驗網段與核心容器快速部署設定
├── field_device.py                            # 現場水位與抽水機物理模型（含乾抽過熱毀損）
├── hmi_console.py                             # 文字版 HMI 輪詢用戶端（0-based）
├── modbus_ops.py                              # 測試腳本（recon / attack / overdrive / maint / restore）
├── detect_writes.zeek                         # 三代 Zeek Modbus 寫入偵測規則（v1 / v2 / v3）
├── fuxa-project.json                          # FUXA（版本 1.3.6-3098）畫面與 Tag 匯出檔
├── run.pcap                                   # 實驗錄製封包（libpcap v2.4，19,182 筆，僅含隔離內部網段 TCP 502）
├── openPLC_DEMO1/                             # OpenPLC Editor 4.4.0 原始專案（不含本機編譯 build/）
│   ├── project.json                           # 專案與 20 ms 掃描任務設定
│   ├── pous/programs/main.st                  # IEC 61131-3 ST 遲滯控制邏輯
│   └── devices/
│       ├── configuration.json                 # 裝置組態
│       ├── pin-mapping.json                   # 腳位對應
│       ├── remote/field.json                  # Remote Device（500 ms 輪詢 FC3 / FC5）
│       └── servers/FotHMIRead_slave.json      # Modbus Server 與最小 Buffer Mapping 設定
└── sample_logs/                               # 實測對照日誌（UTC）
    ├── conn.log                               # Zeek 連線紀錄
    ├── modbus.log                             # Zeek Modbus 協定解析紀錄
    ├── notice.log                             # Zeek 規則 v3 產出的 4 筆 Notice 紀錄（預設抑制）
    ├── packet_filter.log                      # Zeek 封包過濾紀錄
    ├── field_log_20261127_1406_1516_utc.txt   # 現場物理模型實測紀錄（裁切至實驗區間）
    └── hmi_log_20261127_1406_1516_utc.txt     # 文字 HMI 實測紀錄（裁切至實驗區間）
```

> 註：`openPLC_DEMO1/build/`（含 STruC++ 本機編譯輸出檔 `configuration.cpp`）屬可由 Editor 重新編譯產生的建置目錄，依版本控管原則不納入公開儲存庫。

## 六、授權條款與第三方聲明

### 1. 本儲存庫授權

* **原創程式碼、專案組態檔與說明文件**（`*.py`、`detect_writes.zeek`、`Dockerfile`、`docker-compose.yml`、`fuxa-project.json`、`openPLC_DEMO1/`、`README.md`、`SECURITY.md`）：採 **MIT License** 釋出（詳見 [`LICENSE`](LICENSE)，Copyright © 2026 MH.Lu）。
* **實驗封包與範例日誌資料**（`run.pcap`、`sample_logs/*`）：採 **Creative Commons Attribution 4.0 International（CC BY 4.0）** 釋出（詳見 [`DATA_LICENSE`](DATA_LICENSE)；引用時請署名 MH.Lu 並附本儲存庫網址）。
* **配套技術報告文件（PDF，不放於本儲存庫，隨求職與審閱文件提供）**：保留所有權利（All Rights Reserved），允許收件人與面試審閱者為閱讀、下載、審閱或技術評估目的列印與分享連結，未經授權不得公開轉載或作商業用途。

### 2. 第三方軟體與商標聲明

* 本實驗使用的開源軟體（OpenPLC Runtime / Editor、FUXA、Zeek 與 pymodbus）皆各自遵循其原專案授權條款。
* **MITRE ATT&CK®** 為 The MITRE Corporation 的註冊商標。© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.