#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""文字版 HMI 輪詢用戶端，用於逐秒記錄時間戳記並與 FUXA 畫面交叉比對。pymodbus==3.6.9

每 2 秒向 PLC（OpenPLC Runtime 4.4.0）讀取水位與抽水機控制命令，僅顯示 HMI 可見資訊。
讀取位址（OpenPLC Modbus Server，Buffer Mapping 最小暴露設定）：
  保持暫存器 0（%QW0）：PLC 回報的水位
  線圈 0（%QX0.0）：PLC 下達給抽水機的控制命令
用法：python3 hmi_console.py --plc 172.30.0.20 --port 502
"""
import argparse
import time
from datetime import datetime

from pymodbus.client import ModbusTcpClient


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plc", default="172.30.0.20")
    ap.add_argument("--port", type=int, default=502)
    a = ap.parse_args()
    c = ModbusTcpClient(a.plc, port=a.port)
    while True:
        try:
            c.connect()
            lv = c.read_holding_registers(0, 1, slave=1).registers[0]
            pump = c.read_coils(0, 1, slave=1).bits[0]
            state = "高水位警報" if lv >= 180 else "正常"
            print(f"[{datetime.now():%H:%M:%S}] HMI｜水位 {lv:3d} cm｜抽水機 {'運轉' if pump else '停止'}｜狀態：{state}", flush=True)
        except Exception as e:
            print(f"[{datetime.now():%H:%M:%S}] HMI 讀取失敗：{e}", flush=True)
        time.sleep(2)


if __name__ == "__main__":
    main()
