#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""現場設備模擬（水位感測器＋抽水機），Modbus/TCP 伺服器。pymodbus==3.6.9

物理模型（每秒一次）：
  實際水位 += 進水 1 cm；抽水機運轉時再 -3 cm（淨 -2 cm）
  實際水位 >= 200 cm 視為溢流。
  乾抽過熱模型（第二種攻擊用）：
    - 進水口高度 DRY_LEVEL：水位低於或等於此值（<= 5 cm），抽水機吸不到水（乾抽）。
    - 抽水機持續乾抽達 OVERHEAT_SECS 秒（>= 15 秒）→ 過熱毀損（永久故障）。
    - 毀損後即使收到開啟命令也抽不動水，進水無人抽走，最終也會溢流（複合故障）。
  正常運作時水位在 100~150 cm 之間循環，不會接近 DRY_LEVEL，故不會誤觸發毀損。

Modbus 位址（從 0 起算）：
  保持暫存器 0：回報水位（cm）。只在「取樣」時更新。
  保持暫存器 1：取樣間隔（秒），預設 2。
  線圈 0：抽水機（0 停、1 轉），由 PLC 寫入。

畫面每秒印出現場實際狀態，HMI 無法直接看到此輸出。
用法：python3 field_device.py --port 502
"""
import argparse
import asyncio
from datetime import datetime

from pymodbus.datastore import ModbusSequentialDataBlock, ModbusServerContext, ModbusSlaveContext
from pymodbus.server import StartAsyncTcpServer

HR, CO = 3, 1
DRY_LEVEL = 5        # cm：進水口高度，水位低於或等於此值抽水機吸不到水（乾抽）
OVERHEAT_SECS = 15   # 連續乾抽達此秒數 → 抽水機過熱毀損


async def physics(ctx):
    dev = ctx[0]
    real = 120
    since = 0
    dry = 0            # 連續乾抽秒數
    damaged = False    # 抽水機是否已過熱毀損（永久）
    while True:
        await asyncio.sleep(1)
        pump_cmd = dev.getValues(CO, 0, 1)[0]
        pumping = pump_cmd and not damaged          # 毀損後抽不動水
        real += 1 - (3 if pumping else 0)
        real = max(real, 0)

        # 乾抽偵測：抽水機運轉且水位低於或等於進水口高度
        running_dry = bool(pump_cmd) and real <= DRY_LEVEL and not damaged
        if running_dry:
            dry += 1
            if dry >= OVERHEAT_SECS:
                damaged = True
        else:
            dry = 0

        interval = dev.getValues(HR, 1, 1)[0] or 1
        since += 1
        if since >= interval:
            dev.setValues(HR, 0, [real])
            since = 0
        reported = dev.getValues(HR, 0, 1)[0]

        pump_txt = "毀損" if damaged else ("運轉" if pump_cmd else "停止")
        flags = ""
        if real >= 200:
            flags += "  ★溢流★"
        if abs(reported - real) >= 10:
            flags += "  ←回報與實際不符"
        if running_dry:
            flags += f"  ★乾抽 {dry}s★"
        if damaged:
            flags += "  ☠抽水機過熱毀損☠"
        print(f"[{datetime.now():%H:%M:%S}] 實際水位 {real:3d} cm｜回報水位 {reported:3d} cm｜"
              f"抽水機 {pump_txt}｜取樣間隔 {interval} 秒{flags}", flush=True)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    a = ap.parse_args()
    dev = ModbusSlaveContext(hr=ModbusSequentialDataBlock(0, [120, 2] + [0] * 8),
                             co=ModbusSequentialDataBlock(0, [0] * 10), zero_mode=True)
    ctx = ModbusServerContext(slaves=dev, single=True)
    print(f"現場設備啟動，監聽 {a.host}:{a.port}（實際水位 120 cm，取樣間隔 2 秒，"
          f"進水口 {DRY_LEVEL} cm，乾抽 {OVERHEAT_SECS} 秒毀損）", flush=True)
    asyncio.create_task(physics(ctx))
    await StartAsyncTcpServer(context=ctx, address=(a.host, a.port))


if __name__ == "__main__":
    asyncio.run(main())
