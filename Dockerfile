# SPDX-License-Identifier: MIT
FROM python:3.12-slim
RUN pip install --no-cache-dir pymodbus==3.6.9
WORKDIR /lab
# 此映像用於執行現場設備模擬、文字版 HMI，以及攻擊／維護測試容器
COPY field_device.py hmi_console.py modbus_ops.py /lab/
