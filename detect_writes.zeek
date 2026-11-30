# SPDX-License-Identifier: MIT
#
# 偵測規則：對現場設備的非授權 Modbus TCP 寫入（Zeek 內建 Modbus 解析器）
# 告警訊息採英文輸出（避免 ASCII 跳脫字元影響終端機與日誌判讀）；中文說明保留於註解。
#
# 三代演進規則：
#   v1（預設）                ：監控功能碼 5（單一線圈）、6（單一暫存器）與 15（多個線圈），
#                               以來源 IP 白名單（僅允許 PLC）判斷。
#   v2（watch_multi=T）       ：新增監控功能碼 16（寫入多個暫存器），補齊多暫存器寫入繞過之漏報。
#   v3（watch_sensor_writes=T）：改以「暫存器語意權限規則」判斷保持暫存器寫入（涵蓋 FC6 與 FC16）：
#        - 回報水位 HR0 為感測讀值，PLC 唯讀不寫、任何來源皆不應寫入（包含合法 PLC IP 亦觸發高風險告警，
#          用於檢出 PLC 主機遭入侵後以合法 IP 竄改感測值之攻擊）。
#        - 取樣間隔 HR1 僅允許授權工程師站寫入，消除合法工程維護誤報；其餘來源寫入一律告警。
#        - 其餘未定義保持暫存器（HR2 以後）不應被寫入，一律告警以避免未告警即放行。
#      線圈（抽水機控制）於各版本均沿用 IP 白名單（僅允許 PLC 寫入），並涵蓋 FC5 與 FC15。
#      寫入類功能碼總計涵蓋：FC5、FC6、FC15、FC16。
#
# 規則設計依據：由正常通訊基準線觀察，OpenPLC Runtime 4.4.0（172.30.0.20）對現場設備（172.30.0.10）
# 僅執行 FC3 讀取保持暫存器與 FC5 寫入線圈 0，從不寫入 HR0／HR1。
# 注意：本腳本僅監控目的 IP 為 field_device（172.30.0.10）的流量，未涵蓋 HMI 到 PLC 區段。
#       此外，v3 之 NOTICE 沿用 Zeek 預設 3600 秒抑制時間，詳見 README 實測說明。
#
# 離線重跑用法（請指定 TZ=UTC 以對應報告時間軸）：
#   TZ=UTC zeek -C -r run.pcap detect_writes.zeek                                                  # v1
#   TZ=UTC zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T                             # v2
#   TZ=UTC zeek -C -r run.pcap detect_writes.zeek OTLab::watch_sensor_writes=T                     # v3
#   TZ=UTC zeek -C -r run.pcap detect_writes.zeek OTLab::watch_multi=T OTLab::watch_sensor_writes=T # v3（併開無副作用）
#
@load base/frameworks/notice

module OTLab;

export {
    redef enum Notice::Type += {
        Unauthorized_Modbus_Write,    # v1/v2：非授權來源寫入
        Sensor_Value_Tampering,       # v3：寫入感測值暫存器（回報水位），任何來源均不允許
        Unauthorized_Config_Change    # v3：非工程師站修改設定（取樣間隔）
    };

    ## 現場設備的 IP
    const field_device: addr = 172.30.0.10 &redef;
    ## 能寫「線圈（抽水機）」的來源：只有 PLC
    const allowed_writers: set[addr] = { 172.30.0.20 } &redef;
    ## 工程師站：維護時段可寫「取樣間隔」(v3)
    const eng_station: addr = 172.30.0.40 &redef;
    ## 感測值暫存器（回報水位 HR0）：任何人都不該寫
    const sensor_registers: set[count] = { 0 } &redef;
    ## 設定暫存器（取樣間隔 HR1）：僅工程師站可寫
    const config_registers: set[count] = { 1 } &redef;

    ## F＝規則 v1；T＝加看功能碼 16（v2）
    const watch_multi: bool = F &redef;
    ## T＝啟用 v3 暫存器語意規則（寫入保持暫存器改用 check_registers 判斷）
    const watch_sensor_writes: bool = F &redef;
}

# v1/v2：靠來源 IP 白名單
function check(c: connection, fc: count, address: count, value: string)
    {
    if ( c$id$resp_h != field_device )
        return;
    if ( c$id$orig_h in allowed_writers )
        return;
    local msg = fmt("Unauthorized write: src %s -> %s, fc %d, addr %d, value %s",
                    c$id$orig_h, c$id$resp_h, fc, address, value);
    print fmt("[ALERT] %s src=%s dst=%s fc=%d addr=%d value=%s",
              strftime("%Y-%m-%d %H:%M:%S", network_time()), c$id$orig_h, c$id$resp_h, fc, address, value);
    NOTICE([$note=Unauthorized_Modbus_Write, $conn=c, $msg=msg,
            $identifier=cat(c$id$orig_h, fc, address, value)]);
    }

# v3：暫存器語意規則。不看來源是否在白名單，改依「寫入的暫存器屬性」判斷：
# 感測值任何來源都不該寫（含 PLC），設定僅工程師站可寫。
function check_registers(c: connection, fc: count, start: count, n: count)
    {
    if ( c$id$resp_h != field_device )
        return;
    local i = 0;
    while ( i < n )
        {
        local reg = start + i;
        if ( reg in sensor_registers )
            {
            # 回報水位是感測值：PLC 唯讀不寫，任何來源寫入均視為竄改（含 PLC IP）
            print fmt("[ALERT-HIGH] %s SENSOR TAMPERING src=%s dst=%s fc=%d reg=%d",
                      strftime("%Y-%m-%d %H:%M:%S", network_time()), c$id$orig_h, c$id$resp_h, fc, reg);
            NOTICE([$note=Sensor_Value_Tampering, $conn=c,
                    $msg=fmt("Sensor value tampering: src %s wrote reported-level register %d (fc %d); this register must never be written by anyone",
                             c$id$orig_h, reg, fc),
                    $identifier=cat(c$id$orig_h, "sensor", reg)]);
            }
        else if ( reg in config_registers )
            {
            if ( c$id$orig_h != eng_station )
                {
                print fmt("[ALERT] %s UNAUTHORIZED CONFIG WRITE src=%s dst=%s fc=%d reg=%d",
                          strftime("%Y-%m-%d %H:%M:%S", network_time()), c$id$orig_h, c$id$resp_h, fc, reg);
                NOTICE([$note=Unauthorized_Config_Change, $conn=c,
                        $msg=fmt("Unauthorized config write: src %s wrote sample-interval register %d (fc %d); only the engineering station may write it",
                                 c$id$orig_h, reg, fc),
                        $identifier=cat(c$id$orig_h, "config", reg)]);
                }
            # 來源是工程師站 → 視為合法維護，不告警（實務上應再比對核准維護時段）
            }
        else
            {
            # 未定義的保持暫存器：現場設備只使用 HR0、HR1，其餘不應被寫入，一律告警
            # （避免 v3 對未列管暫存器放行，反而比 v1/v2 的 IP 白名單寬鬆）
            print fmt("[ALERT] %s UNAUTHORIZED WRITE (undefined register) src=%s dst=%s fc=%d reg=%d",
                      strftime("%Y-%m-%d %H:%M:%S", network_time()), c$id$orig_h, c$id$resp_h, fc, reg);
            NOTICE([$note=Unauthorized_Modbus_Write, $conn=c,
                    $msg=fmt("Unauthorized write to undefined register: src %s wrote register %d (fc %d)",
                             c$id$orig_h, reg, fc),
                    $identifier=cat(c$id$orig_h, "undef", reg)]);
            }
        ++i;
        }
    }

event modbus_write_single_register_request(c: connection, headers: ModbusHeaders, address: count, value: count)
    {
    if ( watch_sensor_writes )
        check_registers(c, 6, address, 1);                 # v3：暫存器語意規則
    else
        check(c, 6, address, fmt("%d", value));            # v1/v2：IP 白名單
    }

event modbus_write_single_coil_request(c: connection, headers: ModbusHeaders, address: count, value: bool)
    {
    # 線圈（抽水機）在各版本都沿用 IP 白名單：只有 PLC 能寫
    check(c, 5, address, fmt("%s", value));
    }

event modbus_write_multiple_coils_request(c: connection, headers: ModbusHeaders, start_address: count, coils: ModbusCoils)
    {
    # FC15 寫入多個線圈：與 FC5 同屬線圈寫入，各版本一律沿用 IP 白名單（只有 PLC 能寫）
    check(c, 15, start_address, fmt("%s", coils));
    }

event modbus_write_multiple_registers_request(c: connection, headers: ModbusHeaders, start_address: count, registers: ModbusRegisters)
    {
    if ( watch_sensor_writes )
        check_registers(c, 16, start_address, |registers|);   # v3：暫存器語意規則（不受 watch_multi 影響）
    else if ( watch_multi )
        check(c, 16, start_address, fmt("%s", registers));    # v2：IP 白名單
    }
