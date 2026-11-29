PROGRAM main
  VAR
    reported_level : INT AT %IW0 ; (* 對齊 Remote Device read_level_0 *)
    level_hmi : INT AT %QW0 ; (* Modbus Server 保持寄存器 0（給 HMI） *)
    pump_out : BOOL AT %QX0.0 ; (* Modbus Server 線圈 0（給 HMI） *)
    pump_state : BOOL := FALSE; (* 內部遲滯狀態 *)
  END_VAR

IF reported_level >= 150 THEN
  pump_state := TRUE;
ELSIF reported_level <= 100 THEN
  pump_state := FALSE;
END_IF;

pump_out  := pump_state;
level_hmi := reported_level;

END_PROGRAM