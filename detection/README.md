# กฎตรวจจับ AD

ติดตั้ง `purple_ad.xml` ด้วย `setup/Install-ManagerRules.sh` บน WAZUH กฎออกแบบและทดสอบกับ manager 4.14.11 เลข ID ต้องไม่ชนกับกฎในเครื่อง ใช้ installation ใหม่ตาม README

| Rule ID | Level | Parent / เงื่อนไขเพิ่มเติม | ATT&CK ที่สัญญาณสัมพันธ์ |
|---|---:|---|---|
| 110101 | 6 | Sysmon 1 ลงท้ายชื่อไฟล์ SharpHound.exe | T1087.002 |
| 110102 | 2 | Security audit failure 4771, Status 0x18, IPv4 ใน subnet ของแล็บ และมีชื่อบัญชี | กฎฐานสำหรับ 110103 |
| 110103 | 9 | กฎฐาน 4 ครั้งใน 60 วินาที บน agent เดียวกัน source IP เดียวและ targetUserName ต่างตาม different_field | T1110.003 |
| 110104 | 8 | Security 4768 สำเร็จ Status 0x0 และ PreAuthType 0 | T1558.004 |
| 110105 | 7 | Security 4769 สำเร็จสำหรับ svc_report, ticketEncryptionType 0x17 (RC4-HMAC) | T1558.003 |
| 110106 | 6 | Sysmon 1 ลงท้าย wsmprovhost.exe บนเครื่องรับ session | T1021.006 |
| 110107 | 12 | Security 4728 และ targetSid เป็น domain SID ลงท้าย RID 512 ผ่าน parent 60159 | T1098.007 |
| 110108 | 6 | Security 4720 ที่ DC01, targetDomainName เป็น CORP | T1136.002 |

Manager ใช้เวลา **รับ** เหตุการณ์เพื่อทำ correlation ใน replay ส่วน systemTime ใน fixture เป็นเวลาที่กำหนดไว้ รูปแบบ IP แบบ IPv4 กับ IPv4-mapped IPv6 ที่เขียนต่างกันอาจถูกแยก bucket ค่า different_field เป็นการเปรียบเทียบของ Wazuh จึงไม่ควรใช้แทนการนับ distinct users แบบฐานข้อมูล ควรตรวจรายชื่อบัญชีในหน้าต่างเวลาก่อนเปิด incident

กฎฐาน level 2 อยู่ต่ำกว่า alert threshold 3 ของ manager ตั้งต้น การพบ custom alert 7 กฎจึงตรงกับ XML ที่นิยามไว้ 8 กฎ 4769 มีหลาย parent ใน ruleset รวมถึง 92651 ที่จัด remote logon เป็น level 0 เมื่ออัปเกรดให้รันทดสอบทั้งชุดอีกครั้ง [Wazuh rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)

## สัญญาณประกอบที่ใช้ไล่เหตุการณ์

| ที่เก็บ | Event ID | ความหมาย / วิธีใช้ |
|---|---|---|
| DC Security | 4768, 4769, 4771 | การออก TGT, service ticket และ pre-auth failure ตามลำดับ ตรวจ status, source IP, บัญชี และ service |
| DC Security | 4776, 4740 | NTLM credential validation และ account lockout กฎ 110103 ครอบคลุมเฉพาะ Kerberos |
| ปลายทาง Security | 4624, 4625, 4688 | สำเร็จ/ล้มเหลว และ process creation เทียบเวลา, Logon ID, command line |
| DC Security | 4720, 4728, 4729, 4726 | สร้างบัญชี เพิ่ม/ลบสมาชิก global group และลบบัญชี ตรวจ actor และ target SID |
| Windows Sysmon Operational | 1, 3 | Process พร้อม parent/hash และ network connection ตาม filter ของแล็บ |
| ปลายทาง WinRM Operational | เหตุการณ์ในช่วง session | เทียบกับ 4624 type 3 และ process บนเครื่องเดียวกัน ตรวจ source, user และเวลา |

Sysmon config เขียนเฉพาะแล็บตาม schema ของ Microsoft เก็บ ProcessCreate ทั้งหมดพร้อม SHA256 และ NetworkConnect เฉพาะ TCP destination port 389, 5985, 5986 เพื่อลดปริมาณ log บนเครื่องเล็ก LDAPS และพอร์ตอื่นอยู่นอก filter ตรวจ Security 4688 และ WinRM เพิ่มได้ สคริปต์เปิด audit subcategory ด้วยชื่ออังกฤษและลบ Security XPath เดิมของ Wazuh agent ที่อาจกรองบาง Event ID ออก คำสั่งที่มี secret ใน argument อาจติด 4688/Sysmon จึงป้อนรหัสผ่านใน prompt [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Wazuh EventChannel](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
