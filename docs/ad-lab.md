# Active Directory · โจมตีแล้วตรวจจับ

**คำถามของแล็บ** เมื่อเห็น Windows Event ใน Wazuh เราบอกได้แค่ไหนว่าเกิดการโจมตี AD? ตัวอย่างที่ชัดที่สุดคือ Event 4769 บอกได้ว่า DC ออก service ticket ให้ใครและใช้ encryption แบบใด ส่วนการลองรหัสผ่านกับ ticket บนเครื่องอื่นเกิดภายหลังและไม่ทิ้ง event เพิ่มที่ DC

## 1. สรุปผล ณ 1 ธันวาคม 2026

| ตัวชี้วัด | ผล | หลักฐานและขอบเขต |
|---|---:|---|
| สถานการณ์ที่จำลอง telemetry | 7 | 7 fixtures รวม 24 records |
| เหตุการณ์ตรงตามผลที่คาด | 24/24 | 7 records เกิด custom alert อีก 17 records เป็น control หรือเหตุการณ์ก่อนถึง threshold |
| กฎที่เขียน / กฎที่สร้าง custom alert | 8 / 7 | กฎฐาน 110102 level 2 ใช้สะสม 4771 |
| ATT&CK sub-techniques ที่ map | 7 | นับ ID ไม่ซ้ำของกฎที่แจ้งเตือน |
| กรณีที่ positive fixture ไม่สร้าง custom alert | 2/7 รอบแรก → 0/7 รอบสุดท้าย | รอบแรกพลาด 4769 และ 4728 |
| ขั้นที่ข้อมูลบน DC มองไม่เห็นโดยตรง | 1 ที่ระบุชัด | Offline password cracking ในข้อ 4 อยู่นอกจุดเก็บ log |
| การโจมตีที่รันบน Windows จริง (Rubeus/BloodHound ฯลฯ) | 0 / 7 | ทั้ง 7 สถานการณ์ยังเป็น replay ไม่ได้ยิง exploit จริง |
| ยืนยัน pipeline end-to-end ด้วย live probe (ไม่ใช่การโจมตี) | **1 กรณี** | 4720 บน DC01 จริง → agent 001 → rule 110108 → alert `1796185373.3193363` ([หลักฐาน](../evidence/live-probe-4720.json)) |

หลักฐานรอบสุดท้ายมี `agent.id=000` จาก manager ชื่อ `replay-wazuh` ทุก alert ในภาพจับคู่กับ JSON ได้ด้วย `id` ส่วน `rule.id` เป็นเลขของกฎซึ่งซ้ำข้ามรอบได้ [รอบแรก](../evidence/replay-result.json) · [ผลรอบสุดท้ายและ raw alerts](../evidence/replay-verified.json) · [ภาพ Dashboard](../evidence/replay-dashboard.png)

## 2. สถาปัตยกรรมและการแบ่งเครือข่าย

```mermaid
flowchart LR
    subgraph LAB["corp.test · Internal Network · ไม่มี gateway"]
        U["CLIENT01 / CLIENT02"] -->|"DNS และ Kerberos"| D["DC01"]
        D -->|"Security และ Sysmon"| M["WAZUH"]
        U -->|"WinRM, Security, Sysmon"| M
        K["Kali · ATTACKER"] -->|"agent"| M
        U -->|"HTTPS Dashboard"| M
    end
    subgraph R["รอบที่มีหลักฐาน · loopback เท่านั้น"]
        E["Event XML สังเคราะห์"] --> A["Wazuh analysisd"] --> J["alert JSON"]
        J --> I["นำเข้า replay index"] --> V["Discover / screenshot"]
    end
```

ตาราง IP, RAM, CPU และลำดับเปิดเครื่องสำหรับ host RAM จำกัดอยู่ใน [สถาปัตยกรรม](architecture.md) เราเลือก Wazuh OVA แยกจาก Kali เพื่อให้ปิด Kali ได้ขณะที่ DC ส่ง log

## 3. ค่าที่อ่อนแอและผลของการตั้งค่า

| จุดที่ศึกษา | สภาพที่สคริปต์สร้างบน VM | ความเสี่ยงและสิ่งที่ตรวจ |
|---|---|---|
| Service account กับ SPN | svc_report มี SPN HTTP/report.corp.test และรหัสสุ่มเฉพาะบัญชี | SPN ใช้ในงานปกติ ความเสี่ยงเพิ่มเมื่อรหัสเดาง่ายหรือเก่า ตรวจ owner, password age, supported encryption และพิจารณา gMSA |
| Kerberos pre-auth | template-legacy มี DoesNotRequirePreAuth=True และ Enabled=False | flag นี้เสี่ยงเมื่ออยู่บนบัญชีที่ใช้งานได้ ตรวจสอง property พร้อมกัน ตัวอย่าง 4768 มาจาก fixture ของผู้ใช้สมมติ |
| Password policy | Lab-Legacy-Example เป็น fine-grained policy สั้น 6 ตัว ไม่มี complexity, history หรือ lockout และไม่มี subject | policy เช่นนี้ลดต้นทุนการเดารหัสถ้ามีผลกับผู้ใช้ ตรวจ resultant policy กับรายชื่อ subject แยกกัน รูปแบบ 4771 เพียงอย่างเดียวบอกไม่ได้ว่าผู้ใช้ตั้งรหัสซ้ำ |
| สิทธิ์กว้าง | Domain Users อ่านไฟล์ mock-payroll.txt ที่มีข้อมูลสมมติได้ตาม ACL บน DC01 | ผู้ใช้กว้างเกินหน้าที่ในระดับ file ACL การเข้าถึงจริงยังขึ้นกับสิทธิ์เข้าเครื่องหรือ share ด้วย ตรวจ ACL จาก icacls แล้วเทียบกลุ่มที่ควรอ่านได้ |
| Domain Admin / local admin | LabReaders และ LabSupport เป็น global security groups สำหรับบัญชีสมมติ และ ยังไม่มีกราฟจาก BloodHound | ไม่มีหลักฐานเส้นทางยกระดับสิทธิ์ ข้อ 6 ใช้การแก้สมาชิกกลุ่มที่ปลายทางของสมมติฐาน |

ดู [สคริปต์ตั้งตัวอย่างความเสี่ยง](../setup/Add-LabRiskSamples.ps1) และ [บัญชี/กลุ่ม](../setup/Add-LabDirectory.ps1)

## 4. สถานการณ์และหลักฐานทีละข้อ

จาก repo root รัน `python detection/replay.py --case NN --out state/caseNN.json` แทน NN ด้วยหมายเลขสองหลักในตาราง ทุกแถวใช้ Windows EventChannel decoder ของ Wazuh จริง ค่า record ID และ IOC ด้านล่างเป็นข้อมูลสังเคราะห์ ส่วน alert ID เป็นค่าที่อ่านจากผลรันจริง เวลาในตารางคือ UTC ของ manager วันที่ 1 ธ.ค. 2026

| ข้อ / เทคนิค | เหตุการณ์ที่ป้อนและสิ่งที่คาด | Record → Wazuh alert ID | UTC |
|---|---|---|---|
| 01 Recon · T1087.002 | Sysmon 1 บน CLIENT01 พบ image ลงท้าย SharpHound.exe → 110101 | 9001 → `1796132074.0` | 13:34:34 |
| 02 Password spraying · T1110.003 | DC01 มี 4771 / 0x18 จาก 192.0.2.50 ต่อ staff01–04 → 110103 ที่ครั้งที่สี่ | 9011–9014 → `1796132087.1061` | 13:34:47 |
| 03 AS-REP · T1558.004 | DC01 ออก 4768 สำหรับ staff07 ด้วย PreAuthType 0 → 110104 | 9015 → `1796132088.3368` | 13:34:48 |
| 04 Kerberoasting · T1558.003 | DC01 ออก 4769 ให้ svc_report แบบ 0x17 → 110105 และ การ crack offline ไม่มี event เพิ่ม | 9017 → `1796132090.4465` | 13:34:50 |
| 05 Lateral movement ผ่าน WinRM · T1021.006 | Sysmon 1 บน CLIENT01 พบ wsmprovhost.exe ในบริบท CORP\\staff02 → 110106 | 9019 → `1796132092.5604` | 13:34:52 |
| 06 เพิ่มสิทธิ์ผ่านกลุ่ม · T1098.007 | DC01 มี 4728 และ targetSid ลงท้าย -512 → 110107 | 9021 → `1796132094.7894` | 13:34:54 |
| 07 Persistence ผ่านบัญชีโดเมน · T1136.002 | DC01 มี 4720, target เป็น CORP\\lab-audit-probe → 110108 | 9023 → `1796132096.10350` | 13:34:56 |

ใช้ธง `expected` ใน [fixtures](../attacks/) ตรวจตัวอย่างลบ ใช้ `data.win.system.systemTime` สำหรับเวลาเหตุการณ์ต้นทาง และ `timestamp` สำหรับเวลา manager [JSON หลักฐาน](../evidence/replay-verified.json)

## 5. ตรวจจับอะไรได้ และหลักฐานขาดอะไร

| กรณี | ตรวจจับได้ใน replay | ข้อจำกัด / false positive | ข้อมูลที่ต้องเพิ่มเพื่อสืบสวน |
|---|---|---|---|
| Recon | ชื่อ process ตรงตัวจาก Sysmon 1 | ชื่อไฟล์อย่างเดียวยืนยันการอ่าน AD ไม่ได้ ทีมตรวจสอบอาจใช้เครื่องมือเดียวกัน | เทียบ hash, command line, ผู้รัน, ช่วงงานตรวจสอบ และ LDAP activity ที่ DC |
| Spray | 4771 หลายบัญชีจากต้นทางเดียวผ่าน threshold | app ที่ยังใช้ credential เก่าอาจก่อสัญญาณคล้ายกัน การทดสอบนี้ไม่ครอบคลุม NTLM | เทียบ 4776/4625, target users, ชนิด client และ success ที่ตามมา |
| AS-REP | 4768 สำเร็จโดย pre-auth type 0 | บัญชี legacy ที่ตั้งค่าแบบนี้ก็ให้ event ได้ | ตรวจ Enabled, flag และ owner ของบัญชี เทียบ source กับ baseline |
| Kerberoasting | 4769 แบบ RC4 สำหรับ service account ที่ตั้งเฝ้า | legacy service ทำให้เกิด ticket ชนิดเดียวกัน กฎนี้ไม่ครอบคลุม AES | เทียบ request rate, service ที่ผู้ใช้เข้าปกติ และ encryption policy |
| Offline crack | **ตรวจจาก DC/Wazuh agent บน DC ไม่ได้** | การคำนวณบนเครื่องอื่นไม่ติดต่อ KDC | หากควบคุมเครื่องที่คำนวณได้จึงเก็บ endpoint process/file telemetry ที่นั่น การเห็น logon ภายหลังยังพิสูจน์วิธีได้รหัสไม่ได้ |
| WinRM | พบ provider host เริ่มทำงานจาก Sysmon 1 | งาน remote administration ปกติก็ให้ process เดียวกัน ยืนยัน pass-the-hash หรือเจ้าของ credential ไม่ได้ | เทียบ 4624 type 3, WinRM Operational, parent/child, source address และ maintenance window |
| ยกระดับสิทธิ์ | จับการเพิ่มสมาชิก global group ที่มี RID 512 จาก 4728 | change ที่อนุมัติก็เกิด event นี้ เส้นทางก่อนหน้าไม่ปรากฏใน event | ตรวจ subject, member SID, approver และ inventory สิทธิ์ก่อน/หลัง ต้องมีกราฟที่เก็บจริงจึงอ้าง BloodHound path ได้ |
| Persistence | จับการสร้างบัญชีโดเมนจาก 4720 | onboarding และ probe ฝั่งผู้ดูแลสร้างสัญญาณนี้ได้ บัญชี disabled ยังใช้ sign in ไม่ได้ | ตรวจ 4722, การให้สิทธิ์, logon ครั้งแรก และ ticket อนุมัติ |

**สิ่งที่แก้จากผลทดสอบ** รอบแรก Wazuh ถอดรหัส record 9017 และ 9021 ได้ แต่ custom rule พลาดทั้งสองรายการ สำหรับ 4769 ในตัวอย่าง remote IP มี parent 92651 ที่ level 0 ส่วนการเพิ่มสมาชิก Domain Admins ถูกกฎเฉพาะ 60159 จับก่อน หลังผูก custom rule กับ parent ที่ตรงและจำกัด 110107 ให้เป็น 4728 แล้ว ทั้งสอง alert ออก และ controls ยังผ่าน ค่า frequency ของกฎ 110103 ทดสอบทั้งบัญชีเดิมซ้ำ, หลายบัญชีคนละ IP และหลายบัญชี IP เดียว รายละเอียด level, parent และเงื่อนไขครบใน [ตารางกฎ](../detection/README.md)

![หน้า Discover ของ replay index แสดง 7 custom alerts พร้อม rule ID, event ID และ alert ID](../evidence/replay-dashboard.png)

ATT&CK mapping บอกพฤติกรรมที่กฎช่วยสืบสวน ความมั่นใจในการระบุการบุกรุกขึ้นกับบริบทและหลักฐานประกอบ [Account Discovery](https://attack.mitre.org/techniques/T1087/002/) · [Password Spraying](https://attack.mitre.org/techniques/T1110/003/) · [AS-REP Roasting](https://attack.mitre.org/techniques/T1558/004/) · [Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) · [WinRM](https://attack.mitre.org/techniques/T1021/006/) · [Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) · [Domain Accounts](https://attack.mitre.org/techniques/T1136/002/)

## 6. ข้อจำกัดของแล็บ

- สร้างแล็บ VM จริงแล้ว (DC01 Windows Server 2022 Core เป็น DC ของ corp.test + WAZUH OVA) และยืนยัน pipeline end-to-end ได้ **1 กรณี** คือ live probe 4720 → Wazuh agent (id 001) → rule 110108 → alert บน manager จริง ([หลักฐาน](../evidence/live-probe-4720.json)) ส่วน CLIENT01/ATTACKER และการโจมตีจริง (Kerberoast/AS-REP/spray crack) ยังไม่ได้ทำ จึงยังไม่มีหลักฐาน end-to-end ของ case 01-06
- รอบ replay ส่งข้อความที่มี Windows Event XML เข้า manager โดยตรง การนำ alert JSON เข้า replay index ทำแยกจาก Filebeat ผลนี้จึงยังใช้วัด agent delivery, indexing latency หรืออัตรา log สูญหายของ VM ไม่ได้
- Fixtures มีข้อมูลขั้นต่ำสำหรับตรวจเงื่อนไขและมี control จำนวนจำกัด ผล 24/24 เป็น regression test ของตัวอย่างที่กำหนด ยังไม่มี production baseline สำหรับวัด precision, recall หรือ false positives ต่อวัน
- มี DC เดียวและ subnet เดียว ข้อ 6 ยังไม่มีหลักฐานการได้สิทธิ์ Domain Admin ส่วนข้อ 7 ยังไม่มีหลักฐานว่าบัญชีเคยถูกใช้เพื่อคงสิทธิ์

## 7. บทเรียนและงานต่อ

1. เมื่อกฎเงียบ ให้แยก “ไม่มี event”, “decoder อ่านไม่ได้” และ “กฎอื่นชนะ” กรณี 4769 ในรอบแรกจะวิเคราะห์ผิดทันทีหากดูแต่ Dashboard
2. ขั้นถัดไปที่ตรวจได้โดยไม่ต้องมีการบุกรุก คือสร้าง disabled probe บน DC01 แล้วจับคู่ source XML → agent ID → alert ID → Dashboard จึงนับผล end-to-end ได้หนึ่งกรณี ดูขั้นตอนเต็มที่ [live-run.md](live-run.md)
3. เก็บกิจกรรมงานปกติของ staff01 คนละช่วงกับการตั้งค่าเริ่มต้น ใช้ข้อมูลนั้นวัด false positives และปรับกฎ RC4/WinRM จากนั้นรัน fixtures ทั้งหมดซ้ำเพื่อตรวจ regression

## 8. วิธีสร้างใหม่

เริ่มที่ [README และเช็กลิสต์](../README.md) สำหรับ replay ใช้ `detection/replay.py` และ `detection/capture-dashboard.py` สำหรับ Windows VM ให้สร้างเครือข่ายและ VM ก่อน จึง promote, join, ลง telemetry, ตรวจ agent และรัน live probe เสร็จแล้วทำตาม [วิธีปิดและลบแล็บ](../teardown/README.md)
