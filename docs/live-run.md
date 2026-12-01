# Live Run · เส้นทาง A — ปิด gap end-to-end ด้วย VM จริง

เอกสารนี้เป็น runbook เฉพาะสำหรับ **เส้นทาง A**: นำ telemetry จาก Windows VM จริงเข้า Wazuh ผ่าน agent แล้วพิสูจน์ลูกโซ่หลักฐานครบวง `เหตุการณ์ต้นทาง → agent (ไม่ใช่ id 000) → alert ID → Dashboard` อย่างน้อย 1 กรณี โดยไม่ต้องรัน exploit จริง ใช้เหตุการณ์ควบคุมที่ปลอดภัย (สร้างบัญชี **disabled** → Security 4720 → rule 110108)

> ทำไมเลือกกรณีนี้: 4720 จากการสร้างบัญชี disabled ไม่ให้สิทธิ์ใคร ไม่เปิดช่องโจมตี แต่สร้าง Security event จริงบน DC ที่กฎ 110108 จับได้ จึงวัด pipeline จริงได้โดยไม่ต้องมีการบุกรุก เทียบ [รายงานหลัก ข้อ 7.2](ad-lab.md) ที่ระบุขั้นนี้เป็น milestone ถัดไป

ขั้นนี้ยังเป็นข้อมูลสังเคราะห์ในแง่เนื้อหา (บัญชีสมมติ โดเมน `corp.test` ปิดเน็ต) แต่เปลี่ยนจาก "replay เข้า analysisd ตรง ๆ" เป็น "เหตุการณ์จริงเดินทางผ่าน agent → Filebeat → indexer → Dashboard" ซึ่งคือสิ่งที่ replay วัดไม่ได้

## 1. สโคปและทรัพยากรสำหรับเครื่องนี้

ยืนยันจาก host: AMD Ryzen 7 6800HS (8c/16t), RAM 23.3 GiB, disk C: ว่าง ~122 GiB, SVM เปิด, Docker + Python พร้อม (ฝั่ง replay เดิมใช้ได้) Stage-1 เปิดแค่ 2 VM

| VM | RAM | Disk (dynamic) | บทบาทใน Stage-1 |
|---|---:|---:|---|
| DC01 | 2 GiB | 40 GiB max | Domain Controller + DNS, รัน live probe |
| WAZUH | 8 GiB | 50 GiB max | manager + indexer + dashboard |
| รวม guest | 10 GiB | ≤ 90 GiB | เหลือ host ~13 GiB |

ข้อควรระวัง disk: ISO สองตัว (server ~5 GiB, wazuh OVA ~2 GiB) + VM ที่โตขึ้น + snapshot อาจกิน 90–100 GiB รวม ให้ทำตามนี้

- ยังไม่ต้องสร้าง CLIENT01 / CLIENT02 / ATTACKER ใน Stage-1
- หลังติดตั้ง OS เสร็จ ย้าย/ลบ `media/server.iso` ออกจาก disk ที่ตึง (เก็บสำเนาบนที่เก็บนอกแล็บไว้ทำซ้ำ)
- ถ่าย snapshot เฉพาะจุดที่จำเป็น (หลัง promote, หลังตั้ง telemetry) ลบ snapshot เก่าที่ไม่ใช้

## 2. ลูกโซ่หลักฐานที่ต้องได้

```mermaid
flowchart LR
    P["Invoke-LiveProbe.ps1<br/>สร้างบัญชี disabled บน DC01"] --> E["Security 4720<br/>record R บน DC01"]
    E --> X["XML ใน C:\\PurpleAD-Evidence"]
    E --> AG["Wazuh agent DC01<br/>(agent.id ≠ 000)"]
    AG --> M["manager · rule 110108"]
    M --> AJ["alerts.json → export-live.py<br/>probe-alert.json"]
    M --> DB["Dashboard Discover<br/>rule.id 110108 · agent.name DC01"]
    DB --> SS["screenshot ที่ ID ตรงกับ JSON"]
```

ครบวงเมื่อค่าเหล่านี้ **ตรงกันทั้งสามที่** (XML บน DC01, probe-alert.json บน WAZUH, ภาพ Dashboard): `event_id=4720`, `record`, `targetUserName=probe-xxxxxxxxxx`, และ `agent.id` ไม่ใช่ `000`

## 3. ลำดับรัน Stage-1

เตรียมสื่อและ tools ISO ตาม [README ข้อ 2](../README.md) ก่อน (ต้องมี VirtualBox + ADK `oscdimg` บน host) จากนั้น

### 3.1 สร้างและติดตั้งสองเครื่อง (host, PowerShell)

```powershell
.\setup\New-LabVM.ps1 DC01 .\media\server.iso
.\setup\New-LabVM.ps1 WAZUH .\media\wazuh.ova
```

ติดตั้ง DC01 จาก server ISO เลือก **Standard Evaluation (Server Core)** ตั้งรหัส Administrator เฉพาะแล็บ บูตจาก disk เปิด WAZUH ให้ boot OVA ตามคู่มือ หลังติดตั้ง OS สลับ optical ของ DC01 เป็น tools ISO (`PURPLEAD`, สมมติเป็น `D:`)

### 3.2 โดเมนและบัญชีสมมติ (DC01 console, Windows PowerShell 5.1 แบบ Administrator)

```powershell
Set-ExecutionPolicy -Scope Process RemoteSigned
D:\setup\Set-LabGuest.ps1 DC01     # ตั้ง IP .10 + ชื่อ + reboot
D:\setup\New-Forest.ps1            # promote → reboot (ใส่รหัส DSRM เฉพาะแล็บ)
# sign in เป็น CORP\Administrator
D:\setup\Add-LabDirectory.ps1      # OU + 12 ผู้ใช้ + svc_report (จะถาม password ของ staff01)
D:\setup\Add-LabRiskSamples.ps1    # ตัวอย่างค่าอ่อนแอที่ audit ได้
Get-ADUser -SearchBase 'OU=People,DC=corp,DC=test' -Filter * | Measure-Object
```

### 3.3 Wazuh manager (WAZUH console)

ดูชื่อ NIC จริงด้วย `ip -br link` แล้วแทน `enp0s3`

```bash
sudo mkdir -p /mnt/lab && sudo mount -o ro /dev/sr0 /mnt/lab
sudo bash /mnt/lab/setup/network-linux.sh WAZUH enp0s3
sudo bash /mnt/lab/setup/Install-ManagerRules.sh
sudo /var/ossec/bin/agent_control -l
```

> OVA ไม่มี optical drive ให้ปิด WAZUH แล้วเพิ่ม optical ที่ controller ว่างก่อน หรือใช้ tools ISO เฉพาะตอน mount rules

### 3.4 Telemetry + agent บน DC01 (DC01 console)

```powershell
D:\setup\Set-Telemetry.ps1 -Sysmon D:\packages\Sysmon64.exe -AgentMsi D:\packages\wazuh-agent.msi
Test-NetConnection 192.0.2.30 -Port 1514
```

ตรวจบน WAZUH ว่า `agent_control -l` แสดง **DC01 Active** และ `agent.id` ไม่ใช่ `000` ก่อนไปขั้นถัดไป ถ้า Disconnected ให้ไล่ตาม [README ข้อ 6.5](../README.md)

### 3.5 รัน live probe และเก็บหลักฐาน (DC01 console)

```powershell
D:\setup\Invoke-LiveProbe.ps1
```

สคริปต์สร้างบัญชี disabled 1 ราย บันทึก XML ใน `C:\PurpleAD-Evidence\<probe>.xml` และคืน JSON ที่มี `record`, `utc`, `target` **จด 3 ค่านี้ไว้** จากนั้นบน WAZUH ใช้ค่าจริงแทน `RECORD` และ `ACCOUNT`

```bash
sudo python3 /mnt/lab/export-live.py /var/ossec/logs/alerts/alerts.json RECORD ACCOUNT /tmp/probe-alert.json
cat /tmp/probe-alert.json
```

ใน Wazuh Dashboard → Discover → index `wazuh-alerts-*` ตั้งช่วงเวลารอบนั้น ใช้ DQL

```
rule.id: "110108" AND agent.name: "DC01"
```

ตรวจว่ามี `agent.id` ที่ไม่ใช่ `000` และ `data.win.system.eventRecordID` ตรงกับ `record` ที่จดไว้ แล้วถ่าย screenshot ที่เห็น rule ID, record และ alert id พร้อมกัน

## 4. ย้ายหลักฐานออกและบันทึก

1. ย้าย `<probe>.xml` (DC01) และ `probe-alert.json` (WAZUH) ออกผ่านสื่อเฉพาะแล็บ (เช่น virtual disk แยกที่ถอดหลัง shutdown) ห้ามเปิด shared folder/clipboard
2. เก็บลง `evidence/live-raw/<run>/` (โฟลเดอร์นี้ gitignore อยู่แล้ว เก็บ raw ที่ยังไม่กรอง)
3. คัดเฉพาะไฟล์/ภาพที่ตรวจเนื้อหาแล้วไม่มีข้อมูลเกินจำเป็น ไปวางเป็นหลักฐานเผยแพร่ เช่น `evidence/live-probe-4720.json` และ `evidence/live-probe-4720.png`

## 5. อัปเดตรายงานอย่างซื่อสัตย์

แก้เฉพาะเมื่อมีหลักฐานจริงในมือ ที่ [docs/ad-lab.md](ad-lab.md)

- ตาราง "สรุปผล" แถว **สถานการณ์โจมตีที่รันบน Windows จริง / ยืนยันผล end-to-end** จาก `0 / 0` → `1 / 1` (เฉพาะกรณี 4720/110108) อ้างไฟล์หลักฐานใหม่
- ข้อ 6 "ข้อจำกัด" ปรับประโยคที่บอกว่า "ยังไม่มี EVTX/alert จาก agent จริง" ให้ตรงกับผล โดยคง scope ว่ายืนยันแล้ว 1 กรณี ส่วน case 01–06 ยังเป็น replay
- ห้ามเปลี่ยนตัวเลข replay (24/24, 7 custom alerts) เพราะเป็นคนละการทดสอบ

## 6. Troubleshooting ที่พบบ่อย

| อาการ | ตรวจตามลำดับ |
|---|---|
| agent ขึ้น Disconnected | WazuhSvc running, TCP 1515 (enroll), TCP 1514, firewall ใน guest, `address` ใน ossec.conf = 192.0.2.30 |
| agent Active แต่ Dashboard ว่าง | `/var/ossec/logs/alerts/alerts.json` มี alert ไหม → Filebeat → indexer → index pattern `wazuh-alerts-*` → ช่วงเวลา |
| ไม่มี 4720 ใน Security | audit subcategory "User Account Management" เปิด success ไหม (`auditpol /get /category:*`), `SCENoApplyLegacyAuditPolicy=1` |
| 110108 ไม่เด้งทั้งที่มี 4720 | `data.win.system.computer` ตรง `DC01` และ `targetDomainName=CORP` ไหม, กฎโหลดไหม (`wazuh-analysisd -t`) |
| เวลาเพี้ยน ไล่ event ไม่ตรง | ทุก VM TZ=UTC, เทียบนาฬิกาก่อน run โดยเฉพาะหลัง restore snapshot |

## 7. เช็กลิสต์ Stage-1

- [ ] ลง VirtualBox + ADK, โหลด+ตรวจ hash สื่อ, สร้าง tools ISO
- [ ] สร้าง DC01 + WAZUH, ตรวจ internal switch `PurpleAD-Offline`, ไม่มี default route
- [ ] ติดตั้ง OS → promote → OU/บัญชี/ตัวอย่างความเสี่ยง
- [ ] ตั้ง WAZUH network + ลง rules → DC01 telemetry + agent → DC01 **Active, id ≠ 000**
- [ ] รัน `Invoke-LiveProbe.ps1` → จด record/utc/target
- [ ] export-live.py + Dashboard DQL + screenshot ที่ ID ตรงกัน
- [ ] ย้ายหลักฐานออก → `evidence/live-raw/<run>/` → คัดไฟล์เผยแพร่
- [ ] อัปเดต [รายงาน](ad-lab.md) เฉพาะกรณีที่ยืนยันได้ → [teardown](../teardown/README.md) เมื่อจบ

หลังปิด gap นี้แล้วค่อยพิจารณาต่อ Stage-2 (เพิ่ม CLIENT01 แล้ว trigger เหตุการณ์จริงของ case อื่น) หรือเส้นทาง B (ทำให้ exploit สำเร็จจริง) ตามทรัพยากรที่เหลือ
