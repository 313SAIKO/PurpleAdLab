# Active Directory · โจมตีแล้วตรวจจับ

![SIEM](https://img.shields.io/badge/SIEM-Wazuh%204.14.11-005792)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-7%20sub--techniques-critical)
![Custom rules](https://img.shields.io/badge/custom%20rules-8-success)
![Lab](https://img.shields.io/badge/lab-offline%20%2F%20host--only-lightgrey)
![Data](https://img.shields.io/badge/data-100%25%20synthetic-blueviolet)

> แล็บ **Purple Team** บนโดเมน Active Directory จำลอง — จำลองการโจมตี AD ที่พบบ่อยในองค์กรจริง ส่ง log เข้า **Wazuh SIEM** เขียน custom detection rules เอง map กับ **MITRE ATT&CK** แล้วสรุปตรงๆ ว่ากรณีไหนจับได้/จับไม่ได้พร้อมเหตุผล ข้อมูลสังเคราะห์ทั้งหมด รันบนเครือข่ายปิด

### ไฮไลต์ผลงาน

| ด้าน | ผล |
|---|---|
| สถานการณ์โจมตีที่จำลอง | **7** (Recon → Spray → AS-REP → Kerberoast → Lateral → Priv-esc → Persistence) |
| MITRE ATT&CK ที่ map | **7** sub-techniques |
| Custom Wazuh rules | **8** (แจ้งเตือนจริง 7 + กฎฐานทำ correlation) |
| หลักฐาน replay ที่ยืนยัน | **24/24** records ผ่าน — เทียบ rule ID / record ID / alert ID ได้ทุกตัว |
| จุดเด่น | ระบุ**ตรงๆ** ว่ากรณีไหน detector มองไม่เห็น (เช่น offline crack) พร้อมเหตุผลและทางแก้ ไม่กุผล |

📄 [รายงานฉบับเต็ม (ไทย)](docs/ad-lab.md) · 🏗️ [สถาปัตยกรรม + ผังเครือข่าย](docs/architecture.md) · 🧪 [หลักฐาน JSON](evidence/replay-verified.json) · 🖥️ [runbook รัน VM จริง](docs/live-run.md)

> **ขอบเขตปัจจุบัน (ซื่อสัตย์):** การตรวจจับ 7 สถานการณ์ยืนยันด้วย replay เข้า Wazuh 4.14.11 จริง (decoder + rules จริง) **และยืนยัน pipeline end-to-end บน VM จริงได้ 1 กรณี** — live probe 4720 บน DC01 → Wazuh agent (id 001) → rule 110108 → alert บน manager จริง ([หลักฐาน](evidence/live-probe-4720.json)) ส่วนการยิง exploit จริงของ case 01-06 ยังไม่ได้ทำ ดู [docs/live-run.md](docs/live-run.md)

---

ผลงานด้าน Detection Engineering สำหรับโดเมนจำลอง `corp.test` ผู้ตรวจพอร์ตสามารถเปิด [รายงานภาษาไทย](docs/ad-lab.md) แล้วเทียบ rule ID, Windows record ID และ Wazuh alert ID กับ [หลักฐาน JSON](evidence/replay-verified.json) และ [ภาพ Dashboard](evidence/replay-dashboard.png) ได้ทันที

**ผลที่ทำแล้ว** Wazuh 4.14.11 ประมวลผล EventChannel สังเคราะห์ 24 รายการจาก 7 สถานการณ์ ได้ custom alert 7 รายการ และผ่านเกณฑ์ทั้ง 24 รายการ มี 8 custom rules รวมกฎฐานสำหรับ correlation เครื่อง Windows VM ยังไม่ได้รัน การเดารหัสผ่าน การถอด ticket และการยึดบัญชีใช้การทดสอบสัญญาณที่ detector มองเห็น รายละเอียด IOC และข้อจำกัดอยู่ในรายงาน

## 1. ทำซ้ำผลในรายงานบน host

ต้องมี Python 3.9+ และ Docker ที่รัน Linux containers ใช้เครื่องจัดเตรียมภายนอกแล็บโหลด image ต่อไปนี้จากผู้เผยแพร่ แล้วขนเข้า host ผ่าน `docker save -o images.tar <ชื่อ image ทั้งหมด>` และ `docker load -i images.tar` หาก host offline อยู่แล้ว สำหรับผล JSON ใช้แค่ image แรก ที่เหลือใช้จับภาพ Dashboard

```text
wazuh/wazuh-manager:4.14.11
wazuh/wazuh-indexer:4.14.11
wazuh/wazuh-dashboard:4.14.11
zaproxy/zap-stable:2.17.1
```

จาก repo root ใน PowerShell รัน

```powershell
python detection/replay.py --out state/my-run.json
python detection/capture-dashboard.py state/my-run.json state/my-dashboard.png
```

สคริปต์ใช้ `--pull never` และ network namespace ที่มีเฉพาะ loopback ขั้นแรกเก็บ alert ที่ manager สร้างจริง ขั้นสองนำ alert จากไฟล์รอบนั้นเข้า index `purple-ad-replay-alerts` แล้วถ่ายหน้า Discover ด้วย Firefox ที่มากับ image ท้องถิ่น บน Dashboard ชั่วคราวนี้เปิดเฉพาะ loopback และปิด security plugin สำหรับการอ่านหลักฐานใน namespace เดียวกัน Wazuh OVA สำหรับ VM ใช้การยืนยันตัวตนตามปกติ วันเวลาและ alert ID เปลี่ยนทุกครั้ง ให้เทียบ rule ID, record ID และผลของ control ตั้งชื่อไฟล์ผลลัพธ์ใหม่ต่อรอบ

## 2. เตรียมสื่อ VM บนเครื่องนอกแล็บ

ใช้ host x86-64 เปิด VT-x/AMD-V, ติด VirtualBox 7.x base package และ Windows ADK Deployment Tools ที่มี `oscdimg.exe` เปิด Deployment and Imaging Tools Environment แล้วเรียก PowerShell เพื่อให้พบ `oscdimg` ใช้สื่อ en-US ตามตาราง บันทึกชื่อรุ่นและ checksum ของชุดที่ใช้จริง เก็บ binary ไว้นอก Git

| ตำแหน่งที่เตรียมใต้ repo | สื่อและวิธีตรวจ |
|---|---|
| `media/server.iso` | Windows Server 2022 Standard Evaluation x64 จาก [Microsoft Evaluation Center](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2022) |
| `media/client.iso` | Windows 10 Enterprise LTSC 2021 Evaluation en-US x64 รุ่น 19044.1288 ใช้สื่อ evaluation ที่รับมาอย่างถูกสิทธิ์ SHA256 `E4AB2E3535BE5748252A8D5D57539A6E59BE8D6726345EE10E7AFD2CB89FEFB5` [Microsoft ISO](https://software-download.microsoft.com/download/db/444969d5-f34g-4e03-ac9d-1f9786c69161/19044.1288.211006-0501.21h2_release_svc_refresh_CLIENT_LTSC_EVAL_x64FRE_en-us.iso) · [ค่า hash จาก Microsoft](https://download.microsoft.com/download/c/1/1/c11d2ca5-967c-45c0-bc7d-2d9ca3f1fe07/Windows10Enterprise22H2HashValues.pdf) |
| `media/kali.iso` | Kali Linux 2026.2 amd64 เลือก Installer แบบเต็ม ตรวจ signed SHA256SUMS ของ release [Kali](https://www.kali.org/get-kali/) |
| `media/wazuh.ova` | Wazuh 4.14.11 OVA พร้อม SHA512 [Wazuh OVA](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html) |
| `media/packages/Sysmon64.exe` | Sysmon x64 จาก Sysinternals ที่รองรับ schema 4.90 แตก ZIP ตรวจ Microsoft Authenticode และจด ProductVersion [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) |
| `media/packages/wazuh-agent.msi` และ `wazuh-agent.deb` | เปลี่ยนชื่อจาก wazuh-agent-4.14.11-1.msi และ wazuh-agent_4.14.11-1_amd64.deb ตรวจ SHA512 ต้นทาง [Wazuh packages](https://documentation.wazuh.com/current/installation-guide/packages-list.html) |

ข้อจำกัดการประเมิน Windows ต้องคงเครือข่ายปิดตลอด Microsoft ระบุว่า Server 2022 Evaluation ต้อง activate ผ่านอินเทอร์เน็ตใน 10 วันแรกเพื่อเลี่ยง automatic shutdown ให้จัดรอบเก็บหลักฐานภายในช่วงที่สื่ออนุญาตและตรวจสถานะด้วย `slmgr /xpr` หากสื่อหรือ OOBE ที่ได้ต้องใช้บัญชีออนไลน์ ให้หยุดเฉพาะขั้น Windows และใช้ replay ได้ทันที [เงื่อนไข Windows Server Evaluation](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2022)

```powershell
New-Item -ItemType Directory -Force state
Get-ChildItem media -File -Recurse | Get-FileHash -Algorithm SHA256 | Export-Csv state/media-sha256.csv -NoTypeInformation
Get-AuthenticodeSignature media/packages/Sysmon64.exe
.\setup\New-ToolsISO.ps1 -Packages .\media\packages
```

เก็บ path ของ `state/tools-iso-….iso` ที่แสดงท้ายคำสั่ง สื่อนี้มี scripts, config และ agents ใช้ optical drive แบบอ่านอย่างเดียวทั้ง Windows และ Linux

## 3. สร้าง VM โดยยังปิดเครื่องทั้งหมด

```powershell
.\setup\New-LabVM.ps1 DC01 .\media\server.iso
.\setup\New-LabVM.ps1 CLIENT01 .\media\client.iso
.\setup\New-LabVM.ps1 WAZUH .\media\wazuh.ova
.\setup\New-LabVM.ps1 ATTACKER .\media\kali.iso
# ถ้ามี RAM เพิ่ม
# .\setup\New-LabVM.ps1 CLIENT02 .\media\client.iso
```

ใช้คำสั่ง `.\setup\Start-LabVM.ps1 DC01` เมื่อต้องการเปิดเครื่อง เปลี่ยนชื่อ role สำหรับเครื่องอื่น สคริปต์ตรวจทุก NIC ก่อน start ให้มีเพียง NIC 1 แบบ Internal Network ชื่อ `PurpleAD-Offline` ตรวจใน VirtualBox Manager เพิ่มว่าไม่มี VM อื่นใช้ switch นี้และไม่มี DHCP server ผูกกับ switch ปิด shared clipboard, drag-and-drop และ shared folders ใช้เฉพาะ console ของ VM ในการติดตั้ง

หากสร้างค้างกลางทาง VM ใหม่จะยังปิดอยู่ ตรวจ Settings และชื่อ disk ก่อนลบเฉพาะ VM รอบที่ค้างแล้วรันคำสั่งสร้างใหม่ สคริปต์ไม่เขียนทับ VM ที่ชื่อซ้ำ ดู [ผังเครือข่ายและงบ RAM](docs/architecture.md)

## 4. ติดตั้งระบบปฏิบัติการและสร้างโดเมน

1. บูต DC01 จาก server ISO เลือก **Standard Evaluation (Server Core)** ติดตั้งลง disk ว่าง ตั้งรหัส Administrator เฉพาะแล็บ บูตจาก disk และเปิด PowerShell จาก console
2. ติดตั้ง CLIENT01 จาก client ISO เลือก local/offline setup ของ LTSC en-US ตั้ง local administrator เฉพาะแล็บ ทำเหมือนกันกับ CLIENT02 ถ้าสร้างไว้
3. ติดตั้ง Kali จาก full Installer เลือก Xfce, บัญชีสมมติและติดตั้งจาก media ข้าม network mirror และปล่อย gateway ว่าง ใช้ NetworkManager จัดการ NIC หลังติดตั้ง หาก installer เขียน static stanza ของ NIC ลง `/etc/network/interfaces` ให้เอา stanza ของ NIC นั้นออกโดยเก็บ loopback ไว้ แล้ว restart NetworkManager ก่อนใช้สคริปต์
4. ใน Settings > Storage ของแต่ละ VM เปลี่ยน installation ISO เป็น tools ISO หลังติดตั้ง OS หาก OVA ไม่มี optical drive ให้ปิด WAZUH แล้วเพิ่ม optical drive ใน controller ที่มีช่องว่าง บน Windows ตัวอย่างด้านล่างใช้ `D:` ให้แทนด้วยอักษรของ volume `PURPLEAD` ถ้าต่างออกไป ทุกคำสั่ง Windows guest ใช้ Windows PowerShell 5.1 แบบ Administrator

หาก Windows บล็อก local scripts ด้วย execution policy ให้ตรวจ source จาก tools ISO แล้วใช้ `Set-ExecutionPolicy -Scope Process RemoteSigned` ใน PowerShell ของรอบนั้น บน **DC01** จัด IP และชื่อเครื่อง อาจ reboot เปิด PowerShell ใหม่เมื่อพร้อม จากนั้น promote ซึ่ง reboot อีกครั้ง

```powershell
D:\setup\Set-LabGuest.ps1 DC01
# หลังชื่อเครื่องเป็น DC01
D:\setup\New-Forest.ps1
# หลัง promote และ sign in เป็น CORP\Administrator
D:\setup\Add-LabDirectory.ps1
D:\setup\Add-LabRiskSamples.ps1
Get-ADDomain | Select-Object DNSRoot,NetBIOSName
Get-ADUser -SearchBase 'OU=People,DC=corp,DC=test' -Filter * | Measure-Object
```

ก่อนสร้าง probe ต้องมีผู้ใช้ใน OU People 12 ราย เก็บรหัส `staff01` สำหรับทดสอบ interactive logon ที่ CLIENT01 ระบบสร้างรหัสบัญชีอื่นแยกกัน เปิด DNS เฉพาะในแล็บ บน **CLIENT01** รันตามลำดับ

```powershell
D:\setup\Set-LabGuest.ps1 CLIENT01
# หลัง reboot
D:\setup\Join-Lab.ps1
# หลัง join และ reboot
Test-ComputerSecureChannel
Resolve-DnsName dc01.corp.test
```

ผลที่คาดคือ True และ `192.0.2.10` ถ้าเลือก CLIENT02 ให้แทนชื่อในคำสั่งแรก ทุก guest ต้องไม่มี default route ตรวจ Windows ด้วย `Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue` และตรวจ IPv6 ด้วย `Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue` เทียบ UTC ของทุกเครื่องก่อนเริ่ม run โดยเฉพาะหลัง restore snapshot

## 5. ตั้ง Wazuh และ telemetry

บน **WAZUH** login console ด้วยบัญชีแรกเข้าตามคู่มือ OVA เปลี่ยนรหัสผ่าน `wazuh-user` ด้วย `passwd` ใช้ขั้นตอนเปลี่ยน dashboard credential ตามคู่มือ OVA และเก็บรหัสเฉพาะในแล็บ ดูชื่อ NIC จาก `ip -br link` แทน `enp0s3` ด้านล่างด้วยชื่อจริง

```bash
sudo mkdir -p /mnt/lab
sudo mount -o ro /dev/sr0 /mnt/lab
sudo bash /mnt/lab/setup/network-linux.sh WAZUH enp0s3
sudo bash /mnt/lab/setup/Install-ManagerRules.sh
ip route
sudo /var/ossec/bin/agent_control -l
```

บน **ATTACKER** mount tools ISO แบบเดียวกัน แล้วรัน

```bash
sudo bash /mnt/lab/setup/network-linux.sh ATTACKER enp0s3
sudo env WAZUH_MANAGER=192.0.2.30 WAZUH_REGISTRATION_SERVER=192.0.2.30 WAZUH_AGENT_NAME=ATTACKER dpkg -i /mnt/lab/packages/wazuh-agent.deb
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```

บน **DC01 และ Windows client ทุกเครื่อง** รัน

```powershell
D:\setup\Set-Telemetry.ps1 -Sysmon D:\packages\Sysmon64.exe -AgentMsi D:\packages\wazuh-agent.msi
Get-WinEvent -LogName Microsoft-Windows-Sysmon/Operational -MaxEvents 3
Test-NetConnection 192.0.2.30 -Port 1514
```

ตรวจ `agent_control -l` บน WAZUH ว่า DC01, CLIENT01 และ ATTACKER ขึ้น Active ขณะเปิดอยู่ จาก CLIENT01 เปิด `https://192.0.2.30` ใน browser ผ่าน VM console ใช้ Dashboard credential ของ OVA เทียบ certificate กับเครื่อง WAZUH เครื่องที่ปิดเพื่อประหยัด RAM จะขึ้น Disconnected

## 6. ยืนยันเส้นทางจาก Windows จริง

> สำหรับการปิด gap end-to-end แบบย่อ (DC01 + WAZUH เท่านั้น) ดู runbook เฉพาะ [docs/live-run.md](docs/live-run.md) ที่ไล่ตั้งแต่สร้าง VM จนอัปเดตรายงาน

1. เมื่อ DC01 Active และติดตั้งกฎแล้ว รัน `D:\setup\Invoke-LiveProbe.ps1` บน DC01 สคริปต์สร้างบัญชี disabled ชื่อใหม่ 1 ราย และบันทึก XML ใน `C:\PurpleAD-Evidence` จด UTC, target และ record ที่คืนมา
2. ใน Wazuh Dashboard เปิด Discover เลือก `wazuh-alerts-*` ตั้งช่วงเวลารอบนั้น ใช้ DQL `rule.id: "110108" AND agent.name: "DC01"` แล้วกรอง target หรือ record เพิ่ม ตรวจว่ามี agent ID ที่ไม่ใช่ 000
3. บน WAZUH ใช้ค่าจริงจากข้อแรกแทน RECORD และ ACCOUNT ใน `sudo python3 /mnt/lab/export-live.py /var/ossec/logs/alerts/alerts.json RECORD ACCOUNT /tmp/probe-alert.json` ตัว exporter ตรวจ channel, source machine, event ID, record และชื่อบัญชีพร้อมกัน
4. เก็บ screenshot ที่มี ID ตรงกับ JSON ผ่าน VirtualBox เมนู **View > Take Screenshot** จากหน้าต่าง CLIENT01 ย้าย XML/JSON ออกจาก VM ผ่านสื่อข้อมูลเฉพาะแล็บเมื่อจบรอบ เช่น virtual disk แยกที่ถอดหลัง shutdown เก็บใน `evidence/live-raw/<run>/` และตรวจชื่อกับเนื้อหาก่อนนำหลักฐานที่เลือกไปเผยแพร่
5. หากไม่พบ alert ให้ตรวจ source XML ก่อน แล้วตรวจ WazuhSvc, agent enrollment TCP 1515, TCP 1514, Security channel, rule load และ `alerts.json` ตามลำดับ หากพบใน manager แต่ Dashboard ว่าง ให้ตรวจ Filebeat, indexer, index pattern และช่วงเวลา บันทึกจุดสุดท้ายที่มีหลักฐาน การเห็น agent Active อย่างเดียวไม่ยืนยันการส่ง event นั้น

## เช็กลิสต์จบรอบ

- [ ] ทำซ้ำเฉพาะผลที่แสดงในพอร์ตด้วย `replay.py` แล้ว `capture-dashboard.py`
- [ ] เตรียมและตรวจสื่อ → สร้าง tools ISO → สร้าง VM → ตรวจ internal switch → ติดตั้ง OS
- [ ] ตั้ง DC01 → promote → สร้าง OU/บัญชี/ตัวอย่างความเสี่ยง → ตั้ง CLIENT01 และ join
- [ ] ตั้ง WAZUH → ลง rules → ตั้ง ATTACKER และ agents → ตรวจ Active และเวลา
- [ ] รัน disabled probe → เทียบ XML, alert JSON และภาพ → อัปเดต [รายงาน](docs/ad-lab.md) เฉพาะผลที่ยืนยันได้
- [ ] เก็บหลักฐานแล้ว [เก็บกวาดแล็บ](teardown/README.md)
