# สถาปัตยกรรมของแล็บ

โดเมน `corp.test` ใช้ DNS ที่ DC01 และ subnet สำหรับเอกสาร `192.0.2.0/24` ทุก VM ต่อสายเสมือนเส้นเดียวกับ Internal Network ชื่อ `PurpleAD-Offline` ไม่มี gateway, NAT, bridged adapter, host adapter หรือ VM ที่ทำหน้าที่ router เข้า Dashboard ด้วย browser ใน CLIENT01 ผ่าน console ของ VirtualBox

```mermaid
flowchart LR
    subgraph LAN["VirtualBox Internal Network · PurpleAD-Offline"]
        C["CLIENT01 · .21"] -->|"DNS / AD / Kerberos"| D["DC01 · .10"]
        C2["CLIENT02 · .22 (ทางเลือก)"] -->|"domain join"| D
        D -->|"Security / Sysmon"| W["WAZUH · .30"]
        C -->|"agent 1514/TCP · browser 443/TCP"| W
        C2 -->|"agent"| W
        K["ATTACKER · .50 · Kali"] -->|"agent"| W
    end
    subgraph REPLAY["การทดสอบอีกชุดบน host · Docker network none"]
        F["7 fixtures"] --> A["Wazuh decoder + rules"] --> J["alerts.json"]
    end
```

| VM | บทบาท | IPv4 | vCPU / RAM ที่จัดให้ | Virtual disk |
|---|---|---|---|---|
| DC01 | Server 2022 Standard Evaluation, Server Core, AD DS + DNS | 192.0.2.10 | 2 / 2 GiB | 40 GiB |
| CLIENT01 | Windows 10 Enterprise LTSC 2021 Evaluation x64, domain member | 192.0.2.21 | 2 / 3 GiB | 40 GiB |
| CLIENT02 | member ตัวที่สอง เฉพาะรอบเปรียบเทียบปลายทาง | 192.0.2.22 | 2 / 3 GiB | 40 GiB |
| ATTACKER | Kali Linux x64 แบบ Xfce, เครื่องต้นทางสมมติ | 192.0.2.50 | 2 / 2 GiB | 32 GiB |
| WAZUH | Amazon Linux 2023 OVA รวม manager, indexer, dashboard | 192.0.2.30 | 4 / 8 GiB | 50 GB ตาม OVA |

งบขั้นต่ำที่วางไว้ต่อเครื่องอยู่ในตาราง ยังไม่ได้วัด performance ของ guest ชุดนี้ เปิด DC01 + CLIENT01 + WAZUH พร้อมกันใช้ RAM guest 13 GiB ก่อนเผื่อ host และ filesystem cache เครื่อง host 16 GiB อาจเริ่ม swap ได้ ให้ปิด Kali และ CLIENT02 ระหว่างเก็บหลักฐาน หาก RAM ไม่พอสำหรับสามเครื่อง ให้สร้างและ join โดเมนก่อน แล้วเปิดเฉพาะ DC01 + WAZUH สำหรับ probe 4720 และเปิด CLIENT01 ภายหลังเพื่อดู Dashboard เครื่อง host ประมาณ 24 GiB เหมาะกับการเผื่อพื้นที่ให้ระบบ Windows มากขึ้น ไฟล์ VDI โตตามการใช้งาน ให้เผื่อพื้นที่ snapshot เพิ่ม

| ทางเลือก | ได้อะไร | ต้นทุนสำหรับแล็บนี้ |
|---|---|---|
| **VirtualBox base package** | import OVA ตรงและใช้ Internal Network บนเครื่อง Windows ทั่วไป | ต้องมี VT-x/AMD-V และเช็ก NIC หลัง import |
| Hyper-V | Private switch และจัดการจาก Windows ได้ | ต้องมี Windows edition ที่รองรับและเตรียม disk ของ Wazuh ให้เข้ากับ hypervisor |
| Proxmox VE | แยกงาน VM ออกจากเครื่องใช้งานประจำได้ | ต้องมีเครื่องสำหรับ hypervisor เพิ่ม |
| **Wazuh OVA แยก VM** | เวอร์ชันทั้งสาม component ตรงกัน เก็บ snapshot แยกได้ | ใช้ RAM 8 GiB ตามค่า OVA |
| Wazuh บน Kali | ลดจำนวน guest OS | งานทดสอบกับหลักฐานอยู่เครื่องเดียวกัน และ indexer ยังต้องใช้ RAM |

Wazuh OVA ตั้ง NIC มาเป็น Bridged และแนะนำ VMSVGA สำหรับ VirtualBox สคริปต์สร้าง VM เปลี่ยน NIC ก่อนอนุญาตให้บูต ใช้ TCP 1515 ตอน enroll และ 1514 สำหรับ agent data. [Wazuh OVA](https://documentation.wazuh.com/current/deployment-options/virtual-machine/virtual-machine.html) · [VirtualBox Internal Networking](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/networkingdetails.html)
