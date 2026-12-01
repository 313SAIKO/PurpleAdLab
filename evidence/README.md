# หลักฐานและที่มา

| ไฟล์ | ที่มา | พิสูจน์อะไร |
|---|---|---|
| [replay-result.json](replay-result.json) | รอบแรกของกฎที่ยังไม่แก้ parent | เห็นผลพลาดจริงของ record 9017 และ 9021 ค่า hash ของกฎเป็นคนละรุ่นกับรอบสุดท้าย |
| [replay-verified.json](replay-verified.json) | EventChannel XML สังเคราะห์เข้า analysisd ของ Wazuh 4.14.11 | cases มีผลราย record และ archive ID ส่วน custom_alerts เก็บ JSON ที่ manager เขียน รวม id, agent, timestamp และ fields |
| [replay-dashboard.png](replay-dashboard.png) | Firefox บนหน้า Discover ของ Wazuh Dashboard หลังนำ custom_alerts ทั้ง 7 เข้า index แยก | ตรวจ rule ID, event ID และ alert ID ทั้งเจ็ดกับ JSON ได้ |
| [ต้นฉบับเหตุการณ์](../attacks/) | สังเคราะห์และกำหนด systemTime ไว้ล่วงหน้า | ใช้ตรวจซ้ำทั้งตัวอย่างบวกและลบ แหล่งข้อมูลคือ fixture |
| [export-live.py](export-live.py) | เครื่องมือสำหรับ probe ของ DC01 | ส่งออก alert ที่ชื่อบัญชีและ Windows record ตรงกับ source XML |

เวลาใน `data.win.system.systemTime` เป็น fixture UTC วันที่ 15 ม.ค. 2026 ส่วน `timestamp` ของ Wazuh เป็นเวลาที่ manager ประมวลผลจริงวันที่ 1 ธ.ค. 2026 `agent.id=000` ระบุว่า replay เข้า manager ในเครื่องนั้น โดยข้ามการรับส่งของ Windows agent ไฟล์หลักฐานไม่มีรหัสผ่านหรือ credential ของ Windows VM

SHA256 ของผลรอบที่อ้างในรายงาน

```text
e2242336c87d8b41015471393588672d1e88e3184f7dd246fc9796d3c612a82a  replay-verified.json
3bb78829453a7252970b86ba0ee2d8880857aea988028f40ae23fbbcf11d576e  replay-dashboard.png
```

เมื่อมีผลจาก guest จริง ให้เก็บ source XML, JSON และ screenshot ไว้ใน run เดียวกัน ระบุ UTC เริ่มและจบ, VM, channel, eventRecordID, target, rule.id และ alert id ถ้าขาดให้เขียนว่า “ยังไม่ยืนยัน” ตัว JSON ใน repo ขณะนี้มาจาก replay ทั้งหมด
