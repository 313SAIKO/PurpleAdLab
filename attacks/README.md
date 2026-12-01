# กรณีทดสอบ 01–07

ไฟล์ JSON แต่ละข้อกำหนด event fields, UTC, record ID และเลขกฎที่คาดว่าจะออก ค่า `expected: null` หมายถึงไม่ควรมี **custom alert** ในช่วง 110101–110108 กฎมาตรฐานยังแจ้งเตือนได้ ตัว runner แปลง fields เป็น Windows Event XML แล้วส่งให้ EventChannel decoder ของ manager ใน container ชั่วคราว ไม่มีการส่ง request ไป DC หรือใช้ credential

จาก repo root ใช้ `python detection/replay.py --case 01 --out state/case01.json` เปลี่ยนหมายเลขและชื่อไฟล์ผลลัพธ์ตามตาราง ใช้ `--out state/all.json` โดยไม่ระบุ case เมื่อต้องการทดสอบครบ ตั้งชื่อ output ใหม่ต่อรอบ

| ข้อ | เครื่องมือ/กิจกรรมที่ศึกษา | ตัวแทนที่ส่งให้ detector | ตัวควบคุม |
|---|---|---|---|
| 01 | SharpHound / domain enumeration | CLIENT01 process ชื่อ SharpHound.exe | whoami.exe |
| 02 | Password spraying ผ่าน Kerberos | DC01 รับ 4771 สี่ชื่อจาก .50 | บัญชีเดียวซ้ำ หรือเปลี่ยน IP ทุกครั้ง |
| 03 | AS-REP Roasting | DC01 ออก TGT โดย PreAuthType 0 | TGT ใช้ PreAuthType 2 |
| 04 | Kerberoasting และ offline cracking | 4769 สำหรับ svc_report แบบ RC4 | AES256 และการคำนวณ offline ที่ไม่มี DC event |
| 05 | WinRM lateral movement | CLIENT01 เปิด wsmprovhost.exe | svchost.exe |
| 06 | เปลี่ยนสมาชิก Domain Admins | 4728 สำหรับ SID ลงท้าย -512 | เพิ่มสมาชิกกลุ่ม LabReaders |
| 07 | สร้างบัญชีโดเมนเพื่อคงสิทธิ์ | DC01 ออก 4720 สำหรับบัญชี CORP | สร้าง local account บน CLIENT01 |

กรณี 06 ทดสอบสัญญาณการเปลี่ยน privileged group จุดเริ่มต้นและเส้นทางที่ได้สิทธิ์ยังระบุไม่ได้ กรณี 07 มี probe ฝั่งผู้ดูแลบน DC01 สำหรับเก็บหลักฐานจาก endpoint แยกต่างหาก รายละเอียดการตีความแต่ละกรณีและ alert ID อยู่ใน [รายงาน](../docs/ad-lab.md)
