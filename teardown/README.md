# เก็บหลักฐานและลบแล็บ

1. เก็บ JSON, XML และภาพที่ระบุ run, account, UTC และ record ID ก่อน ปิด session ที่ใช้บัญชีทดสอบ เรียก `Get-FileHash -Algorithm SHA256 <ไฟล์>` กับหลักฐานแต่ละไฟล์แล้วเก็บ manifest ไว้ข้างหลักฐาน
2. หากใช้แล็บต่อ ให้ลบเฉพาะ disabled probe โดยตรวจชื่อจากผล `Invoke-LiveProbe.ps1` บน DC01 ใช้ `Get-ADUser -Identity <probe-name> -Properties Description` และยืนยัน description เป็น `PurpleAD disabled evidence marker` จากนั้น `Remove-ADUser -Identity <probe-name> -Confirm` เก็บ 4726 เป็นหลักฐานจบรอบ
3. หากเลิกรอบทั้งหมด ให้ shutdown จากใน guest ตามลำดับ CLIENT02, CLIENT01, ATTACKER, DC01 และ WAZUH ตรวจว่าเป็น Powered Off Snapshots และ saved state มีข้อมูลย้อนกลับได้
4. ใน VirtualBox Manager เลือกเฉพาะเครื่องชื่อ `PurpleAD-*` ของรอบนี้ ตรวจ disk path ใน Settings > Storage ว่าอยู่ใน `state/vms` หรือ BaseFolder ที่เลือก แล้วเลือก **Remove > Delete all files** ทีละเครื่อง ตรวจ Media Manager ว่าไม่มี VDI หรือ snapshot ของชุดนี้ค้างอยู่ Internal Network หายไปเมื่อไม่มี VM ต่ออยู่
5. ตรวจโฟลเดอร์ `state` ของ repo ก่อนลบ ISO ที่สร้างเอง, staging directory, ผลทดสอบส่วนตัว และ snapshot ที่ export ไว้ เก็บ upstream ISO/OVA แยกได้เมื่อสิทธิ์การใช้งานอนุญาต ตรวจ `evidence/live-raw` และสื่อถอดได้ที่เคยใช้ย้ายหลักฐาน
6. Docker replay ลบ container ชั่วคราวเมื่อจบ การจับภาพลบเฉพาะ container และ anonymous volume ที่สคริปต์สร้างด้วย ID ของรอบนั้น ไม่จำเป็นต้อง prune Docker ทั้ง host
