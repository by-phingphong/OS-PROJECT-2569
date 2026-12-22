# คู่มือตั้งค่า Pi-hole v6 สำหรับคนที่ 1 (OS & Raspberry Pi 3)

เพราะทีมตกลงใช้ **Pi-hole v6** โน้ตบุ๊กของคนที่ 3 จะดึง Log และสั่งบล็อกผ่าน **REST API ของ Pi-hole v6 โดยตรง** ทำให้คนที่ 1 **ไม่ต้องติดตั้งสคริปต์ Python หรือทำ systemd service เพิ่มบน Pi 3** (ลดภาระเครื่อง Pi 3 และได้ Log Real-time กว่าอ่าน SQLite)

## เช็กลิสต์ 4 ข้อที่คนที่ 1 ต้องตั้งค่าให้ตรงกัน

### 1. ตั้ง Static IP และวงเครือข่ายเดียวกับโน้ตบุ๊ก
- แนะนำใช้ Hotspot มือถือ หรือ Router พกพาในวันพรีเซนต์ (หลีกเลี่ยง Wi-Fi มหาวิทยาลัยที่เปิด Client Isolation)
- จด IP ของ Raspberry Pi 3 ส่งให้คนที่ 3 (เช่น `192.168.1.10`)

### 2. ตั้งโหมดบล็อกให้ตอบ `NXDOMAIN` (ตามแผนภาพโครงงาน)
ค่าเริ่มต้นของ Pi-hole v6 คือโหมด `NULL` (`0.0.0.0`) ให้รันคำสั่งนี้บน Pi 3 เพื่อปรับ `/etc/pihole/pihole.toml`:

```bash
sudo pihole-FTL --config dns.blocking.mode NX
```

### 3. ตั้ง Admin Password ของ Pi-hole v6 (ห้ามปล่อยว่าง)
เพื่อให้ Backend ยิง `POST /api/auth` ขอ `X-FTL-SID` ได้อย่างปลอดภัย:

```bash
sudo pihole setpassword
```

แล้วส่งรหัสผ่านนี้ให้คนที่ 3 ใส่ในไฟล์ `.env` (`PIHOLE_PASSWORD=...`)

### 4. เช็กพอร์ต Web / API ของ Pi-hole v6
- ปกติ Pi-hole v6 เปิดที่พอร์ต `80` / `443` แต่ถ้าเครื่อง Pi 3 เคยลง `lighttpd` ค้างไว้ อาจไปอยู่ที่พอร์ต `8080` / `8443`
- เช็กได้ด้วยการเปิดเบราว์เซอร์จากโน้ตบุ๊กไปที่ `http://<IP_Pi3>/api/docs` (หรือ `http://<IP_Pi3>:8080/api/docs`)
- ถ้าเปิดหน้า Swagger API Docs ขึ้น แปลว่าโน้ตบุ๊กคุยกับ Pi 3 ได้สมบูรณ์แล้ว

## หมายเหตุเรื่องกลุ่ม Quarantine
- Backend ของคนที่ 3 จะ**สร้างกลุ่ม `Quarantine` พร้อมกฎ Regex `.*` ให้อัตโนมัติ** ผ่าน Pi-hole v6 API ทันทีที่พบการโจมตีแบบ DNS Tunneling ครั้งแรก (หรือคนที่ 1 จะสร้างกลุ่มชื่อ `Quarantine` เตรียมไว้ล่วงหน้าในหน้าเว็บ Pi-hole ก็ได้เช่นกัน)
