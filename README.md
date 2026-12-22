# OS-PROJECT 2569 — AI-Based DNS Security System (Pi-hole v6)

ระบบตรวจจับและป้องกันภัยคุกคาม DNS (**DGA** และ **DNS Tunneling**) แบบ Edge-to-Server โดยใช้ **Raspberry Pi 3 (Pi-hole v6 + Unbound)** เป็น Edge DNS Gateway และรัน **Backend + AI + SQLite + Dashboard** บนโน้ตบุ๊ก

## โครงสร้างโปรเจกต์

```text
OS-PROJECT-2569/
├── backend/                     # [คนที่ 3] Backend Server (Flask + SQLite + Pi-hole v6)
│   ├── app.py                   # Flask REST API Server (11 Endpoints + CORS)
│   ├── config.py                # การตั้งค่าทั้งหมด (อ่านจาก .env)
│   ├── database.py              # SQLite 5 ตาราง + Export CSV 16 คอลัมน์
│   ├── behavior_tracker.py      # Sliding Window 60 วินาที (คำนวณ 8 ฟีเจอร์ Tunneling)
│   ├── decision_engine.py       # Whitelist, รวม Risk Score, Sinkhole/Quarantine, Alert
│   ├── pihole_controller.py     # ตัวควบคุม Pi-hole v6 REST API (X-FTL-SID, auto-reauth)
│   ├── pihole_poller.py         # Background Poller ดึง GET /api/queries จาก Pi 3 อัตโนมัติ
│   ├── telegram_notifier.py     # แจ้งเตือน Telegram Bot พร้อม Cooldown 60 วินาที
│   ├── mock_predictor.py        # Mock AI ตรงสเปก DNSAnalyzer ของคนที่ 2 100%
│   ├── ai_loader.py             # สลับโหมด Mock/Real AI + LRU Cache สำหรับ DGA
│   ├── mock_metrics.json        # ข้อมูล Model Evaluation จำลองระหว่างรอคนที่ 2
│   └── requirements.txt
├── pi_agent/
│   └── pi_forwarder.py          # (Optional Fallback) ตัวส่ง Log จาก Pi 3 แบบ stdlib-only
├── scripts/
│   └── simulate_traffic.py      # สคริปต์จำลองทราฟฟิก Normal, DGA และ DNS Tunneling
├── tests/
│   └── test_backend.py          # ชุดทดสอบอัตโนมัติ (pytest)
├── docs/                        # คู่มือส่งมอบงานให้คนที่ 1, 2 และ 4
└── data/                        # ที่เก็บ dns_security.db (สร้างอัตโนมัติตอนรัน)
```

## วิธีติดตั้งและรัน Backend (เฟส 1: Mock AI + Dry-Run)

```powershell
# 1. ติดตั้ง Library ของ Backend
pip install -r backend/requirements.txt

# 2. สร้างไฟล์ตั้งค่าจากตัวอย่าง (ไม่บังคับ ค่าเริ่มต้นรันแบบ Mock + Dry-Run ได้เลย)
Copy-Item .env.example .env

# 3. รัน Backend Server
python -m backend.app
```

ในอีกหน้าต่าง Terminal ลองยิงทราฟฟิกจำลอง (Normal + DGA + DNS Tunneling):

```powershell
python scripts/simulate_traffic.py --url http://127.0.0.1:5000 --scenario all
```

รันชุดทดสอบอัตโนมัติ:

```powershell
pytest -v
```

## การสลับสู่การใช้งานจริง (เฟส 3 & 4)

1. **เสียบโมเดล AI จริงของคนที่ 2:** วางโฟลเดอร์ `ai_module/` ที่ root ของโปรเจกต์ แล้วแก้ `.env` เป็น `USE_MOCK_AI=false` *(หมายเหตุ: แนะนำใช้ Virtual Environment Python 3.11 เมื่อติดตั้ง TensorFlow/Keras ร่วมกับคนที่ 2)*
2. **เชื่อมต่อ Raspberry Pi 3 (Pi-hole v6) ของคนที่ 1:** แก้ใน `.env`:
   - `PIHOLE_BASE_URL=http://<IP_Pi3>`
   - `PIHOLE_PASSWORD=<รหัสผ่านเว็บ Pi-hole v6>`
   - `PIHOLE_DRY_RUN=false`
   - `PIHOLE_POLL_ENABLED=true`
3. **เปิดแจ้งเตือน Telegram:** ใส่ `TELEGRAM_BOT_TOKEN` และ `TELEGRAM_CHAT_ID` ใน `.env`

## คู่มือสำหรับเพื่อนร่วมทีม
- คนที่ 1 (Raspberry Pi 3 / Pi-hole v6): [docs/HANDOFF_MEMBER1_PIHOLE_V6.md](docs/HANDOFF_MEMBER1_PIHOLE_V6.md)
- คนที่ 2 (AI / ML Contract): [docs/HANDOFF_MEMBER2_AI.md](docs/HANDOFF_MEMBER2_AI.md)
- คนที่ 4 (Dashboard REST API): [docs/API_DOCS_MEMBER4_DASHBOARD.md](docs/API_DOCS_MEMBER4_DASHBOARD.md)
