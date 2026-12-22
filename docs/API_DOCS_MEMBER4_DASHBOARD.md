# คู่มือ REST API สำหรับคนที่ 4 (Dashboard)

Backend เปิด CORS (`*`) เรียบร้อยแล้ว สามารถเรียกผ่าน `fetch("http://127.0.0.1:5000/api/...")` ได้ทันที หรือนำไฟล์หน้าเว็บ (`index.html`, CSS, JS) มาวางไว้ในโฟลเดอร์ `dashboard/` เพื่อเปิดผ่าน `http://127.0.0.1:5000/` ได้เลย

| Method & Endpoint | หน้าที่ | ตัวอย่าง Query / Body |
|---|---|---|
| `GET /api/health` | เช็กสถานะ Backend, โหมด AI (`mock`/`real`), สถานะ Pi-hole v6 | `?probe=true` |
| `GET /api/stats` | การ์ดสรุปยอดด้านบน Dashboard | — |
| `GET /api/logs` | ตาราง Real-time DNS Query Logs | `?limit=50&type=ALL` (`ALL`, `NORMAL`, `DGA`, `TUNNELING`, `BOTH`, `MALICIOUS`) |
| `GET /api/timeline` | ข้อมูลรายนาทีสำหรับกราฟ Attack Timeline (Chart.js) | `?minutes=60` |
| `GET /api/alerts` | ประวัติการแจ้งเตือนความเสี่ยงสูง | `?limit=20` |
| `GET /api/blocked` | รายชื่อโดเมนที่ถูก Sinkhole และ IP ที่ถูก Quarantine | — |
| `GET /api/evaluation` | ผลประเมินโมเดล (Accuracy, Precision, Recall, F1) | — |
| `POST /api/unblock` | กดปลดบล็อกโดเมน หรือปลดกักกันเครื่อง Client | `{"type": "domain", "target": "x9a2k8m1z.xyz"}` หรือ `{"type": "client", "target": "192.168.1.50"}` |
| `POST /api/feedback` | กดรายงาน False Positive / ระบุป้ายกำกับจริง | `{"log_id": 12, "actual_label": "NORMAL"}` |
| `GET /api/feedback/export` | ดาวน์โหลด `feedback_export.csv` | — |

## ตัวอย่าง Response หลัก

### `GET /api/stats`
```json
{
  "total_queries": 1240,
  "malicious_count": 18,
  "dga_count": 12,
  "tunneling_count": 6,
  "blocked_domains": 12,
  "quarantined_clients": 1,
  "alerts_count": 18,
  "pi_status": "online"
}
```

### `GET /api/timeline?minutes=60`
```json
{
  "minutes": 60,
  "timeline": [
    {
      "minute": "2026-12-22T20:15",
      "label": "20:15",
      "normal": 24,
      "malicious": 3,
      "dga": 1,
      "tunneling": 2,
      "total": 27
    }
  ]
}
```
