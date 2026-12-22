# สัญญาการรับ-ส่งงานสำหรับคนที่ 2 (AI & Machine Learning)

Backend ของคนที่ 3 สร้างรอไว้ครบ 100% แล้ว (ปัจจุบันรันด้วย `MockDNSAnalyzer`) เมื่อคนที่ 2 เทรนโมเดลเสร็จ ให้นำโฟลเดอร์ `ai_module/` มาวางที่ root ของโปรเจกต์แล้วเปลี่ยน `.env` เป็น `USE_MOCK_AI=false` ได้ทันทีโดยไม่ต้องแก้โค้ด Backend

> **หมายเหตุ Pi-hole v6:** ฝั่งคนที่ 2 ไม่ต้องเปลี่ยนอะไรเลย ข้อมูลดิบที่ Pi-hole v6 มีให้คือ `timestamp`, `client_ip`, `domain`, `query_type`, `pihole_status` เหมือนเดิม (**ห้ามใช้ฟีเจอร์ระดับ Packet/PCAP เช่น Byte size หรือ TTL**)

---

## 1. โครงสร้างโฟลเดอร์ `ai_module/` ที่ต้องส่งมอบ

```text
ai_module/
├── models/
│   ├── dga_rf.joblib
│   ├── dga_cnn.keras
│   ├── dga_tokenizer.json
│   ├── tunnel_rf.joblib
│   ├── tunnel_iforest.joblib
│   └── tunnel_scaler.joblib
├── feature_extractor.py
├── predictor.py          # คลาส DNSAnalyzer (โหลดโมเดลครั้งเดียวใน __init__)
├── metrics.json          # ผลประเมินโมเดลสำหรับส่งให้ Dashboard
├── requirements.txt      # เวอร์ชัน Python (แนะนำ 3.11) และ Library ทั้งหมด
└── test_predictor.py     # สคริปต์เทสก่อนส่งมอบ
```

---

## 2. สัญญาคลาส `ai_module/predictor.py` (`DNSAnalyzer`)

```python
class DNSAnalyzer:
    def __init__(self, model_dir: str = "ai_module/models"):
        """โหลดโมเดล, scaler และ tokenizer ครั้งเดียวตอนเปิด Server"""
        pass

    def predict_dga(self, domain: str) -> dict:
        """
        Input: domain ที่ทำ .strip().lower().rstrip('.') แล้ว เช่น "x9a2k8m1z.xyz"
        Output:
        """
        return {
            "is_malicious": True,
            "attack_type": "DGA",      # "NORMAL" หรือ "DGA"
            "risk_score": 0.94,        # float 0.00 - 1.00
            "entropy": 3.87,           # Shannon Entropy (ไม่นับ TLD)
            "model_details": {
                "rf_score": 0.91,
                "cnn_score": 0.97,
            },
        }

    def predict_tunneling(self, behavior_features: dict) -> dict:
        """
        Input: Dict 8 ฟีเจอร์จาก Sliding Window 60 วินาทีของ Backend:
          - query_count (int)
          - unique_domains (int)
          - max_subdomains_per_root (int)
          - avg_domain_len (float)
          - max_domain_len (int)
          - avg_entropy (float)
          - txt_null_ratio (float)       # (TXT + NULL + CNAME) / query_count
          - query_rate_per_sec (float)   # query_count / 60.0
        Output:
        """
        return {
            "is_malicious": True,
            "attack_type": "TUNNELING",  # "NORMAL" หรือ "TUNNELING"
            "risk_score": 0.89,          # float 0.00 - 1.00
            "model_details": {
                "rf_score": 0.92,
                "iforest_score": 0.86,
            },
        }
```

---

## 3. สคีมาไฟล์ `ai_module/metrics.json`

ดูตัวอย่างเต็มได้ที่ `backend/mock_metrics.json` เมื่อมีไฟล์ `ai_module/metrics.json` ระบบ Backend (`GET /api/evaluation`) จะอ่านไฟล์ของคนที่ 2 ส่งให้ Dashboard โดยอัตโนมัติ

---

## 4. การรับ Feedback CSV ไปปรับจูนโมเดล (False Positive)

เมื่อเริ่มทดสอบระบบจริง คนที่ 2 สามารถดาวน์โหลดข้อมูลที่ถูกติดป้ายกำกับจริงจาก Dashboard ได้ที่:

```text
GET http://<IP_โน้ตบุ๊ก>:5000/api/feedback/export
```

จะได้ไฟล์ `feedback_export.csv` ครบ 16 คอลัมน์:
`timestamp,client_ip,domain,query_type,entropy,query_count,unique_domains,max_subdomains_per_root,avg_domain_len,max_domain_len,avg_entropy,txt_null_ratio,query_rate_per_sec,predicted_type,risk_score,actual_label`
