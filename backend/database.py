"""SQLite persistence layer for the DNS Security Backend.

Implements the 5 core tables defined in the Technical Specification:
  1. dns_logs
  2. alerts
  3. blocked_domains
  4. quarantined_clients
  5. feedback_samples
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

FEEDBACK_CSV_COLUMNS = [
    "timestamp",
    "client_ip",
    "domain",
    "query_type",
    "entropy",
    "query_count",
    "unique_domains",
    "max_subdomains_per_root",
    "avg_domain_len",
    "max_domain_len",
    "avg_entropy",
    "txt_null_ratio",
    "query_rate_per_sec",
    "predicted_type",
    "risk_score",
    "actual_label",
]


class Database:
    """Thread-safe SQLite wrapper for DNS logs, alerts, mitigation records, and feedback."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.Lock()
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create all 5 required tables and helpful indexes if they do not exist."""
        with self._write_lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS dns_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    query_type TEXT NOT NULL DEFAULT 'A',
                    entropy REAL NOT NULL DEFAULT 0.0,
                    dga_score REAL NOT NULL DEFAULT 0.0,
                    tunnel_score REAL NOT NULL DEFAULT 0.0,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    attack_type TEXT NOT NULL DEFAULT 'NORMAL',
                    action_taken TEXT NOT NULL DEFAULT 'ALLOW',
                    features_json TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_dns_logs_timestamp ON dns_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_dns_logs_attack_type ON dns_logs(attack_type);
                CREATE INDEX IF NOT EXISTS idx_dns_logs_client_ip ON dns_logs(client_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id INTEGER,
                    timestamp TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    message TEXT NOT NULL,
                    telegram_sent INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (log_id) REFERENCES dns_logs(id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);

                CREATE TABLE IF NOT EXISTS blocked_domains (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    blocked_at TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS quarantined_clients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    client_ip TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL,
                    quarantined_at TEXT NOT NULL,
                    expires_at TEXT,
                    is_active INTEGER NOT NULL DEFAULT 1
                );

                CREATE TABLE IF NOT EXISTS feedback_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id INTEGER,
                    domain TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    features_json TEXT NOT NULL,
                    predicted_type TEXT NOT NULL,
                    actual_label TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL,
                    FOREIGN KEY (log_id) REFERENCES dns_logs(id) ON DELETE SET NULL
                );
                """
            )

    # ------------------------------------------------------------------
    # Write operations
    # ------------------------------------------------------------------
    def insert_dns_log(
        self,
        *,
        timestamp: str,
        client_ip: str,
        domain: str,
        query_type: str,
        entropy: float,
        dga_score: float,
        tunnel_score: float,
        risk_score: float,
        attack_type: str,
        action_taken: str,
        features: Optional[Dict[str, Any]] = None,
    ) -> int:
        features_json = json.dumps(features) if features is not None else None
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO dns_logs (
                    timestamp, client_ip, domain, query_type, entropy,
                    dga_score, tunnel_score, risk_score, attack_type, action_taken,
                    features_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    client_ip,
                    domain,
                    query_type,
                    round(float(entropy), 4),
                    round(float(dga_score), 4),
                    round(float(tunnel_score), 4),
                    round(float(risk_score), 4),
                    attack_type,
                    action_taken,
                    features_json,
                ),
            )
            return int(cur.lastrowid)

    def insert_alert(
        self,
        *,
        log_id: Optional[int],
        timestamp: str,
        client_ip: str,
        domain: str,
        attack_type: str,
        risk_score: float,
        message: str,
        telegram_sent: bool,
    ) -> int:
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    log_id, timestamp, client_ip, domain, attack_type,
                    risk_score, message, telegram_sent
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    timestamp,
                    client_ip,
                    domain,
                    attack_type,
                    round(float(risk_score), 4),
                    message,
                    1 if telegram_sent else 0,
                ),
            )
            return int(cur.lastrowid)

    def is_domain_blocked(self, domain: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM blocked_domains WHERE domain = ? AND is_active = 1",
                (domain,),
            ).fetchone()
            return row is not None

    def upsert_blocked_domain(
        self,
        *,
        domain: str,
        reason: str,
        risk_score: float,
        blocked_at: str,
    ) -> None:
        with self._write_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocked_domains (domain, reason, risk_score, blocked_at, is_active)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(domain) DO UPDATE SET
                    reason = excluded.reason,
                    risk_score = excluded.risk_score,
                    blocked_at = excluded.blocked_at,
                    is_active = 1
                """,
                (domain, reason, round(float(risk_score), 4), blocked_at),
            )

    def deactivate_blocked_domain(self, domain: str) -> bool:
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE blocked_domains SET is_active = 0 WHERE domain = ? AND is_active = 1",
                (domain,),
            )
            return cur.rowcount > 0

    def is_client_quarantined(self, client_ip: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM quarantined_clients WHERE client_ip = ? AND is_active = 1",
                (client_ip,),
            ).fetchone()
            return row is not None

    def upsert_quarantined_client(
        self,
        *,
        client_ip: str,
        reason: str,
        quarantined_at: str,
        expires_at: Optional[str] = None,
    ) -> None:
        with self._write_lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO quarantined_clients (
                    client_ip, reason, quarantined_at, expires_at, is_active
                )
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(client_ip) DO UPDATE SET
                    reason = excluded.reason,
                    quarantined_at = excluded.quarantined_at,
                    expires_at = excluded.expires_at,
                    is_active = 1
                """,
                (client_ip, reason, quarantined_at, expires_at),
            )

    def deactivate_quarantined_client(self, client_ip: str) -> bool:
        with self._write_lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE quarantined_clients SET is_active = 0 WHERE client_ip = ? AND is_active = 1",
                (client_ip,),
            )
            return cur.rowcount > 0

    def get_expired_quarantined_clients(self, now_iso: Optional[str] = None) -> List[str]:
        now_iso = now_iso or datetime.now().isoformat(timespec="seconds")
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT client_ip FROM quarantined_clients
                WHERE is_active = 1 AND expires_at IS NOT NULL AND expires_at <= ?
                """,
                (now_iso,),
            ).fetchall()
            return [row["client_ip"] for row in rows]

    def insert_feedback(
        self,
        *,
        log_id: Optional[int],
        actual_label: str,
        domain: Optional[str] = None,
        client_ip: Optional[str] = None,
        features: Optional[Dict[str, Any]] = None,
        predicted_type: Optional[str] = None,
        reviewed_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        reviewed_at = reviewed_at or datetime.now().isoformat(timespec="seconds")
        actual_label = actual_label.strip().upper()

        with self._write_lock, self._connect() as conn:
            log_row = None
            if log_id is not None:
                log_row = conn.execute(
                    "SELECT * FROM dns_logs WHERE id = ?",
                    (log_id,),
                ).fetchone()
                if log_row is None:
                    raise ValueError(f"Log ID {log_id} not found")

            final_domain = domain or (log_row["domain"] if log_row else "")
            final_client_ip = client_ip or (log_row["client_ip"] if log_row else "")
            final_predicted = predicted_type or (log_row["attack_type"] if log_row else "UNKNOWN")

            merged_features: Dict[str, Any] = {}
            if log_row and log_row["features_json"]:
                try:
                    merged_features.update(json.loads(log_row["features_json"]))
                except json.JSONDecodeError:
                    pass
            if log_row:
                merged_features.setdefault("timestamp", log_row["timestamp"])
                merged_features.setdefault("query_type", log_row["query_type"])
                merged_features.setdefault("entropy", log_row["entropy"])
                merged_features.setdefault("risk_score", log_row["risk_score"])
            if features:
                merged_features.update(features)

            cur = conn.execute(
                """
                INSERT INTO feedback_samples (
                    log_id, domain, client_ip, features_json,
                    predicted_type, actual_label, reviewed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    final_domain,
                    final_client_ip,
                    json.dumps(merged_features),
                    final_predicted,
                    actual_label,
                    reviewed_at,
                ),
            )
            return {
                "id": int(cur.lastrowid),
                "log_id": log_id,
                "domain": final_domain,
                "client_ip": final_client_ip,
                "predicted_type": final_predicted,
                "actual_label": actual_label,
                "reviewed_at": reviewed_at,
            }

    # ------------------------------------------------------------------
    # Read operations for Dashboard & Export APIs
    # ------------------------------------------------------------------
    def get_stats(self, pi_status: str = "online") -> Dict[str, Any]:
        with self._connect() as conn:
            total_queries = conn.execute("SELECT COUNT(*) FROM dns_logs").fetchone()[0]
            malicious_count = conn.execute(
                "SELECT COUNT(*) FROM dns_logs WHERE attack_type != 'NORMAL'"
            ).fetchone()[0]
            dga_count = conn.execute(
                "SELECT COUNT(*) FROM dns_logs WHERE attack_type IN ('DGA', 'BOTH')"
            ).fetchone()[0]
            tunneling_count = conn.execute(
                "SELECT COUNT(*) FROM dns_logs WHERE attack_type IN ('TUNNELING', 'BOTH')"
            ).fetchone()[0]
            blocked_domains = conn.execute(
                "SELECT COUNT(*) FROM blocked_domains WHERE is_active = 1"
            ).fetchone()[0]
            quarantined_clients = conn.execute(
                "SELECT COUNT(*) FROM quarantined_clients WHERE is_active = 1"
            ).fetchone()[0]
            alerts_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

            return {
                "total_queries": int(total_queries),
                "malicious_count": int(malicious_count),
                "dga_count": int(dga_count),
                "tunneling_count": int(tunneling_count),
                "blocked_domains": int(blocked_domains),
                "quarantined_clients": int(quarantined_clients),
                "alerts_count": int(alerts_count),
                "pi_status": pi_status,
            }

    def get_logs(
        self,
        *,
        limit: int = 50,
        attack_type: str = "ALL",
        client_ip: Optional[str] = None,
        domain: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        attack_type = (attack_type or "ALL").strip().upper()

        clauses: List[str] = []
        params: List[Any] = []

        if attack_type == "MALICIOUS":
            clauses.append("attack_type != 'NORMAL'")
        elif attack_type != "ALL":
            clauses.append("attack_type = ?")
            params.append(attack_type)

        if client_ip:
            clauses.append("client_ip = ?")
            params.append(client_ip.strip())

        if domain:
            clauses.append("domain LIKE ?")
            params.append(f"%{domain.strip().lower()}%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, timestamp, client_ip, domain, query_type, entropy,
                   dga_score, tunnel_score, risk_score, attack_type, action_taken
            FROM dns_logs
            {where_sql}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(row) for row in rows]

    def get_alerts(self, *, limit: int = 20) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, log_id, timestamp, client_ip, domain,
                       attack_type, risk_score, message, telegram_sent
                FROM alerts
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            results = []
            for row in rows:
                item = dict(row)
                item["telegram_sent"] = bool(item["telegram_sent"])
                results.append(item)
            return results

    def get_active_mitigations(self) -> Dict[str, List[Dict[str, Any]]]:
        with self._connect() as conn:
            blocked = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT id, domain, reason, risk_score, blocked_at, is_active
                    FROM blocked_domains
                    WHERE is_active = 1
                    ORDER BY blocked_at DESC
                    """
                ).fetchall()
            ]
            quarantined = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT id, client_ip, reason, quarantined_at, expires_at, is_active
                    FROM quarantined_clients
                    WHERE is_active = 1
                    ORDER BY quarantined_at DESC
                    """
                ).fetchall()
            ]
            return {
                "blocked_domains": blocked,
                "quarantined_clients": quarantined,
            }

    def get_timeline(self, *, minutes: int = 60) -> List[Dict[str, Any]]:
        """Return minute-by-minute counts of normal vs malicious DNS queries."""
        minutes = max(1, min(int(minutes), 1440))
        now = datetime.now().replace(second=0, microsecond=0)
        start = now - timedelta(minutes=minutes - 1)
        start_iso = start.isoformat(timespec="seconds")

        buckets: Dict[str, Dict[str, Any]] = {}
        for i in range(minutes):
            dt = start + timedelta(minutes=i)
            key = dt.strftime("%Y-%m-%dT%H:%M")
            buckets[key] = {
                "minute": key,
                "label": dt.strftime("%H:%M"),
                "normal": 0,
                "malicious": 0,
                "dga": 0,
                "tunneling": 0,
                "total": 0,
            }

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT substr(timestamp, 1, 16) AS minute_key,
                       attack_type,
                       COUNT(*) AS cnt
                FROM dns_logs
                WHERE timestamp >= ?
                GROUP BY minute_key, attack_type
                """,
                (start_iso,),
            ).fetchall()

        for row in rows:
            key = (row["minute_key"] or "").replace(" ", "T")
            if key not in buckets:
                continue
            cnt = int(row["cnt"])
            atype = row["attack_type"]
            buckets[key]["total"] += cnt
            if atype == "NORMAL":
                buckets[key]["normal"] += cnt
            else:
                buckets[key]["malicious"] += cnt
                if atype in ("DGA", "BOTH"):
                    buckets[key]["dga"] += cnt
                if atype in ("TUNNELING", "BOTH"):
                    buckets[key]["tunneling"] += cnt

        return list(buckets.values())

    def export_feedback_csv(self) -> str:
        """Export feedback_samples joined with dns_logs using the exact 16-column contract."""
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=FEEDBACK_CSV_COLUMNS)
        writer.writeheader()

        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT f.id, f.log_id, f.domain, f.client_ip, f.features_json,
                       f.predicted_type, f.actual_label, f.reviewed_at,
                       l.timestamp AS log_timestamp,
                       l.query_type AS log_query_type,
                       l.entropy AS log_entropy,
                       l.risk_score AS log_risk_score
                FROM feedback_samples f
                LEFT JOIN dns_logs l ON f.log_id = l.id
                ORDER BY f.id ASC
                """
            ).fetchall()

        for row in rows:
            feats: Dict[str, Any] = {}
            if row["features_json"]:
                try:
                    feats = json.loads(row["features_json"])
                except json.JSONDecodeError:
                    feats = {}

            writer.writerow(
                {
                    "timestamp": row["log_timestamp"] or feats.get("timestamp") or row["reviewed_at"],
                    "client_ip": row["client_ip"],
                    "domain": row["domain"],
                    "query_type": row["log_query_type"] or feats.get("query_type", "A"),
                    "entropy": row["log_entropy"]
                    if row["log_entropy"] is not None
                    else feats.get("entropy", 0.0),
                    "query_count": feats.get("query_count", 0),
                    "unique_domains": feats.get("unique_domains", 0),
                    "max_subdomains_per_root": feats.get("max_subdomains_per_root", 0),
                    "avg_domain_len": feats.get("avg_domain_len", 0.0),
                    "max_domain_len": feats.get("max_domain_len", 0),
                    "avg_entropy": feats.get("avg_entropy", 0.0),
                    "txt_null_ratio": feats.get("txt_null_ratio", 0.0),
                    "query_rate_per_sec": feats.get("query_rate_per_sec", 0.0),
                    "predicted_type": row["predicted_type"],
                    "risk_score": row["log_risk_score"]
                    if row["log_risk_score"] is not None
                    else feats.get("risk_score", 0.0),
                    "actual_label": row["actual_label"],
                }
            )

        return output.getvalue()
