"""Automated test suite for Member 3 (Backend + Pi-hole v6 + SQLite + REST APIs)."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest

from backend.ai_loader import CachedDNSAnalyzer
from backend.app import create_app
from backend.behavior_tracker import (
    BehaviorTracker,
    domain_entropy,
    extract_root_and_subdomain,
)
from backend.config import Config
from backend.database import Database, FEEDBACK_CSV_COLUMNS
from backend.decision_engine import DecisionEngine
from backend.mock_predictor import MockDNSAnalyzer
from backend.pihole_controller import PiHoleV6Controller
from backend.pihole_poller import PiHoleV6Poller
from backend.telegram_notifier import TelegramNotifier


# ----------------------------------------------------------------------
# Helper fixtures
# ----------------------------------------------------------------------
class FakeResponse:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text or (json.dumps(payload) if payload is not None else "")
        self.content = self.text.encode("utf-8")

    def json(self) -> Any:
        return self._payload


@pytest.fixture()
def tmp_db(tmp_path: Path) -> Database:
    return Database(tmp_path / "test_dns_security.db")


@pytest.fixture()
def test_app(tmp_path: Path):
    db = Database(tmp_path / "app_test.db")
    tracker = BehaviorTracker(window_seconds=60)
    analyzer = CachedDNSAnalyzer(MockDNSAnalyzer(), mode="mock", cache_size=128)
    pihole = PiHoleV6Controller(base_url="http://192.168.1.10", password="secret", dry_run=True)
    telegram = TelegramNotifier(bot_token="", chat_id="", enabled=False)

    app = create_app(
        db=db,
        tracker=tracker,
        analyzer=analyzer,
        pihole=pihole,
        telegram=telegram,
        start_poller=False,
        metrics_path=tmp_path / "nonexistent_metrics.json",
        mock_metrics_path=Config.MOCK_METRICS_PATH,
    )
    app.config["TESTING"] = True
    return app


# ----------------------------------------------------------------------
# 1. BehaviorTracker & 8 Features
# ----------------------------------------------------------------------
def test_behavior_tracker_computes_all_8_features_and_evicts_old_entries():
    tracker = BehaviorTracker(window_seconds=60)
    t0 = 1_700_000_000.0

    # Stale entry (> 60s before t0 + 70)
    tracker.record_and_extract(
        client_ip="192.168.1.50",
        domain="old.example.com",
        query_type="A",
        timestamp=t0,
    )

    # Fresh tunneling-like entries inside 60s window
    feats = {}
    for i in range(4):
        feats = tracker.record_and_extract(
            client_ip="192.168.1.50",
            domain=f"chunk{i}abcdef123456.evil-tunnel.xyz",
            query_type="TXT" if i < 3 else "A",
            timestamp=t0 + 70 + i,
        )

    expected_keys = {
        "query_count",
        "unique_domains",
        "max_subdomains_per_root",
        "avg_domain_len",
        "max_domain_len",
        "avg_entropy",
        "txt_null_ratio",
        "query_rate_per_sec",
    }
    assert set(feats.keys()) == expected_keys
    assert feats["query_count"] == 4  # stale entry evicted!
    assert feats["unique_domains"] == 4
    assert feats["max_subdomains_per_root"] == 4
    assert feats["txt_null_ratio"] == pytest.approx(0.75, rel=1e-3)
    assert feats["query_rate_per_sec"] == pytest.approx(4 / 60.0, rel=1e-3)
    assert feats["avg_entropy"] > 3.0


def test_root_domain_and_entropy_helpers():
    assert extract_root_and_subdomain("sub1.evil.xyz") == ("evil.xyz", "sub1")
    assert extract_root_and_subdomain("mail.cmu.ac.th") == ("cmu.ac.th", "mail")
    assert domain_entropy("aaaa.com") == 0.0
    assert domain_entropy("x9a2k8m1z7q4.xyz") > 3.2


# ----------------------------------------------------------------------
# 2. MockDNSAnalyzer Contract
# ----------------------------------------------------------------------
def test_mock_predictor_matches_exact_member2_contract():
    analyzer = MockDNSAnalyzer()

    dga_normal = analyzer.predict_dga("google.com")
    assert set(dga_normal.keys()) == {"is_malicious", "attack_type", "risk_score", "entropy", "model_details"}
    assert set(dga_normal["model_details"].keys()) == {"rf_score", "cnn_score"}
    assert dga_normal["is_malicious"] is False
    assert dga_normal["attack_type"] == "NORMAL"

    dga_bad = analyzer.predict_dga("x9a2k8m1z7q4p3v.xyz")
    assert dga_bad["is_malicious"] is True
    assert dga_bad["attack_type"] == "DGA"
    assert dga_bad["risk_score"] >= 0.80

    tunnel_bad = analyzer.predict_tunneling(
        {
            "query_count": 60,
            "unique_domains": 55,
            "max_subdomains_per_root": 50,
            "avg_domain_len": 56.0,
            "max_domain_len": 74,
            "avg_entropy": 4.1,
            "txt_null_ratio": 0.70,
            "query_rate_per_sec": 1.0,
        }
    )
    assert set(tunnel_bad.keys()) == {"is_malicious", "attack_type", "risk_score", "model_details"}
    assert set(tunnel_bad["model_details"].keys()) == {"rf_score", "iforest_score"}
    assert tunnel_bad["is_malicious"] is True
    assert tunnel_bad["attack_type"] == "TUNNELING"
    assert tunnel_bad["risk_score"] >= 0.80


# ----------------------------------------------------------------------
# 3. Pi-hole v6 REST API Controller (Auth, 401 refresh, Queries, Sinkhole, Quarantine)
# ----------------------------------------------------------------------
def test_pihole_v6_controller_auth_401_retry_and_actions():
    mock_session = MagicMock()
    auth_calls = {"count": 0}

    def fake_post(url, json=None, timeout=None, verify=None):
        assert url == "http://192.168.1.10/api/auth"
        auth_calls["count"] += 1
        return FakeResponse(200, {"session": {"valid": True, "sid": f"sid-{auth_calls['count']}"}})

    request_calls: List[Dict[str, Any]] = []

    def fake_request(method, url, headers=None, params=None, json=None, timeout=None, verify=None):
        request_calls.append({"method": method, "url": url, "headers": headers, "json": json})

        # Simulate expired session on first /api/queries call -> expect automatic re-auth
        if url.endswith("/api/queries") and headers.get("X-FTL-SID") == "sid-1":
            return FakeResponse(401, {"error": "Unauthorized"})

        if url.endswith("/api/queries"):
            return FakeResponse(
                200,
                {
                    "queries": [
                        {
                            "id": 1002,
                            "time": 1740001234,
                            "type": "TXT",
                            "domain": "abc123.evil.xyz",
                            "status": "FORWARDED",
                            "client": {"ip": "192.168.1.50", "name": "victim.local"},
                        }
                    ]
                },
            )

        if method == "POST" and url.endswith("/api/domains/deny/exact"):
            return FakeResponse(201, {"domains": [json]})

        if method == "DELETE" and "/api/domains/deny/exact/" in url:
            return FakeResponse(204)

        if method == "GET" and url.endswith("/api/groups"):
            return FakeResponse(200, {"groups": [{"id": 0, "name": "Default"}]})

        if method == "POST" and url.endswith("/api/groups"):
            return FakeResponse(201, {"groups": [{"id": 3, "name": "Quarantine"}]})

        if method == "POST" and url.endswith("/api/domains/deny/regex"):
            return FakeResponse(201, {"domains": [json]})

        if method == "PUT" and "/api/clients/" in url:
            # First quarantine attempt returns 404 so controller falls back to POST /api/clients
            if json and json.get("groups") == [3]:
                return FakeResponse(404, {"error": "not found"})
            return FakeResponse(200, {"clients": [json]})

        if method == "POST" and url.endswith("/api/clients"):
            return FakeResponse(201, {"clients": [json]})

        return FakeResponse(200, {})

    mock_session.post.side_effect = fake_post
    mock_session.request.side_effect = fake_request

    ctrl = PiHoleV6Controller(
        base_url="http://192.168.1.10",
        password="pihole-password",
        dry_run=False,
        session=mock_session,
    )

    # Fetch queries triggers initial auth -> 401 -> re-auth -> success
    queries = ctrl.fetch_queries(length=50)
    assert auth_calls["count"] == 2
    assert len(queries) == 1
    assert queries[0]["client_ip"] == "192.168.1.50"
    assert queries[0]["domain"] == "abc123.evil.xyz"
    assert queries[0]["query_type"] == "TXT"

    # Sinkhole & unblock
    assert ctrl.sinkhole_domain("x9a2k8m1z.xyz")["success"] is True
    assert ctrl.unblock_domain("x9a2k8m1z.xyz")["success"] is True

    # Quarantine (auto-creates group id=3 + regex '.*' + creates client) & unquarantine
    q_res = ctrl.quarantine_client("192.168.1.99")
    assert q_res["success"] is True
    assert q_res["group_id"] == 3
    assert ctrl.unquarantine_client("192.168.1.99")["success"] is True


# ----------------------------------------------------------------------
# 4. DecisionEngine: Whitelist, Cooldown, Thresholds, Poller Deduplication
# ----------------------------------------------------------------------
def test_decision_engine_whitelist_and_telegram_cooldown(tmp_db: Database):
    tracker = BehaviorTracker(window_seconds=60)
    analyzer = MockDNSAnalyzer()
    pihole = PiHoleV6Controller(base_url="http://192.168.1.10", dry_run=True)

    mock_http = MagicMock()
    mock_http.post.return_value = FakeResponse(200, {"ok": True})
    telegram = TelegramNotifier(
        bot_token="fake-token",
        chat_id="12345",
        enabled=True,
        cooldown_seconds=60,
        session=mock_http,
    )

    engine = DecisionEngine(
        db=tmp_db,
        tracker=tracker,
        analyzer=analyzer,
        pihole=pihole,
        telegram=telegram,
        whitelist=Config.DEFAULT_WHITELIST,
    )

    # Whitelisted domain with random-looking subdomain must NEVER be blocked
    wl_res = engine.process_log(
        {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "client_ip": "192.168.1.10",
            "domain": "r3---sn-x9a2k8m1z7q4.googlevideo.com",
            "query_type": "A",
        }
    )
    assert wl_res["whitelisted"] is True
    assert wl_res["attack_type"] == "NORMAL"
    assert wl_res["action_taken"] == "ALLOW"

    # First DGA hit -> SINKHOLE + Telegram sent
    dga1 = engine.process_log(
        {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "client_ip": "192.168.1.50",
            "domain": "testdga-998877.xyz",
            "query_type": "A",
        }
    )
    assert dga1["attack_type"] == "DGA"
    assert dga1["action_taken"] == "SINKHOLE"
    assert dga1["telegram_sent"] is True
    assert tmp_db.is_domain_blocked("testdga-998877.xyz") is True

    # Immediate repeat of same DGA domain -> suppressed by 60s Telegram cooldown & not re-blocked
    dga2 = engine.process_log(
        {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "client_ip": "192.168.1.50",
            "domain": "testdga-998877.xyz",
            "query_type": "A",
        }
    )
    assert dga2["telegram_sent"] is False
    assert dga2["mitigation"]["sinkhole"].get("already_blocked") is True
    assert mock_http.post.call_count == 1


def test_poller_deduplicates_queries(tmp_db: Database):
    tracker = BehaviorTracker(window_seconds=60)
    analyzer = MockDNSAnalyzer()
    pihole = MagicMock(spec=PiHoleV6Controller)
    pihole.dry_run = False
    pihole.fetch_queries.return_value = [
        {
            "_query_id": 501,
            "_epoch": 1740001000.0,
            "timestamp": "2026-12-22T20:15:30",
            "client_ip": "192.168.1.25",
            "domain": "google.com",
            "query_type": "A",
            "pihole_status": "FORWARDED",
        },
        {
            "_query_id": 502,
            "_epoch": 1740001001.0,
            "timestamp": "2026-12-22T20:15:31",
            "client_ip": "192.168.1.25",
            "domain": "testdga-12345.xyz",
            "query_type": "A",
            "pihole_status": "FORWARDED",
        },
    ]
    pihole.sinkhole_domain.return_value = {"success": True, "dry_run": False}

    telegram = TelegramNotifier(enabled=False)
    engine = DecisionEngine(
        db=tmp_db,
        tracker=tracker,
        analyzer=analyzer,
        pihole=pihole,
        telegram=telegram,
        whitelist=Config.DEFAULT_WHITELIST,
    )
    poller = PiHoleV6Poller(pihole=pihole, decision_engine=engine)

    assert poller.poll_once() == 2
    assert poller.poll_once() == 0  # identical query IDs must be deduplicated
    assert tmp_db.get_stats()["total_queries"] == 2


# ----------------------------------------------------------------------
# 5. End-to-End Flask REST API Tests (All Member 4 & Member 2 Endpoints)
# ----------------------------------------------------------------------
def test_flask_rest_api_end_to_end(test_app):
    client = test_app.test_client()

    # Health & evaluation fallback
    health = client.get("/api/health").get_json()
    assert health["status"] == "ok"
    assert health["ai_mode"] == "mock"

    eval_data = client.get("/api/evaluation").get_json()
    assert eval_data["source"] == "mock"
    assert len(eval_data["dga_models"]) == 2
    assert len(eval_data["tunneling_models"]) == 2

    # Ingest batch: 1 normal + 1 DGA + 20 tunneling queries
    now_iso = datetime.now().isoformat(timespec="seconds")
    batch = [
        {"timestamp": now_iso, "client_ip": "192.168.1.10", "domain": "google.com", "query_type": "A"},
        {"timestamp": now_iso, "client_ip": "192.168.1.50", "domain": "testdga-abc123.xyz", "query_type": "A"},
    ]
    for i in range(20):
        batch.append(
            {
                "timestamp": now_iso,
                "client_ip": "192.168.1.99",
                "domain": f"a8f3k2m9x1q0p4z7c{i:02d}9988776655443322.evil-tunnel.xyz",
                "query_type": "TXT",
            }
        )

    ingest_resp = client.post("/api/ingest", json={"pi_id": "rpi3-gateway-01", "logs": batch})
    assert ingest_resp.status_code == 200
    ingest_json = ingest_resp.get_json()
    assert ingest_json["processed"] == 22

    # Stats
    stats = client.get("/api/stats").get_json()
    assert stats["total_queries"] == 22
    assert stats["malicious_count"] >= 2
    assert stats["blocked_domains"] >= 1
    assert stats["quarantined_clients"] >= 1

    # Logs filtering
    all_logs = client.get("/api/logs?limit=50&type=ALL").get_json()
    assert len(all_logs) == 22
    dga_logs = client.get("/api/logs?limit=50&type=DGA").get_json()
    assert any(row["domain"] == "testdga-abc123.xyz" for row in dga_logs)

    # Timeline & Alerts & Blocked
    timeline = client.get("/api/timeline?minutes=10").get_json()
    assert timeline["minutes"] == 10
    assert len(timeline["timeline"]) == 10
    assert sum(b["total"] for b in timeline["timeline"]) == 22

    alerts = client.get("/api/alerts?limit=20").get_json()
    assert len(alerts) >= 2

    blocked = client.get("/api/blocked").get_json()
    assert any(b["domain"] == "testdga-abc123.xyz" for b in blocked["blocked_domains"])
    assert any(q["client_ip"] == "192.168.1.99" for q in blocked["quarantined_clients"])

    # Unblock domain & unquarantine client
    ub_dom = client.post("/api/unblock", json={"type": "domain", "target": "testdga-abc123.xyz"})
    assert ub_dom.status_code == 200
    assert ub_dom.get_json()["success"] is True

    ub_cli = client.post("/api/unblock", json={"client_ip": "192.168.1.99"})
    assert ub_cli.status_code == 200
    assert ub_cli.get_json()["success"] is True

    stats_after = client.get("/api/stats").get_json()
    assert stats_after["quarantined_clients"] == 0

    # Feedback + 16-column CSV Export
    target_log_id = dga_logs[0]["id"]
    fb_resp = client.post("/api/feedback", json={"log_id": target_log_id, "actual_label": "NORMAL"})
    assert fb_resp.status_code == 201

    csv_resp = client.get("/api/feedback/export")
    assert csv_resp.status_code == 200
    assert "feedback_export.csv" in csv_resp.headers.get("Content-Disposition", "")

    reader = list(csv.DictReader(io.StringIO(csv_resp.data.decode("utf-8"))))
    assert len(reader) == 1
    assert list(reader[0].keys()) == FEEDBACK_CSV_COLUMNS
    assert reader[0]["domain"] == "testdga-abc123.xyz"
    assert reader[0]["actual_label"] == "NORMAL"


# ----------------------------------------------------------------------
# 6. Regression Tests from Deep Audit (Clock Skew, Cooldown Storms, Timestamps)
# ----------------------------------------------------------------------
def test_poller_clock_skew_immunity_and_skip_historical(tmp_db: Database):
    tracker = BehaviorTracker(window_seconds=60)
    analyzer = MockDNSAnalyzer()
    pihole = MagicMock(spec=PiHoleV6Controller)
    pihole.dry_run = False
    pihole.sinkhole_domain.return_value = {"success": True, "dry_run": False}

    # Pi 3 clock is 2 hours behind Laptop clock (e.g. missing NTP / no RTC)
    pi_old_epoch = 1_600_000_100.0
    pihole.fetch_queries.side_effect = [
        [
            {
                "_query_id": 10,
                "_epoch": pi_old_epoch,
                "timestamp": "2020-09-13T12:28:20",
                "client_ip": "192.168.1.25",
                "domain": "testdga-old-backlog.xyz",
                "query_type": "A",
            }
        ],
        [
            {
                "_query_id": 10,
                "_epoch": pi_old_epoch,
                "timestamp": "2020-09-13T12:28:20",
                "client_ip": "192.168.1.25",
                "domain": "testdga-old-backlog.xyz",
                "query_type": "A",
            },
            {
                "_query_id": 11,
                "_epoch": pi_old_epoch + 3,
                "timestamp": "2020-09-13T12:28:23",
                "client_ip": "192.168.1.25",
                "domain": "testdga-live-attack.xyz",
                "query_type": "A",
            },
        ],
    ]

    engine = DecisionEngine(
        db=tmp_db,
        tracker=tracker,
        analyzer=analyzer,
        pihole=pihole,
        telegram=TelegramNotifier(enabled=False),
        whitelist=Config.DEFAULT_WHITELIST,
    )
    poller = PiHoleV6Poller(
        pihole=pihole,
        decision_engine=engine,
        skip_historical_on_first_poll=True,
    )

    # First poll: from_epoch must be None (never Laptop clock), and backlog skipped
    assert poller.poll_once() == 0
    assert pihole.fetch_queries.call_args_list[0].kwargs["from_epoch"] is None

    # Second poll: from_epoch anchored strictly to Pi-hole's OWN clock (pi_old_epoch - 2)
    assert poller.poll_once() == 1
    assert pihole.fetch_queries.call_args_list[1].kwargs["from_epoch"] == int(pi_old_epoch - 2)
    logs = tmp_db.get_logs(limit=10)
    assert len(logs) == 1
    assert logs[0]["domain"] == "testdga-live-attack.xyz"


def test_telegram_cooldown_prevents_tunneling_storm_spam(tmp_db: Database):
    tracker = BehaviorTracker(window_seconds=60)
    analyzer = MockDNSAnalyzer()
    pihole = PiHoleV6Controller(base_url="http://192.168.1.10/api", dry_run=True)
    # Verify trailing `/api` was stripped cleanly
    assert pihole.base_url == "http://192.168.1.10"

    mock_http = MagicMock()
    mock_http.post.return_value = FakeResponse(200, {"ok": True})
    telegram = TelegramNotifier(
        bot_token="fake-token",
        chat_id="12345",
        enabled=True,
        cooldown_seconds=60,
        session=mock_http,
    )

    engine = DecisionEngine(
        db=tmp_db,
        tracker=tracker,
        analyzer=analyzer,
        pihole=pihole,
        telegram=telegram,
        whitelist=Config.DEFAULT_WHITELIST,
    )

    # *.local wildcard whitelist check + space-separated timestamp normalization check
    local_res = engine.process_log(
        {
            "timestamp": "2026-12-22 20:15:30",
            "client_ip": "192.168.1.10",
            "domain": "printer-x9a2k8.local",
            "query_type": "A",
        }
    )
    assert local_res["whitelisted"] is True
    assert local_res["timestamp"] == "2026-12-22T20:15:30"

    # Burst of 20 unique tunneling subdomains from same IP must NOT spam 20 Telegram messages
    now_iso = datetime.now().isoformat(timespec="seconds")
    for i in range(20):
        engine.process_log(
            {
                "timestamp": now_iso,
                "client_ip": "192.168.1.99",
                "domain": f"a8f3k2m9x1q0p4z7c{i:02d}9988776655443322.evil-tunnel.xyz",
                "query_type": "TXT",
            }
        )

    # At most 2 Telegram sends (1 when first DGA hits, 1 when attack_type transitions to BOTH), never 20
    assert mock_http.post.call_count <= 2


def test_pihole_queries_without_id_and_feedback_validation(test_app):
    # Ensure sorting does not raise TypeError when Pi-hole omits query IDs on identical epochs
    mock_session = MagicMock()
    mock_session.request.return_value = FakeResponse(
        200,
        {
            "queries": [
                {"time": 1740001234, "type": "A", "domain": "a.example.com", "client": "192.168.1.5"},
                {"time": 1740001234, "type": "A", "domain": "b.example.com", "client": "192.168.1.5"},
            ]
        },
    )
    ctrl = PiHoleV6Controller(base_url="http://192.168.1.10", password="", dry_run=False, session=mock_session)
    rows = ctrl.fetch_queries(length=10)
    assert len(rows) == 2

    client = test_app.test_client()
    bad_fb = client.post("/api/feedback", json={"log_id": "not-an-int", "actual_label": "NORMAL"})
    assert bad_fb.status_code == 400
    missing_api = client.get("/api/nonexistent")
    assert missing_api.status_code == 404


