"""Flask REST API Server for AI-Based DNS Security System (Member 3 - Backend).

Endpoints:
  GET  /api/health           - System health, AI mode, Pi-hole v6 & poller status
  POST /api/ingest           - Receive single or batched DNS query logs
  GET  /api/stats            - Dashboard summary cards
  GET  /api/logs             - Filterable recent DNS query logs
  GET  /api/timeline         - Minute-by-minute normal vs malicious attack timeline
  GET  /api/alerts           - Recent security alerts
  GET  /api/blocked          - Active sinkholed domains & quarantined clients
  GET  /api/evaluation       - Model evaluation metrics (ai_module/metrics.json or mock fallback)
  POST /api/unblock          - Unblock a domain or unquarantine a client IP via Pi-hole v6
  POST /api/feedback         - Record ground-truth label for a log entry (False Positive loop)
  GET  /api/feedback/export  - Download 16-column feedback_export.csv for Member 2
"""

from __future__ import annotations

import atexit
import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional

from flask import Flask, Response, jsonify, request, send_from_directory
from flask_cors import CORS

from backend.ai_loader import load_analyzer
from backend.behavior_tracker import BehaviorTracker
from backend.config import BASE_DIR, Config
from backend.database import Database
from backend.decision_engine import DecisionEngine
from backend.pihole_controller import PiHoleV6Controller
from backend.pihole_poller import PiHoleV6Poller
from backend.telegram_notifier import TelegramNotifier

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


def _load_metrics_file(primary_path: Path, fallback_path: Path) -> Dict[str, Any]:
    if primary_path.exists():
        with primary_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("source", "ai_module")
        return data

    if fallback_path.exists():
        with fallback_path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("source", "mock")
        return data

    return {
        "source": "none",
        "updated_at": None,
        "recommended_thresholds": {
            "alert": Config.ALERT_THRESHOLD,
            "block": Config.BLOCK_THRESHOLD,
        },
        "dga_models": [],
        "tunneling_models": [],
    }


def create_app(
    *,
    db: Optional[Database] = None,
    tracker: Optional[BehaviorTracker] = None,
    analyzer: Any = None,
    pihole: Optional[PiHoleV6Controller] = None,
    telegram: Optional[TelegramNotifier] = None,
    start_poller: Optional[bool] = None,
    metrics_path: Optional[Path] = None,
    mock_metrics_path: Optional[Path] = None,
) -> Flask:
    """Application factory wiring all Backend components cleanly."""
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": "*"}})

    db = db or Database(Config.DB_PATH)
    tracker = tracker or BehaviorTracker(window_seconds=Config.WINDOW_SECONDS)
    analyzer = analyzer or load_analyzer(
        use_mock=Config.USE_MOCK_AI,
        models_dir=Config.AI_MODELS_DIR,
        cache_size=Config.DGA_CACHE_SIZE,
    )
    pihole = pihole or PiHoleV6Controller(
        base_url=Config.PIHOLE_BASE_URL,
        password=Config.PIHOLE_PASSWORD,
        timeout=Config.PIHOLE_TIMEOUT,
        verify_ssl=Config.PIHOLE_VERIFY_SSL,
        dry_run=Config.PIHOLE_DRY_RUN,
        quarantine_group_name=Config.PIHOLE_QUARANTINE_GROUP_NAME,
    )
    telegram = telegram or TelegramNotifier(
        bot_token=Config.TELEGRAM_BOT_TOKEN,
        chat_id=Config.TELEGRAM_CHAT_ID,
        enabled=Config.TELEGRAM_ENABLED,
        cooldown_seconds=Config.ALERT_COOLDOWN_SECONDS,
    )

    engine = DecisionEngine(
        db=db,
        tracker=tracker,
        analyzer=analyzer,
        pihole=pihole,
        telegram=telegram,
        whitelist=Config.WHITELIST_DOMAINS,
        alert_threshold=Config.ALERT_THRESHOLD,
        block_threshold=Config.BLOCK_THRESHOLD,
        quarantine_duration_minutes=Config.QUARANTINE_DURATION_MINUTES,
    )

    poller = PiHoleV6Poller(
        pihole=pihole,
        decision_engine=engine,
        poll_interval=Config.PIHOLE_POLL_INTERVAL,
        batch_size=Config.PIHOLE_POLL_BATCH_SIZE,
        ignore_domains=Config.IGNORE_DOMAINS,
        skip_historical_on_first_poll=Config.PIHOLE_SKIP_HISTORICAL_ON_START,
    )

    should_start_poller = Config.PIHOLE_POLL_ENABLED if start_poller is None else start_poller
    if should_start_poller:
        poller.start()
        atexit.register(poller.stop)

    resolved_metrics_path = metrics_path or Config.METRICS_PATH
    resolved_mock_metrics_path = mock_metrics_path or Config.MOCK_METRICS_PATH

    # Attach components for introspection & testing
    app.extensions["dns_security"] = {
        "db": db,
        "tracker": tracker,
        "analyzer": analyzer,
        "pihole": pihole,
        "telegram": telegram,
        "engine": engine,
        "poller": poller,
    }

    # ------------------------------------------------------------------
    # Optional static Dashboard hosting (when Member 4 adds dashboard/)
    # ------------------------------------------------------------------
    dashboard_dir = BASE_DIR / "dashboard"

    @app.get("/")
    def index():
        if (dashboard_dir / "index.html").exists():
            return send_from_directory(str(dashboard_dir), "index.html")
        return jsonify(
            {
                "service": "AI-Based DNS Security Backend (Pi-hole v6)",
                "status": "running",
                "ai_mode": getattr(analyzer, "mode", "custom"),
                "pihole_status": pihole.get_status(),
                "endpoints": [
                    "GET /api/health",
                    "POST /api/ingest",
                    "GET /api/stats",
                    "GET /api/logs?limit=50&type=ALL",
                    "GET /api/timeline?minutes=60",
                    "GET /api/alerts?limit=20",
                    "GET /api/blocked",
                    "GET /api/evaluation",
                    "POST /api/unblock",
                    "POST /api/feedback",
                    "GET /api/feedback/export",
                ],
            }
        )

    @app.get("/dashboard/<path:filename>")
    def serve_dashboard_asset(filename: str):
        if dashboard_dir.exists():
            return send_from_directory(str(dashboard_dir), filename)
        return jsonify({"error": "Dashboard directory not found"}), 404

    @app.get("/<path:filename>")
    def serve_dashboard_root_asset(filename: str):
        """Serve relative static assets (e.g. /style.css, /app.js) when dashboard/ is present."""
        if filename.startswith("api/") or filename == "api":
            return jsonify({"error": "API endpoint not found"}), 404
        target = dashboard_dir / filename
        if dashboard_dir.exists() and target.is_file():
            return send_from_directory(str(dashboard_dir), filename)
        return jsonify({"error": "Not found"}), 404

    # ------------------------------------------------------------------
    # REST API Endpoints
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def health():
        probe = request.args.get("probe", "false").strip().lower() in {"1", "true", "yes"}
        return jsonify(
            {
                "status": "ok",
                "ai_mode": getattr(analyzer, "mode", "custom"),
                "pihole_status": pihole.get_status(probe=probe),
                "pihole_dry_run": pihole.dry_run,
                "pihole_base_url": pihole.base_url,
                "poller_running": poller.is_running,
                "poller_polls": poller.polls_completed,
                "poller_queries_processed": poller.queries_processed,
                "poller_last_error": poller.last_error,
                "telegram_configured": telegram.is_configured,
                "thresholds": {
                    "alert": engine.alert_threshold,
                    "block": engine.block_threshold,
                },
            }
        )

    @app.post("/api/ingest")
    def ingest():
        """Accept either batch {"pi_id": "...", "logs": [...]} or a single log JSON object."""
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "Invalid JSON body"}), 400

        if "logs" in payload:
            logs = payload.get("logs")
            if not isinstance(logs, list):
                return jsonify({"error": "'logs' must be a list"}), 400
            pi_id = str(payload.get("pi_id") or "external-agent")
        elif "domain" in payload:
            logs = [payload]
            pi_id = str(payload.get("pi_id") or "single-ingest")
        else:
            return jsonify({"error": "Payload must include 'logs' array or 'domain' field"}), 400

        results = engine.process_batch(logs)
        return (
            jsonify(
                {
                    "status": "ok",
                    "pi_id": pi_id,
                    "processed": len(results),
                    "results": results,
                }
            ),
            200,
        )

    @app.get("/api/stats")
    def stats():
        probe = request.args.get("probe", "false").strip().lower() in {"1", "true", "yes"}
        pi_status = pihole.get_status(probe=probe)
        return jsonify(db.get_stats(pi_status=pi_status))

    @app.get("/api/logs")
    def logs():
        limit = request.args.get("limit", default=50, type=int) or 50
        attack_type = request.args.get("type", default="ALL", type=str)
        client_ip = request.args.get("client_ip", default=None, type=str)
        domain = request.args.get("domain", default=None, type=str)
        items = db.get_logs(
            limit=limit,
            attack_type=attack_type,
            client_ip=client_ip,
            domain=domain,
        )
        return jsonify(items)

    @app.get("/api/timeline")
    def timeline():
        minutes = request.args.get("minutes", default=60, type=int) or 60
        series = db.get_timeline(minutes=minutes)
        return jsonify(
            {
                "minutes": minutes,
                "timeline": series,
            }
        )

    @app.get("/api/alerts")
    def alerts():
        limit = request.args.get("limit", default=20, type=int) or 20
        return jsonify(db.get_alerts(limit=limit))

    @app.get("/api/blocked")
    def blocked():
        return jsonify(db.get_active_mitigations())

    @app.get("/api/evaluation")
    def evaluation():
        return jsonify(_load_metrics_file(resolved_metrics_path, resolved_mock_metrics_path))

    @app.post("/api/unblock")
    def unblock():
        """Unblock a sinkholed domain or unquarantine a client IP.

        Accepted JSON shapes:
          {"type": "domain", "target": "x9a2k8m1z.xyz"}
          {"type": "client", "target": "192.168.1.50"}
          {"domain": "x9a2k8m1z.xyz"}
          {"client_ip": "192.168.1.50"}
        """
        payload = request.get_json(silent=True) or {}
        req_type = str(payload.get("type") or "").strip().lower()
        target = str(payload.get("target") or "").strip()

        if not req_type:
            if payload.get("domain"):
                req_type = "domain"
                target = str(payload["domain"]).strip()
            elif payload.get("client_ip"):
                req_type = "client"
                target = str(payload["client_ip"]).strip()

        if not target or req_type not in {"domain", "client"}:
            return (
                jsonify(
                    {
                        "error": "Provide {'type': 'domain'|'client', 'target': '...'} "
                        "or {'domain': '...'} / {'client_ip': '...'}"
                    }
                ),
                400,
            )

        if req_type == "domain":
            res = engine.unblock_domain(target)
        else:
            res = engine.unquarantine_client(target)

        status_code = 200 if res.get("success") else 502
        return jsonify(res), status_code

    @app.post("/api/feedback")
    def feedback():
        """Record ground-truth label for a previously logged DNS query."""
        payload = request.get_json(silent=True) or {}
        log_id = payload.get("log_id")
        actual_label = str(payload.get("actual_label") or "").strip().upper()

        allowed_labels = {"NORMAL", "DGA", "TUNNELING", "BOTH"}
        if actual_label not in allowed_labels:
            return (
                jsonify(
                    {
                        "error": f"actual_label must be one of {sorted(allowed_labels)}",
                    }
                ),
                400,
            )

        if log_id is None and not payload.get("domain"):
            return jsonify({"error": "Provide 'log_id' (recommended) or 'domain'"}), 400

        parsed_log_id: Optional[int] = None
        if log_id is not None:
            try:
                parsed_log_id = int(log_id)
            except (TypeError, ValueError):
                return jsonify({"error": "'log_id' must be an integer"}), 400

        try:
            record = db.insert_feedback(
                log_id=parsed_log_id,
                actual_label=actual_label,
                domain=payload.get("domain"),
                client_ip=payload.get("client_ip"),
                features=payload.get("features") if isinstance(payload.get("features"), dict) else None,
                predicted_type=payload.get("predicted_type"),
            )
            return jsonify({"status": "ok", "feedback": record}), 201
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 404

    @app.get("/api/feedback/export")
    def export_feedback():
        """Download feedback_export.csv matching the 16-column contract for Member 2."""
        csv_text = db.export_feedback_csv()
        return Response(
            csv_text,
            mimetype="text/csv; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=feedback_export.csv"},
        )

    @app.post("/api/poller/poll")
    def trigger_poll():
        """Manually trigger one Pi-hole v6 poll cycle (useful during demos & debugging)."""
        count = poller.poll_once()
        return jsonify(
            {
                "status": "ok",
                "processed": count,
                "poller_last_error": poller.last_error,
            }
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(
        host=Config.HOST,
        port=Config.PORT,
        debug=Config.DEBUG,
        use_reloader=False,
    )
