"""Core DNS Security Decision Engine.

Orchestrates the full detection & automated response pipeline:
  1. Normalize domain & compute 60-second sliding-window behavioral features
  2. Check Whitelist BEFORE blocking (prevents false positives on core/CDN domains)
  3. Run AI DGA + DNS Tunneling inference (Mock or Real ai_module)
  4. Combine risk score & classify attack_type (NORMAL / DGA / TUNNELING / BOTH)
  5. Decide action_taken (ALLOW / ALERT / SINKHOLE / QUARANTINE / SINKHOLE+QUARANTINE)
  6. Execute Pi-hole v6 mitigations & Telegram alerts (with cooldown)
  7. Persist full records to SQLite
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.behavior_tracker import (
    BehaviorTracker,
    domain_entropy,
    normalize_domain,
    normalize_timestamp_iso,
)
from backend.database import Database
from backend.pihole_controller import PiHoleV6Controller
from backend.telegram_notifier import TelegramNotifier

logger = logging.getLogger(__name__)


class DecisionEngine:
    """Processes incoming DNS query logs and applies automated security decisions."""

    def __init__(
        self,
        *,
        db: Database,
        tracker: BehaviorTracker,
        analyzer: Any,
        pihole: PiHoleV6Controller,
        telegram: TelegramNotifier,
        whitelist: Tuple[str, ...] = (),
        alert_threshold: float = 0.50,
        block_threshold: float = 0.80,
        quarantine_duration_minutes: int = 15,
    ) -> None:
        self.db = db
        self.tracker = tracker
        self.analyzer = analyzer
        self.pihole = pihole
        self.telegram = telegram
        self.whitelist = tuple(w.strip().lower().lstrip("*.") for w in whitelist if w.strip())
        self.alert_threshold = float(alert_threshold)
        self.block_threshold = float(block_threshold)
        self.quarantine_duration_minutes = max(1, int(quarantine_duration_minutes))

    def is_whitelisted(self, domain: str) -> bool:
        """Check whether domain matches or is a subdomain of a whitelisted entry."""
        clean = normalize_domain(domain)
        if not clean:
            return True
        for entry in self.whitelist:
            if clean == entry or clean.endswith(f".{entry}"):
                return True
        return False

    def process_batch(self, logs: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Process a batch of DNS query logs in order."""
        results: List[Dict[str, Any]] = []
        for entry in logs:
            if isinstance(entry, dict) and entry.get("domain"):
                results.append(self.process_log(entry))
        return results

    def process_log(self, log_entry: Dict[str, Any]) -> Dict[str, Any]:
        """Run the end-to-end analysis, mitigation, alerting, and persistence pipeline."""
        timestamp = normalize_timestamp_iso(log_entry.get("timestamp"))
        client_ip = str(log_entry.get("client_ip") or "unknown").strip()
        domain = normalize_domain(str(log_entry.get("domain") or ""))
        query_type = str(log_entry.get("query_type") or "A").strip().upper()

        if not domain:
            raise ValueError("Log entry is missing a valid 'domain'")

        # Step 1: Always update 60s sliding window so traffic volume is accurately tracked
        behavior_features = self.tracker.record_and_extract(
            client_ip=client_ip,
            domain=domain,
            query_type=query_type,
            timestamp=timestamp,
        )

        # Step 2: Whitelist check FIRST (never block core infrastructure / trusted domains)
        if self.is_whitelisted(domain):
            ent = domain_entropy(domain)
            log_id = self.db.insert_dns_log(
                timestamp=timestamp,
                client_ip=client_ip,
                domain=domain,
                query_type=query_type,
                entropy=ent,
                dga_score=0.0,
                tunnel_score=0.0,
                risk_score=0.0,
                attack_type="NORMAL",
                action_taken="ALLOW",
                features=behavior_features,
            )
            return {
                "log_id": log_id,
                "timestamp": timestamp,
                "client_ip": client_ip,
                "domain": domain,
                "query_type": query_type,
                "whitelisted": True,
                "entropy": ent,
                "dga_score": 0.0,
                "tunnel_score": 0.0,
                "risk_score": 0.0,
                "attack_type": "NORMAL",
                "action_taken": "ALLOW",
                "behavior_features": behavior_features,
            }

        # Step 3: Call AI models (DGA on single domain + Tunneling on 8 behavioral features)
        dga_res = self._safe_predict_dga(domain)
        tunnel_res = self._safe_predict_tunneling(behavior_features)

        dga_score = float(dga_res.get("risk_score", 0.0))
        tunnel_score = float(tunnel_res.get("risk_score", 0.0))
        entropy = float(dga_res.get("entropy", domain_entropy(domain)))

        # Step 4: Combine risk score & classify attack type
        risk_score = round(max(dga_score, tunnel_score), 4)
        dga_flagged = dga_score >= self.alert_threshold
        tunnel_flagged = tunnel_score >= self.alert_threshold

        if dga_flagged and tunnel_flagged:
            attack_type = "BOTH"
        elif dga_flagged:
            attack_type = "DGA"
        elif tunnel_flagged:
            attack_type = "TUNNELING"
        else:
            attack_type = "NORMAL"

        # Step 5: Decide action according to per-detector thresholds
        should_sinkhole = dga_score >= self.block_threshold
        should_quarantine = tunnel_score >= self.block_threshold

        if should_sinkhole and should_quarantine:
            action_taken = "SINKHOLE+QUARANTINE"
        elif should_sinkhole:
            action_taken = "SINKHOLE"
        elif should_quarantine:
            action_taken = "QUARANTINE"
        elif risk_score >= self.alert_threshold:
            action_taken = "ALERT"
        else:
            action_taken = "ALLOW"

        # Step 6: Persist log row first so alerts can reference log_id
        log_id = self.db.insert_dns_log(
            timestamp=timestamp,
            client_ip=client_ip,
            domain=domain,
            query_type=query_type,
            entropy=entropy,
            dga_score=dga_score,
            tunnel_score=tunnel_score,
            risk_score=risk_score,
            attack_type=attack_type,
            action_taken=action_taken,
            features=behavior_features,
        )

        # Step 7: Execute mitigations & alerts for suspicious / high-risk events
        mitigation_result: Dict[str, Any] = {}
        telegram_sent = False

        if action_taken in ("SINKHOLE", "SINKHOLE+QUARANTINE"):
            if not self.db.is_domain_blocked(domain):
                res = self.pihole.sinkhole_domain(
                    domain,
                    comment=f"Blocked by AI ({attack_type}, score={risk_score:.2f})",
                )
                mitigation_result["sinkhole"] = res
                if res.get("success"):
                    self.db.upsert_blocked_domain(
                        domain=domain,
                        reason=f"AI {attack_type} detection",
                        risk_score=risk_score,
                        blocked_at=timestamp,
                    )
            else:
                mitigation_result["sinkhole"] = {"success": True, "already_blocked": True}

        if action_taken in ("QUARANTINE", "SINKHOLE+QUARANTINE"):
            if not self.db.is_client_quarantined(client_ip):
                res = self.pihole.quarantine_client(
                    client_ip,
                    comment=f"Quarantined by AI ({attack_type}, score={risk_score:.2f})",
                )
                mitigation_result["quarantine"] = res
                if res.get("success"):
                    expires_at = (
                        datetime.now() + timedelta(minutes=self.quarantine_duration_minutes)
                    ).isoformat(timespec="seconds")
                    self.db.upsert_quarantined_client(
                        client_ip=client_ip,
                        reason=f"AI {attack_type} detection (score={risk_score:.2f})",
                        quarantined_at=timestamp,
                        expires_at=expires_at,
                    )
            else:
                mitigation_result["quarantine"] = {"success": True, "already_quarantined": True}

        if action_taken != "ALLOW":
            alert_msg = self._format_alert_message(
                timestamp=timestamp,
                client_ip=client_ip,
                domain=domain,
                query_type=query_type,
                attack_type=attack_type,
                risk_score=risk_score,
                dga_score=dga_score,
                tunnel_score=tunnel_score,
                action_taken=action_taken,
            )
            # Enforce 60s cooldown on BOTH client_ip (stops Tunneling/DGA storms) and domain
            cooldown_keys = (f"{attack_type}:{client_ip}", f"domain:{domain}")
            telegram_sent = self.telegram.send_alert(
                cooldown_key=cooldown_keys,
                message=alert_msg,
            )
            self.db.insert_alert(
                log_id=log_id,
                timestamp=timestamp,
                client_ip=client_ip,
                domain=domain,
                attack_type=attack_type,
                risk_score=risk_score,
                message=alert_msg,
                telegram_sent=telegram_sent,
            )

        return {
            "log_id": log_id,
            "timestamp": timestamp,
            "client_ip": client_ip,
            "domain": domain,
            "query_type": query_type,
            "whitelisted": False,
            "entropy": entropy,
            "dga_score": dga_score,
            "tunnel_score": tunnel_score,
            "risk_score": risk_score,
            "attack_type": attack_type,
            "action_taken": action_taken,
            "telegram_sent": telegram_sent,
            "mitigation": mitigation_result,
            "behavior_features": behavior_features,
            "model_details": {
                "dga": dga_res.get("model_details", {}),
                "tunneling": tunnel_res.get("model_details", {}),
            },
        }

    def unblock_domain(self, domain: str) -> Dict[str, Any]:
        """Remove a domain from Pi-hole v6 denylist and deactivate its DB record."""
        clean = normalize_domain(domain)
        pihole_res = self.pihole.unblock_domain(clean)
        db_updated = self.db.deactivate_blocked_domain(clean)
        return {
            "success": bool(pihole_res.get("success")),
            "type": "domain",
            "target": clean,
            "db_updated": db_updated,
            "pihole": pihole_res,
        }

    def unquarantine_client(self, client_ip: str) -> Dict[str, Any]:
        """Release a client IP from Pi-hole v6 Quarantine group and reset its window."""
        clean_ip = client_ip.strip()
        pihole_res = self.pihole.unquarantine_client(clean_ip)
        db_updated = self.db.deactivate_quarantined_client(clean_ip)
        self.tracker.reset(clean_ip)
        return {
            "success": bool(pihole_res.get("success")),
            "type": "client",
            "target": clean_ip,
            "db_updated": db_updated,
            "pihole": pihole_res,
        }

    def release_expired_quarantines(self) -> List[str]:
        """Automatically unquarantine any clients whose quarantine TTL has elapsed."""
        released: List[str] = []
        for client_ip in self.db.get_expired_quarantined_clients():
            res = self.unquarantine_client(client_ip)
            if res.get("success"):
                released.append(client_ip)
                logger.info("Auto-released expired quarantine for client %s", client_ip)
        return released

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _safe_predict_dga(self, domain: str) -> Dict[str, Any]:
        try:
            res = self.analyzer.predict_dga(domain)
            if isinstance(res, dict):
                return res
        except Exception as exc:
            logger.exception("predict_dga failed for '%s': %s", domain, exc)
        return {
            "is_malicious": False,
            "attack_type": "NORMAL",
            "risk_score": 0.0,
            "entropy": domain_entropy(domain),
            "model_details": {},
        }

    def _safe_predict_tunneling(self, features: Dict[str, Any]) -> Dict[str, Any]:
        try:
            res = self.analyzer.predict_tunneling(features)
            if isinstance(res, dict):
                return res
        except Exception as exc:
            logger.exception("predict_tunneling failed: %s", exc)
        return {
            "is_malicious": False,
            "attack_type": "NORMAL",
            "risk_score": 0.0,
            "model_details": {},
        }

    @staticmethod
    def _format_alert_message(
        *,
        timestamp: str,
        client_ip: str,
        domain: str,
        query_type: str,
        attack_type: str,
        risk_score: float,
        dga_score: float,
        tunnel_score: float,
        action_taken: str,
    ) -> str:
        severity = "HIGH RISK" if action_taken != "ALERT" else "SUSPICIOUS"
        return (
            f"[{severity}] DNS Threat Detected\n"
            f"Type: {attack_type} | Action: {action_taken}\n"
            f"Risk Score: {risk_score:.2f} (DGA={dga_score:.2f}, Tunnel={tunnel_score:.2f})\n"
            f"Client IP: {client_ip}\n"
            f"Domain: {domain} ({query_type})\n"
            f"Time: {timestamp}"
        )
