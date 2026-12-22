"""Pi-hole v6 REST API Controller (no SSH / no legacy API token required).

Supports:
  - Session authentication via POST /api/auth -> X-FTL-SID header (with automatic 401 refresh)
  - Real-time query fetching via GET /api/queries (from FTL RAM)
  - Sinkhole domain via POST /api/domains/deny/exact and DELETE /api/domains/deny/exact/<domain>
  - Client quarantine via Groups & Clients API (/api/groups, /api/domains/deny/regex, /api/clients)
  - Full Dry-Run mode (PIHOLE_DRY_RUN=True) for local development/testing without a live Pi 3
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional, Set
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)


class PiHoleAPIError(RuntimeError):
    """Raised when a Pi-hole v6 API request fails unexpectedly."""


class PiHoleV6Controller:
    """Thread-safe HTTP client for Pi-hole v6 built-in REST API."""

    def __init__(
        self,
        *,
        base_url: str,
        password: str = "",
        timeout: float = 5.0,
        verify_ssl: bool = False,
        dry_run: bool = True,
        quarantine_group_name: str = "Quarantine",
        session: Optional[requests.Session] = None,
    ) -> None:
        cleaned_url = base_url.strip().rstrip("/")
        if cleaned_url.lower().endswith("/api"):
            cleaned_url = cleaned_url[:-4]
        self.base_url = cleaned_url
        self.password = password
        self.timeout = float(timeout)
        self.verify_ssl = bool(verify_ssl)
        self.dry_run = bool(dry_run)
        self.quarantine_group_name = quarantine_group_name

        self._http = session or requests.Session()
        self._auth_lock = threading.Lock()
        self._sid: Optional[str] = None
        self._quarantine_group_id: Optional[int] = None
        self._last_online: Optional[bool] = None

        # Simulated state used only when dry_run=True
        self._dry_blocked_domains: Set[str] = set()
        self._dry_quarantined_clients: Set[str] = set()

    # ------------------------------------------------------------------
    # Authentication & low-level request helper
    # ------------------------------------------------------------------
    def authenticate(self) -> Optional[str]:
        """Authenticate against Pi-hole v6 POST /api/auth and store sid."""
        if self.dry_run:
            return "dry-run-sid"

        with self._auth_lock:
            url = f"{self.base_url}/api/auth"
            try:
                resp = self._http.post(
                    url,
                    json={"password": self.password},
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                )
            except requests.RequestException as exc:
                self._last_online = False
                raise PiHoleAPIError(f"Cannot reach Pi-hole v6 at {url}: {exc}") from exc

            if resp.status_code >= 400:
                self._last_online = False
                raise PiHoleAPIError(
                    f"Pi-hole v6 auth failed ({resp.status_code}): {resp.text[:200]}"
                )

            data = resp.json() if resp.content else {}
            session_obj = data.get("session") or {}
            sid = session_obj.get("sid") or data.get("sid")

            # Note: If Pi-hole has no password configured, valid=True and sid may be None
            if session_obj.get("valid") is False:
                self._last_online = False
                raise PiHoleAPIError("Pi-hole v6 rejected credentials (session.valid=false)")

            self._sid = sid
            self._last_online = True
            logger.info("Authenticated with Pi-hole v6 at %s", self.base_url)
            return self._sid

    def _refresh_session(self, failed_sid: Optional[str]) -> Optional[str]:
        """Re-authenticate only if another thread hasn't already refreshed the session."""
        with self._auth_lock:
            if self._sid != failed_sid and self._sid is not None:
                return self._sid
            self._sid = None
        return self.authenticate()

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Dict[str, Any]] = None,
        retry_on_401: bool = True,
    ) -> requests.Response:
        if self.dry_run:
            raise PiHoleAPIError("_request should not be called directly in dry_run mode")

        if self._sid is None and self.password:
            self.authenticate()

        used_sid = self._sid
        url = f"{self.base_url}{path}"
        headers: Dict[str, str] = {"Accept": "application/json"}
        if used_sid:
            headers["X-FTL-SID"] = used_sid

        try:
            resp = self._http.request(
                method=method.upper(),
                url=url,
                headers=headers,
                params=params,
                json=json_body,
                timeout=self.timeout,
                verify=self.verify_ssl,
            )
        except requests.RequestException as exc:
            self._last_online = False
            raise PiHoleAPIError(f"Pi-hole v6 {method} {path} failed: {exc}") from exc

        if resp.status_code == 401 and retry_on_401:
            logger.warning("Pi-hole v6 session expired (401 on %s); re-authenticating...", path)
            self._refresh_session(used_sid)
            return self._request(
                method,
                path,
                params=params,
                json_body=json_body,
                retry_on_401=False,
            )

        self._last_online = True
        return resp

    def logout(self) -> None:
        """Close the active Pi-hole v6 session cleanly."""
        if self.dry_run or not self._sid:
            return
        try:
            self._request("DELETE", "/api/auth", retry_on_401=False)
        except PiHoleAPIError:
            pass
        finally:
            self._sid = None

    # ------------------------------------------------------------------
    # Health & Query Log Pulling (replaces pi_forwarder.py)
    # ------------------------------------------------------------------
    def get_status(self, probe: bool = False) -> str:
        """Return 'dry_run', 'online', or 'offline'."""
        if self.dry_run:
            return "dry_run"
        if not probe and self._last_online is not None:
            return "online" if self._last_online else "offline"
        try:
            resp = self._request("GET", "/api/info/ftl")
            if resp.status_code < 400:
                self._last_online = True
                return "online"
            self._last_online = False
            return "offline"
        except PiHoleAPIError:
            self._last_online = False
            return "offline"

    def fetch_queries(
        self,
        *,
        from_epoch: Optional[int] = None,
        until_epoch: Optional[int] = None,
        length: int = 100,
    ) -> List[Dict[str, Any]]:
        """Fetch recent DNS queries from Pi-hole v6 GET /api/queries and normalize fields."""
        if self.dry_run:
            return []

        params: Dict[str, Any] = {"length": max(1, min(int(length), 1000))}
        if from_epoch is not None:
            params["from"] = int(from_epoch)
        if until_epoch is not None:
            params["until"] = int(until_epoch)

        resp = self._request("GET", "/api/queries", params=params)
        if resp.status_code >= 400:
            raise PiHoleAPIError(
                f"GET /api/queries failed ({resp.status_code}): {resp.text[:200]}"
            )

        payload = resp.json() if resp.content else {}
        raw_queries = payload.get("queries") or []
        normalized: List[Dict[str, Any]] = []
        for item in raw_queries:
            entry = self.normalize_pihole_query(item)
            if entry is not None:
                normalized.append(entry)

        # Process oldest -> newest so sliding window & chronological order stay accurate
        normalized.sort(key=lambda row: (row.get("_epoch") or 0.0, row.get("_query_id") or 0))
        return normalized

    @staticmethod
    def normalize_pihole_query(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Normalize a single Pi-hole v6 /api/queries object into Backend's standard format."""
        domain = str(raw.get("domain") or "").strip().lower().rstrip(".")
        if not domain:
            return None

        # Pi-hole v6 returns client as {"ip": "...", "name": "..."} or string
        client_obj = raw.get("client")
        if isinstance(client_obj, dict):
            client_ip = str(client_obj.get("ip") or client_obj.get("name") or "unknown").strip()
        else:
            client_ip = str(client_obj or raw.get("client_ip") or "unknown").strip()

        raw_time = raw.get("time")
        if raw_time is None:
            raw_time = raw.get("timestamp")
        try:
            epoch = float(raw_time) if raw_time is not None else datetime.now().timestamp()
        except (TypeError, ValueError):
            epoch = datetime.now().timestamp()

        timestamp_iso = datetime.fromtimestamp(epoch).isoformat(timespec="seconds")
        query_type = str(raw.get("type") or raw.get("query_type") or "A").strip().upper()
        pihole_status = raw.get("status", "UNKNOWN")

        return {
            "_query_id": raw.get("id"),
            "_epoch": epoch,
            "timestamp": timestamp_iso,
            "client_ip": client_ip,
            "domain": domain,
            "query_type": query_type,
            "pihole_status": pihole_status,
        }

    # ------------------------------------------------------------------
    # Sinkhole Domain (DGA Mitigation)
    # ------------------------------------------------------------------
    def sinkhole_domain(
        self,
        domain: str,
        *,
        comment: str = "Blocked by AI DGA",
        groups: Optional[List[int]] = None,
    ) -> Dict[str, Any]:
        """Add an exact domain to Pi-hole v6 denylist (POST /api/domains/deny/exact)."""
        clean_domain = domain.strip().lower().rstrip(".")
        target_groups = groups if groups is not None else [0]

        if self.dry_run:
            self._dry_blocked_domains.add(clean_domain)
            logger.info("[DRY-RUN] Pi-hole v6 sinkhole domain: %s (%s)", clean_domain, comment)
            return {"success": True, "dry_run": True, "domain": clean_domain}

        body = {
            "domain": clean_domain,
            "comment": comment,
            "groups": target_groups,
            "enabled": True,
        }
        resp = self._request("POST", "/api/domains/deny/exact", json_body=body)
        if resp.status_code in (200, 201):
            logger.info("Pi-hole v6 sinkholed domain: %s", clean_domain)
            return {"success": True, "dry_run": False, "domain": clean_domain}

        # Treat duplicate-already-exists as idempotent success
        if resp.status_code in (400, 409) and "already" in resp.text.lower():
            logger.info("Domain %s is already on Pi-hole v6 denylist", clean_domain)
            return {"success": True, "dry_run": False, "domain": clean_domain, "already_exists": True}

        logger.error("Failed to sinkhole %s (%s): %s", clean_domain, resp.status_code, resp.text[:200])
        return {
            "success": False,
            "dry_run": False,
            "domain": clean_domain,
            "status_code": resp.status_code,
            "error": resp.text[:200],
        }

    def unblock_domain(self, domain: str) -> Dict[str, Any]:
        """Remove an exact domain from Pi-hole v6 denylist (DELETE /api/domains/deny/exact/<domain>)."""
        clean_domain = domain.strip().lower().rstrip(".")

        if self.dry_run:
            self._dry_blocked_domains.discard(clean_domain)
            logger.info("[DRY-RUN] Pi-hole v6 unblock domain: %s", clean_domain)
            return {"success": True, "dry_run": True, "domain": clean_domain}

        encoded = quote(clean_domain, safe="")
        resp = self._request("DELETE", f"/api/domains/deny/exact/{encoded}")
        if resp.status_code in (200, 204, 404):
            logger.info("Pi-hole v6 unblocked domain: %s (status=%s)", clean_domain, resp.status_code)
            return {"success": True, "dry_run": False, "domain": clean_domain}

        logger.error("Failed to unblock %s (%s): %s", clean_domain, resp.status_code, resp.text[:200])
        return {
            "success": False,
            "dry_run": False,
            "domain": clean_domain,
            "status_code": resp.status_code,
            "error": resp.text[:200],
        }

    # ------------------------------------------------------------------
    # Quarantine Client (DNS Tunneling Mitigation)
    # ------------------------------------------------------------------
    def ensure_quarantine_group(self) -> int:
        """Find or create the 'Quarantine' group with a catch-all '.*' regex deny rule."""
        if self.dry_run:
            return 99

        if self._quarantine_group_id is not None:
            return self._quarantine_group_id

        # 1. Check existing groups
        resp = self._request("GET", "/api/groups")
        if resp.status_code >= 400:
            raise PiHoleAPIError(f"GET /api/groups failed ({resp.status_code}): {resp.text[:200]}")

        groups = (resp.json() or {}).get("groups") or []
        for grp in groups:
            if str(grp.get("name", "")).strip().lower() == self.quarantine_group_name.lower():
                self._quarantine_group_id = int(grp["id"])
                return self._quarantine_group_id

        # 2. Create Quarantine group if missing
        create_resp = self._request(
            "POST",
            "/api/groups",
            json_body={
                "name": self.quarantine_group_name,
                "comment": "Auto-created by AI DNS Security Backend for quarantined clients",
                "enabled": True,
            },
        )
        if create_resp.status_code not in (200, 201):
            raise PiHoleAPIError(
                f"Failed to create Quarantine group ({create_resp.status_code}): {create_resp.text[:200]}"
            )

        created_data = create_resp.json() or {}
        created_groups = created_data.get("groups") or []
        if created_groups and "id" in created_groups[0]:
            group_id = int(created_groups[0]["id"])
        elif "id" in created_data:
            group_id = int(created_data["id"])
        else:
            # Re-query groups to resolve ID reliably
            refetch = self._request("GET", "/api/groups").json() or {}
            match = next(
                (
                    g
                    for g in (refetch.get("groups") or [])
                    if str(g.get("name", "")).strip().lower() == self.quarantine_group_name.lower()
                ),
                None,
            )
            if not match:
                raise PiHoleAPIError("Quarantine group created but ID could not be resolved")
            group_id = int(match["id"])

        # 3. Attach catch-all regex deny rule `.*` strictly to the Quarantine group
        regex_resp = self._request(
            "POST",
            "/api/domains/deny/regex",
            json_body={
                "domain": ".*",
                "comment": "Block all DNS queries for quarantined clients",
                "groups": [group_id],
                "enabled": True,
            },
        )
        if regex_resp.status_code not in (200, 201, 409):
            logger.warning(
                "Could not attach '.*' regex deny rule to Quarantine group %s (%s): %s",
                group_id,
                regex_resp.status_code,
                regex_resp.text[:200],
            )

        self._quarantine_group_id = group_id
        logger.info("Provisioned Pi-hole v6 Quarantine group (id=%s)", group_id)
        return group_id

    def quarantine_client(
        self,
        client_ip: str,
        *,
        comment: str = "Quarantined by AI DNS Tunneling",
    ) -> Dict[str, Any]:
        """Assign client_ip exclusively to the Pi-hole v6 Quarantine group."""
        clean_ip = client_ip.strip()

        if self.dry_run:
            self._dry_quarantined_clients.add(clean_ip)
            logger.info("[DRY-RUN] Pi-hole v6 quarantine client: %s (%s)", clean_ip, comment)
            return {"success": True, "dry_run": True, "client_ip": clean_ip}

        try:
            quarantine_gid = self.ensure_quarantine_group()
        except PiHoleAPIError as exc:
            logger.error("Cannot resolve Quarantine group: %s", exc)
            return {"success": False, "dry_run": False, "client_ip": clean_ip, "error": str(exc)}

        # Try updating existing client first; if 404, create a new client entry
        encoded_ip = quote(clean_ip, safe="")
        put_resp = self._request(
            "PUT",
            f"/api/clients/{encoded_ip}",
            json_body={"comment": comment, "groups": [quarantine_gid]},
        )
        if put_resp.status_code in (200, 201):
            logger.info("Pi-hole v6 moved client %s to Quarantine group %s", clean_ip, quarantine_gid)
            return {
                "success": True,
                "dry_run": False,
                "client_ip": clean_ip,
                "group_id": quarantine_gid,
            }

        post_resp = self._request(
            "POST",
            "/api/clients",
            json_body={"client": clean_ip, "comment": comment, "groups": [quarantine_gid]},
        )
        if post_resp.status_code in (200, 201):
            logger.info("Pi-hole v6 created & quarantined client %s in group %s", clean_ip, quarantine_gid)
            return {
                "success": True,
                "dry_run": False,
                "client_ip": clean_ip,
                "group_id": quarantine_gid,
            }

        logger.error(
            "Failed to quarantine client %s (PUT=%s, POST=%s): %s",
            clean_ip,
            put_resp.status_code,
            post_resp.status_code,
            post_resp.text[:200],
        )
        return {
            "success": False,
            "dry_run": False,
            "client_ip": clean_ip,
            "status_code": post_resp.status_code,
            "error": post_resp.text[:200],
        }

    def unquarantine_client(self, client_ip: str) -> Dict[str, Any]:
        """Move client_ip back to Pi-hole Default group [0]."""
        clean_ip = client_ip.strip()

        if self.dry_run:
            self._dry_quarantined_clients.discard(clean_ip)
            logger.info("[DRY-RUN] Pi-hole v6 unquarantine client: %s", clean_ip)
            return {"success": True, "dry_run": True, "client_ip": clean_ip}

        encoded_ip = quote(clean_ip, safe="")
        resp = self._request(
            "PUT",
            f"/api/clients/{encoded_ip}",
            json_body={"comment": "Released from AI Quarantine", "groups": [0]},
        )
        if resp.status_code in (200, 204, 404):
            logger.info("Pi-hole v6 unquarantined client %s (status=%s)", clean_ip, resp.status_code)
            return {"success": True, "dry_run": False, "client_ip": clean_ip}

        logger.error("Failed to unquarantine %s (%s): %s", clean_ip, resp.status_code, resp.text[:200])
        return {
            "success": False,
            "dry_run": False,
            "client_ip": clean_ip,
            "status_code": resp.status_code,
            "error": resp.text[:200],
        }
