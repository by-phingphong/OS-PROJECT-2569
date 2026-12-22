"""Optional Raspberry Pi 3 Log Forwarder (Push Mode Fallback for Pi-hole v6).

NOTE:
  With Pi-hole v6, the recommended primary architecture is PULL mode where the
  Laptop Backend polls Pi-hole v6 `GET /api/queries` directly (see
  `backend/pihole_poller.py`), so Member 1 does NOT need to run any script on
  Raspberry Pi 3.

  This lightweight stdlib-only script is provided purely as an optional push-mode
  fallback (zero third-party dependencies on Pi 3). It polls Pi-hole v6's local
  REST API (`http://127.0.0.1/api/queries`) and forwards batches to the Laptop's
  `POST /api/ingest`.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime
from typing import Any, Dict, List, Optional

PI_ID = os.getenv("PI_ID", "rpi3-gateway-01")
PIHOLE_LOCAL_URL = os.getenv("PIHOLE_LOCAL_URL", "http://127.0.0.1").rstrip("/")
PIHOLE_PASSWORD = os.getenv("PIHOLE_PASSWORD", "")
BACKEND_INGEST_URL = os.getenv("BACKEND_INGEST_URL", "http://192.168.1.100:5000/api/ingest")
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "2.0"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "3.0"))


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def authenticate_pihole() -> Optional[str]:
    if not PIHOLE_PASSWORD:
        return None
    data = _http_json(
        f"{PIHOLE_LOCAL_URL}/api/auth",
        method="POST",
        payload={"password": PIHOLE_PASSWORD},
    )
    session = data.get("session") or {}
    return session.get("sid") or data.get("sid")


def normalize_queries(raw_queries: List[Dict[str, Any]], last_id: int) -> tuple[List[Dict[str, Any]], int]:
    sortable: List[tuple[float, int, Dict[str, Any]]] = []
    max_id = last_id

    for item in raw_queries:
        qid = item.get("id")
        if isinstance(qid, int) and qid <= last_id:
            continue

        domain = str(item.get("domain") or "").strip().lower().rstrip(".")
        if not domain:
            continue

        client_obj = item.get("client")
        client_ip = (
            str(client_obj.get("ip") or "unknown")
            if isinstance(client_obj, dict)
            else str(client_obj or "unknown")
        )
        raw_time = item.get("time") or item.get("timestamp") or time.time()
        epoch = float(raw_time)
        ts_iso = datetime.fromtimestamp(epoch).isoformat(timespec="seconds")

        entry = {
            "timestamp": ts_iso,
            "client_ip": client_ip,
            "domain": domain,
            "query_type": str(item.get("type") or "A").upper(),
            "pihole_status": item.get("status", "UNKNOWN"),
        }
        sortable.append((epoch, int(qid) if isinstance(qid, int) else 0, entry))
        if isinstance(qid, int) and qid > max_id:
            max_id = qid

    sortable.sort(key=lambda x: (x[0], x[1]))
    return [entry for _, _, entry in sortable], max_id


def main() -> None:
    sid: Optional[str] = None
    last_id = 0
    skip_historical = os.getenv("SKIP_HISTORICAL", "true").strip().lower() in {"1", "true", "yes"}
    initialized = False
    print(f"[pi_forwarder] Starting push fallback: {PIHOLE_LOCAL_URL} -> {BACKEND_INGEST_URL}")

    while True:
        try:
            if sid is None and PIHOLE_PASSWORD:
                sid = authenticate_pihole()

            headers = {"X-FTL-SID": sid} if sid else {}
            resp = _http_json(f"{PIHOLE_LOCAL_URL}/api/queries?length=100", headers=headers)
            batch, new_last_id = normalize_queries(resp.get("queries") or [], last_id)

            if not initialized:
                initialized = True
                if skip_historical:
                    last_id = new_last_id
                    print(f"[pi_forwarder] Anchored to current last_id={last_id} (skipped historical queries)")
                    time.sleep(POLL_INTERVAL)
                    continue

            if batch:
                _http_json(
                    BACKEND_INGEST_URL,
                    method="POST",
                    payload={"pi_id": PI_ID, "logs": batch},
                )
                last_id = new_last_id
                print(f"[pi_forwarder] Forwarded {len(batch)} queries (last_id={last_id})")

        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                print("[pi_forwarder] Pi-hole v6 session expired (401), re-authenticating...")
                sid = None
            else:
                print(f"[pi_forwarder] HTTP error {exc.code}: {exc.reason}")
        except Exception as exc:
            print(f"[pi_forwarder] Transient error: {exc}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
