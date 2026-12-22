"""Traffic & Attack Simulator for testing the DNS Security Backend (Phase 1-3).

Usage:
    python scripts/simulate_traffic.py --url http://127.0.0.1:5000 --scenario all
    python scripts/simulate_traffic.py --scenario dga
    python scripts/simulate_traffic.py --scenario tunneling
"""

from __future__ import annotations

import argparse
import base64
import os
import random
import string
import time
from datetime import datetime
from typing import Any, Dict, List

import requests

NORMAL_DOMAINS = [
    "google.com",
    "www.youtube.com",
    "github.com",
    "stackoverflow.com",
    "wikipedia.org",
    "cmu.ac.th",
    "cdn.jsdelivr.net",
    "api.openai.com",
]

DGA_DOMAINS = [
    "x9a2k8m1z7q4p3v.xyz",
    "kq8w7r2m9x4b1z6n.top",
    "testdga-9481xk2p.biz",
    "z7v4c9m2x8k1q5w3.info",
]


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _send_batch(base_url: str, logs: List[Dict[str, Any]], pi_id: str = "sim-gateway-01") -> Dict[str, Any]:
    resp = requests.post(
        f"{base_url.rstrip('/')}/api/ingest",
        json={"pi_id": pi_id, "logs": logs},
        timeout=5.0,
    )
    resp.raise_for_status()
    return resp.json()


def simulate_normal(base_url: str, client_ip: str = "192.168.1.20") -> None:
    print(f"\n=== [1] Normal Traffic (client={client_ip}) ===")
    logs = [
        {
            "timestamp": _now_iso(),
            "client_ip": client_ip,
            "domain": dom,
            "query_type": "A",
            "pihole_status": "FORWARDED",
        }
        for dom in NORMAL_DOMAINS
    ]
    data = _send_batch(base_url, logs)
    for res in data["results"]:
        print(
            f"  {res['domain']:<28} -> {res['attack_type']:<9} "
            f"risk={res['risk_score']:.2f} action={res['action_taken']}"
        )


def simulate_dga(base_url: str, client_ip: str = "192.168.1.50") -> None:
    print(f"\n=== [2] DGA Malware Attack (client={client_ip}) ===")
    logs = [
        {
            "timestamp": _now_iso(),
            "client_ip": client_ip,
            "domain": dom,
            "query_type": "A",
            "pihole_status": "FORWARDED",
        }
        for dom in DGA_DOMAINS
    ]
    data = _send_batch(base_url, logs)
    for res in data["results"]:
        print(
            f"  {res['domain']:<28} -> {res['attack_type']:<9} "
            f"risk={res['risk_score']:.2f} action={res['action_taken']}"
        )


def simulate_tunneling(base_url: str, client_ip: str = "192.168.1.99", count: int = 25) -> None:
    print(f"\n=== [3] DNS Tunneling Burst (client={client_ip}, queries={count}) ===")
    logs: List[Dict[str, Any]] = []
    for i in range(count):
        raw_chunk = f"exfil-secret-payload-{i}-".encode("utf-8") + os.urandom(16)
        encoded = base64.b32encode(raw_chunk).decode("ascii").rstrip("=").lower()
        sub = f"{encoded[:36]}.{''.join(random.choices(string.ascii_lowercase + string.digits, k=8))}"
        domain = f"{sub}.evil-tunnel.xyz"
        logs.append(
            {
                "timestamp": _now_iso(),
                "client_ip": client_ip,
                "domain": domain,
                "query_type": "TXT" if i % 4 != 0 else "A",
                "pihole_status": "FORWARDED",
            }
        )

    data = _send_batch(base_url, logs)
    for idx, res in enumerate(data["results"], start=1):
        if idx in (1, 5, 10, 15, count) or res["action_taken"] in ("QUARANTINE", "SINKHOLE+QUARANTINE"):
            print(
                f"  [#{idx:02d}] {res['domain'][:38]:<38} -> {res['attack_type']:<9} "
                f"tunnel={res['tunnel_score']:.2f} risk={res['risk_score']:.2f} action={res['action_taken']}"
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="Simulate DNS traffic against the Backend API")
    parser.add_argument("--url", default="http://127.0.0.1:5000", help="Backend base URL")
    parser.add_argument(
        "--scenario",
        choices=["all", "normal", "dga", "tunneling"],
        default="all",
        help="Traffic scenario to simulate",
    )
    args = parser.parse_args()

    if args.scenario in ("all", "normal"):
        simulate_normal(args.url)
        time.sleep(0.2)
    if args.scenario in ("all", "dga"):
        simulate_dga(args.url)
        time.sleep(0.2)
    if args.scenario in ("all", "tunneling"):
        simulate_tunneling(args.url)

    stats = requests.get(f"{args.url.rstrip('/')}/api/stats", timeout=5.0).json()
    print("\n=== Backend Summary (/api/stats) ===")
    for k, v in stats.items():
        print(f"  {k}: {v}")


if __name__ == "__main__":
    main()
