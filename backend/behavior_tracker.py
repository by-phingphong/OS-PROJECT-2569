"""Sliding-window behavioral feature extractor for DNS Tunneling detection.

Maintains a per-client_ip 60-second deque in memory and computes the exact
8 behavioral features agreed upon with Member 2 (AI/ML):
  - query_count
  - unique_domains
  - max_subdomains_per_root
  - avg_domain_len
  - max_domain_len
  - avg_entropy
  - txt_null_ratio
  - query_rate_per_sec
"""

from __future__ import annotations

import math
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Deque, Dict, Set, Tuple

# Common multi-part public suffixes so root-domain grouping stays accurate without extra deps
MULTI_PART_TLDS = {
    "co.th",
    "ac.th",
    "or.th",
    "go.th",
    "in.th",
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "co.jp",
    "com.sg",
    "com.cn",
    "com.br",
}

TUNNEL_RECORD_TYPES = {"TXT", "NULL", "CNAME"}


def normalize_domain(domain: str) -> str:
    """Normalize a DNS query name according to the Member 2 <-> Member 3 contract."""
    if not domain:
        return ""
    return domain.strip().lower().rstrip(".")


def extract_root_and_subdomain(domain: str) -> Tuple[str, str]:
    """Split a normalized FQDN into (root_domain, subdomain_part).

    Examples:
        'a8f3k2.evil-tunnel.xyz' -> ('evil-tunnel.xyz', 'a8f3k2')
        'mail.google.co.th'      -> ('google.co.th', 'mail')
        'example.com'            -> ('example.com', '')
    """
    clean = normalize_domain(domain)
    if not clean:
        return "", ""

    labels = [part for part in clean.split(".") if part]
    if len(labels) <= 2:
        return clean, ""

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        root = ".".join(labels[-3:])
        sub = ".".join(labels[:-3])
        return root, sub

    root = ".".join(labels[-2:])
    sub = ".".join(labels[:-2])
    return root, sub


def strip_tld(domain: str) -> str:
    """Return the domain string without its TLD for Shannon entropy calculation."""
    clean = normalize_domain(domain)
    if not clean:
        return ""

    labels = [part for part in clean.split(".") if part]
    if len(labels) <= 1:
        return clean

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS and len(labels) >= 3:
        return ".".join(labels[:-2])

    return ".".join(labels[:-1])


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy (bits/char) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def domain_entropy(domain: str) -> float:
    """Calculate Shannon entropy of a domain excluding its TLD (matches Member 2 spec)."""
    core = strip_tld(domain)
    return shannon_entropy(core)


def parse_timestamp_epoch(timestamp: str | int | float | None) -> float:
    """Convert ISO-8601 string or epoch timestamp to float seconds."""
    if timestamp is None:
        return time.time()
    if isinstance(timestamp, (int, float)):
        return float(timestamp)
    text = str(timestamp).strip()
    if not text:
        return time.time()
    try:
        return float(text)
    except ValueError:
        pass
    try:
        # Handle trailing 'Z'
        normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
        return datetime.fromisoformat(normalized).timestamp()
    except ValueError:
        return time.time()


def normalize_timestamp_iso(timestamp: str | int | float | None) -> str:
    """Normalize any timestamp input (ISO, UTC Z, space-separated, epoch) to local ISO-8601."""
    epoch = parse_timestamp_epoch(timestamp)
    return datetime.fromtimestamp(epoch).isoformat(timespec="seconds")


@dataclass(frozen=True)
class _WindowEntry:
    epoch: float
    domain: str
    root_domain: str
    subdomain: str
    query_type: str
    domain_len: int
    entropy: float


class BehaviorTracker:
    """Thread-safe 60-second sliding window tracker per client_ip."""

    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = max(1, int(window_seconds))
        self._windows: Dict[str, Deque[_WindowEntry]] = defaultdict(deque)
        self._lock = threading.Lock()

    def record_and_extract(
        self,
        *,
        client_ip: str,
        domain: str,
        query_type: str = "A",
        timestamp: str | int | float | None = None,
    ) -> Dict[str, int | float]:
        """Add a query to client_ip's window, evict stale entries, and return 8 features."""
        clean_ip = (client_ip or "unknown").strip()
        clean_domain = normalize_domain(domain)
        clean_type = (query_type or "A").strip().upper()
        epoch = parse_timestamp_epoch(timestamp)

        root_domain, subdomain = extract_root_and_subdomain(clean_domain)
        ent = domain_entropy(clean_domain)

        entry = _WindowEntry(
            epoch=epoch,
            domain=clean_domain,
            root_domain=root_domain,
            subdomain=subdomain,
            query_type=clean_type,
            domain_len=len(clean_domain),
            entropy=ent,
        )

        with self._lock:
            window = self._windows[clean_ip]
            window.append(entry)
            self._evict_expired(window, reference_epoch=epoch)
            return self._compute_features(window)

    def get_features(self, client_ip: str, reference_epoch: float | None = None) -> Dict[str, int | float]:
        """Compute current 8 features for client_ip without recording a new query."""
        clean_ip = (client_ip or "unknown").strip()
        now_epoch = reference_epoch if reference_epoch is not None else time.time()
        with self._lock:
            window = self._windows.get(clean_ip)
            if not window:
                return self._empty_features()
            self._evict_expired(window, reference_epoch=now_epoch)
            if not window:
                return self._empty_features()
            return self._compute_features(window)

    def reset(self, client_ip: str | None = None) -> None:
        """Clear window state for one IP or all IPs."""
        with self._lock:
            if client_ip is None:
                self._windows.clear()
            else:
                self._windows.pop(client_ip.strip(), None)

    def _evict_expired(self, window: Deque[_WindowEntry], reference_epoch: float) -> None:
        cutoff = reference_epoch - self.window_seconds
        while window and window[0].epoch < cutoff:
            window.popleft()

    def _compute_features(self, window: Deque[_WindowEntry]) -> Dict[str, int | float]:
        query_count = len(window)
        if query_count == 0:
            return self._empty_features()

        unique_domains: Set[str] = set()
        subdomains_per_root: Dict[str, Set[str]] = defaultdict(set)
        total_len = 0
        max_len = 0
        total_entropy = 0.0
        txt_null_count = 0

        for item in window:
            unique_domains.add(item.domain)
            if item.subdomain:
                subdomains_per_root[item.root_domain].add(item.subdomain)
            total_len += item.domain_len
            if item.domain_len > max_len:
                max_len = item.domain_len
            total_entropy += item.entropy
            if item.query_type in TUNNEL_RECORD_TYPES:
                txt_null_count += 1

        max_subdomains_per_root = (
            max((len(subs) for subs in subdomains_per_root.values()), default=0)
        )

        return {
            "query_count": int(query_count),
            "unique_domains": int(len(unique_domains)),
            "max_subdomains_per_root": int(max_subdomains_per_root),
            "avg_domain_len": round(total_len / query_count, 2),
            "max_domain_len": int(max_len),
            "avg_entropy": round(total_entropy / query_count, 4),
            "txt_null_ratio": round(txt_null_count / query_count, 4),
            "query_rate_per_sec": round(query_count / float(self.window_seconds), 4),
        }

    @staticmethod
    def _empty_features() -> Dict[str, int | float]:
        return {
            "query_count": 0,
            "unique_domains": 0,
            "max_subdomains_per_root": 0,
            "avg_domain_len": 0.0,
            "max_domain_len": 0,
            "avg_entropy": 0.0,
            "txt_null_ratio": 0.0,
            "query_rate_per_sec": 0.0,
        }
