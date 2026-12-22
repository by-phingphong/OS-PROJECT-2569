"""Background Pi-hole v6 real-time query poller (replaces pi_forwarder.py).

Polls Pi-hole v6 GET /api/queries every 1-2 seconds directly from the Laptop,
deduplicates queries using FTL's incremental query ID / timestamp, and feeds
each new DNS query into DecisionEngine. Also auto-releases expired quarantines.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Deque, Optional, Set, Tuple

from backend.decision_engine import DecisionEngine
from backend.pihole_controller import PiHoleAPIError, PiHoleV6Controller

logger = logging.getLogger(__name__)


class PiHoleV6Poller:
    """Daemon thread that pulls real-time DNS queries from Pi-hole v6 REST API."""

    def __init__(
        self,
        *,
        pihole: PiHoleV6Controller,
        decision_engine: DecisionEngine,
        poll_interval: float = 2.0,
        batch_size: int = 100,
        ignore_domains: Tuple[str, ...] = (),
        skip_historical_on_first_poll: bool = False,
    ) -> None:
        self.pihole = pihole
        self.decision_engine = decision_engine
        self.poll_interval = max(0.5, float(poll_interval))
        self.batch_size = max(1, int(batch_size))
        self.ignore_domains = tuple(d.strip().lower().lstrip(".") for d in ignore_domains if d.strip())
        self.skip_historical_on_first_poll = bool(skip_historical_on_first_poll)

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

        # Anchor strictly to Pi-hole's OWN clock/IDs to stay immune to Raspberry Pi clock skew
        self._last_query_id: Optional[int] = None
        self._last_epoch: Optional[float] = None
        self._initialized: bool = False
        self._seen_keys: Set[Tuple[object, ...]] = set()
        self._seen_order: Deque[Tuple[object, ...]] = deque(maxlen=5000)

        self.polls_completed: int = 0
        self.queries_processed: int = 0
        self.last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="pihole-v6-poller",
            daemon=True,
        )
        self._thread.start()
        logger.info("Started Pi-hole v6 poller (interval=%.1fs)", self.poll_interval)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=5.0)
        logger.info("Stopped Pi-hole v6 poller")

    def poll_once(self) -> int:
        """Execute a single poll cycle; returns count of newly processed queries."""
        processed = 0
        try:
            # Release any expired quarantined clients first
            self.decision_engine.release_expired_quarantines()

            if self.pihole.dry_run:
                self.polls_completed += 1
                return 0

            # Only send `from` once anchored to Pi-hole's own clock (avoids RPi3 clock-skew blindness)
            from_epoch = int(max(0, self._last_epoch - 2)) if self._last_epoch is not None else None
            queries = self.pihole.fetch_queries(from_epoch=from_epoch, length=self.batch_size)

            if not self._initialized:
                self._initialized = True
                if self.skip_historical_on_first_poll:
                    for item in queries:
                        self._record_watermark(item)
                    self.polls_completed += 1
                    self.last_error = None
                    return 0

            for item in queries:
                if self._is_ignored(item.get("domain", "")):
                    self._record_watermark(item)
                    continue
                if self._is_duplicate(item):
                    continue

                self.decision_engine.process_log(item)
                processed += 1
                self.queries_processed += 1
                self._record_watermark(item)

            self.polls_completed += 1
            self.last_error = None
        except PiHoleAPIError as exc:
            self.last_error = str(exc)
            logger.warning("Pi-hole v6 poll error: %s", exc)
        except Exception as exc:
            self.last_error = str(exc)
            logger.exception("Unexpected error during Pi-hole v6 poll: %s", exc)

        return processed

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self.poll_interval)

    def _is_ignored(self, domain: str) -> bool:
        clean = domain.strip().lower().rstrip(".")
        for suffix in self.ignore_domains:
            if clean == suffix or clean.endswith(f".{suffix}"):
                return True
        return False

    def _record_watermark(self, item: dict) -> None:
        qid = item.get("_query_id")
        if isinstance(qid, int) and (self._last_query_id is None or qid > self._last_query_id):
            self._last_query_id = qid
        epoch = item.get("_epoch")
        if isinstance(epoch, (int, float)) and (self._last_epoch is None or epoch > self._last_epoch):
            self._last_epoch = float(epoch)

        # Also add key to seen set so skipping historical records prevents re-processing them
        key = self._dedup_key(item)
        if key not in self._seen_keys:
            if len(self._seen_order) == self._seen_order.maxlen:
                oldest = self._seen_order.popleft()
                self._seen_keys.discard(oldest)
            self._seen_order.append(key)
            self._seen_keys.add(key)

    @staticmethod
    def _dedup_key(item: dict) -> Tuple[object, ...]:
        qid = item.get("_query_id")
        if isinstance(qid, int):
            return ("id", qid)
        return (
            "tuple",
            item.get("_epoch"),
            item.get("client_ip"),
            item.get("domain"),
            item.get("query_type"),
        )

    def _is_duplicate(self, item: dict) -> bool:
        qid = item.get("_query_id")
        if isinstance(qid, int) and self._last_query_id is not None and qid <= self._last_query_id:
            return True
        return self._dedup_key(item) in self._seen_keys
