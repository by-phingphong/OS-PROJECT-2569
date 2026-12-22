"""Telegram Bot alert notifier with per-target cooldown to prevent rate-limiting."""

from __future__ import annotations

import logging
import threading
import time
from typing import Dict, Optional

import requests

logger = logging.getLogger(__name__)


class TelegramNotifier:
    """Sends real-time security alerts to Telegram with a configurable cooldown window."""

    def __init__(
        self,
        *,
        bot_token: str = "",
        chat_id: str = "",
        enabled: bool = True,
        cooldown_seconds: int = 60,
        timeout: float = 5.0,
        session: Optional[requests.Session] = None,
    ) -> None:
        self.bot_token = bot_token.strip()
        self.chat_id = chat_id.strip()
        self.enabled = bool(enabled)
        self.cooldown_seconds = max(0, int(cooldown_seconds))
        self.timeout = float(timeout)
        self._http = session or requests.Session()
        self._lock = threading.Lock()
        self._last_sent: Dict[str, float] = {}

    @property
    def is_configured(self) -> bool:
        return bool(self.enabled and self.bot_token and self.chat_id)

    def _in_cooldown(self, cooldown_keys: tuple[str, ...], now: float) -> bool:
        if self.cooldown_seconds <= 0:
            return False
        with self._lock:
            for key in cooldown_keys:
                prev = self._last_sent.get(key)
                if prev is not None and (now - prev) < self.cooldown_seconds:
                    return True
            return False

    def _mark_sent(self, cooldown_keys: tuple[str, ...], now: float) -> None:
        with self._lock:
            for key in cooldown_keys:
                self._last_sent[key] = now

    def send_alert(
        self,
        *,
        cooldown_key: str | tuple[str, ...] | list[str],
        message: str,
        now: Optional[float] = None,
    ) -> bool:
        """Send an alert if configured and none of cooldown_key(s) are inside cooldown."""
        current = now if now is not None else time.time()
        if isinstance(cooldown_key, str):
            keys = (cooldown_key,)
        else:
            keys = tuple(k for k in cooldown_key if k)

        if self._in_cooldown(keys, current):
            logger.debug("Skipping Telegram alert for %s (within %ss cooldown)", keys, self.cooldown_seconds)
            return False

        if not self.is_configured:
            logger.info("[Telegram not configured] Alert suppressed: %s", message.replace("\n", " | "))
            return False

        url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
        try:
            resp = self._http.post(
                url,
                json={
                    "chat_id": self.chat_id,
                    "text": message,
                    "disable_web_page_preview": True,
                },
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                self._mark_sent(keys, current)
                logger.info("Sent Telegram alert for %s", keys)
                return True
            logger.warning("Telegram API returned %s: %s", resp.status_code, resp.text[:200])
            return False
        except requests.RequestException as exc:
            logger.warning("Telegram alert delivery failed: %s", exc)
            return False
