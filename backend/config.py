"""Centralized configuration for the DNS Security Backend (Pi-hole v6)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Tuple

from dotenv import load_dotenv

# Resolve project root (<repo_root>/backend/config.py -> <repo_root>)
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_list(name: str, default: Tuple[str, ...]) -> Tuple[str, ...]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


class Config:
    """Application settings loaded from environment variables with safe defaults."""

    # Server
    HOST: str = os.getenv("BACKEND_HOST", "0.0.0.0")
    PORT: int = _env_int("BACKEND_PORT", 5000)
    DEBUG: bool = _env_bool("BACKEND_DEBUG", False)

    # Paths
    DATA_DIR: Path = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data")))
    DB_PATH: Path = Path(os.getenv("DB_PATH", str(DATA_DIR / "dns_security.db")))
    AI_MODULE_DIR: Path = Path(os.getenv("AI_MODULE_DIR", str(BASE_DIR / "ai_module")))
    AI_MODELS_DIR: Path = Path(os.getenv("AI_MODELS_DIR", str(AI_MODULE_DIR / "models")))
    METRICS_PATH: Path = Path(os.getenv("METRICS_PATH", str(AI_MODULE_DIR / "metrics.json")))
    MOCK_METRICS_PATH: Path = Path(
        os.getenv("MOCK_METRICS_PATH", str(BASE_DIR / "backend" / "mock_metrics.json"))
    )

    # AI Mode (Switch to False once Member 2 delivers ai_module/)
    USE_MOCK_AI: bool = _env_bool("USE_MOCK_AI", True)
    DGA_CACHE_SIZE: int = _env_int("DGA_CACHE_SIZE", 1000)

    # Risk thresholds (aligned with Member 2 metrics.json recommended_thresholds)
    ALERT_THRESHOLD: float = _env_float("ALERT_THRESHOLD", 0.50)
    BLOCK_THRESHOLD: float = _env_float("BLOCK_THRESHOLD", 0.80)

    # Sliding window for DNS Tunneling behavioral features
    WINDOW_SECONDS: int = _env_int("WINDOW_SECONDS", 60)

    # Alerting & Quarantine
    ALERT_COOLDOWN_SECONDS: int = _env_int("ALERT_COOLDOWN_SECONDS", 60)
    QUARANTINE_DURATION_MINUTES: int = _env_int("QUARANTINE_DURATION_MINUTES", 15)

    # Pi-hole v6 REST API settings
    PIHOLE_BASE_URL: str = os.getenv("PIHOLE_BASE_URL", "http://192.168.1.10").rstrip("/")
    PIHOLE_PASSWORD: str = os.getenv("PIHOLE_PASSWORD", "")
    PIHOLE_TIMEOUT: float = _env_float("PIHOLE_TIMEOUT", 5.0)
    PIHOLE_VERIFY_SSL: bool = _env_bool("PIHOLE_VERIFY_SSL", False)
    PIHOLE_DRY_RUN: bool = _env_bool("PIHOLE_DRY_RUN", True)
    PIHOLE_QUARANTINE_GROUP_NAME: str = os.getenv("PIHOLE_QUARANTINE_GROUP_NAME", "Quarantine")

    # Background Pi-hole v6 /api/queries polling (replaces pi_forwarder.py)
    PIHOLE_POLL_ENABLED: bool = _env_bool("PIHOLE_POLL_ENABLED", False)
    PIHOLE_POLL_INTERVAL: float = _env_float("PIHOLE_POLL_INTERVAL", 2.0)
    PIHOLE_POLL_BATCH_SIZE: int = _env_int("PIHOLE_POLL_BATCH_SIZE", 100)
    PIHOLE_SKIP_HISTORICAL_ON_START: bool = _env_bool("PIHOLE_SKIP_HISTORICAL_ON_START", True)

    # Telegram Bot Alerting
    TELEGRAM_BOT_TOKEN: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    TELEGRAM_CHAT_ID: str = os.getenv("TELEGRAM_CHAT_ID", "")
    TELEGRAM_ENABLED: bool = _env_bool("TELEGRAM_ENABLED", True)

    # Whitelist (checked BEFORE AI blocking to prevent false positives on core/CDN domains)
    DEFAULT_WHITELIST: Tuple[str, ...] = (
        "google.com",
        "googleapis.com",
        "gstatic.com",
        "googleusercontent.com",
        "googlevideo.com",
        "youtube.com",
        "ytimg.com",
        "microsoft.com",
        "windows.com",
        "windowsupdate.com",
        "msftconnecttest.com",
        "live.com",
        "office.com",
        "apple.com",
        "icloud.com",
        "mzstatic.com",
        "github.com",
        "githubusercontent.com",
        "cloudflare.com",
        "cloudflare-dns.com",
        "ubuntu.com",
        "debian.org",
        "raspberrypi.org",
        "raspberrypi.com",
        "pi-hole.net",
        "localhost",
        "pi.hole",
        "local",
        "lan",
        "arpa",
    )
    WHITELIST_DOMAINS: Tuple[str, ...] = _env_list("WHITELIST_DOMAINS", DEFAULT_WHITELIST)

    # Ignore internal/reverse DNS noise when polling Pi-hole
    IGNORE_DOMAINS: Tuple[str, ...] = _env_list(
        "IGNORE_DOMAINS",
        ("in-addr.arpa", "ip6.arpa"),
    )
