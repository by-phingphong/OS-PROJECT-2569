"""AI model loader supporting seamless Mock <-> Real AI switching + DGA LRU caching."""

from __future__ import annotations

import importlib
import logging
import sys
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

from backend.config import BASE_DIR, Config
from backend.mock_predictor import MockDNSAnalyzer

logger = logging.getLogger(__name__)


class CachedDNSAnalyzer:
    """Thin adapter around DNSAnalyzer/MockDNSAnalyzer with LRU caching for predict_dga.

    Mitigates CNN latency spikes during DNS query bursts (Risk #3 in Technical Spec).
    """

    def __init__(self, inner: Any, *, mode: str, cache_size: int = 1000) -> None:
        self._inner = inner
        self.mode = mode
        self._cached_predict_dga = lru_cache(maxsize=max(1, int(cache_size)))(
            self._predict_dga_uncached
        )

    def _predict_dga_uncached(self, domain: str) -> Dict[str, Any]:
        return self._inner.predict_dga(domain)

    def predict_dga(self, domain: str) -> Dict[str, Any]:
        # Return a shallow copy so callers cannot accidentally mutate cached dicts
        return dict(self._cached_predict_dga(domain))

    def predict_tunneling(self, behavior_features: Dict[str, Any]) -> Dict[str, Any]:
        return self._inner.predict_tunneling(behavior_features)

    def clear_cache(self) -> None:
        self._cached_predict_dga.cache_clear()


def load_analyzer(
    *,
    use_mock: bool | None = None,
    models_dir: Path | str | None = None,
    cache_size: int | None = None,
) -> CachedDNSAnalyzer:
    """Instantiate either MockDNSAnalyzer or Member 2's ai_module.predictor.DNSAnalyzer."""
    use_mock = Config.USE_MOCK_AI if use_mock is None else use_mock
    models_dir = str(models_dir or Config.AI_MODELS_DIR)
    cache_size = Config.DGA_CACHE_SIZE if cache_size is None else cache_size

    if use_mock:
        logger.info("Loading MockDNSAnalyzer (USE_MOCK_AI=True)")
        return CachedDNSAnalyzer(
            MockDNSAnalyzer(model_dir=models_dir),
            mode="mock",
            cache_size=cache_size,
        )

    # Ensure repository root is importable so `ai_module.predictor` resolves cleanly
    repo_root = str(BASE_DIR)
    if repo_root not in sys.path:
        sys.path.insert(0, repo_root)

    try:
        predictor_mod = importlib.import_module("ai_module.predictor")
        analyzer_cls = getattr(predictor_mod, "DNSAnalyzer")
        instance = analyzer_cls(model_dir=models_dir)
        logger.info("Loaded real ai_module.predictor.DNSAnalyzer from %s", models_dir)
        return CachedDNSAnalyzer(instance, mode="real", cache_size=cache_size)
    except Exception as exc:
        logger.error(
            "Failed to load real ai_module.predictor.DNSAnalyzer (%s). "
            "Verify ai_module/ is installed or set USE_MOCK_AI=True.",
            exc,
        )
        raise
