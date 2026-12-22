"""Mock AI predictor matching Member 2's DNSAnalyzer contract 100%.

Used while Member 2 is training/packaging ai_module/ (USE_MOCK_AI=True).
Once ai_module/ is delivered, flip USE_MOCK_AI=False in .env / config.py
without changing any downstream Backend code.
"""

from __future__ import annotations

from typing import Any, Dict

from backend.behavior_tracker import domain_entropy, normalize_domain, strip_tld

VOWELS = set("aeiou")
CONSONANTS = set("bcdfghjklmnpqrstvwxyz")


def _max_consecutive_consonants(text: str) -> int:
    best = 0
    current = 0
    for ch in text:
        if ch in CONSONANTS:
            current += 1
            if current > best:
                best = current
        else:
            current = 0
    return best


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


class MockDNSAnalyzer:
    """Heuristic drop-in replacement for ai_module.predictor.DNSAnalyzer."""

    def __init__(self, model_dir: str = "ai_module/models") -> None:
        self.model_dir = model_dir

    def predict_dga(self, domain: str) -> Dict[str, Any]:
        """Predict whether a single normalized domain is DGA-generated."""
        clean = normalize_domain(domain)
        if not clean:
            return {
                "is_malicious": False,
                "attack_type": "NORMAL",
                "risk_score": 0.0,
                "entropy": 0.0,
                "model_details": {"rf_score": 0.0, "cnn_score": 0.0},
            }

        core = strip_tld(clean)
        labels = [p for p in core.split(".") if p]
        primary_label = max(labels, key=len) if labels else core

        ent = domain_entropy(clean)
        alpha_chars = [c for c in primary_label if c.isalpha()]
        digit_chars = [c for c in primary_label if c.isdigit()]
        digit_ratio = len(digit_chars) / max(1, len(primary_label))
        vowel_ratio = sum(1 for c in alpha_chars if c in VOWELS) / max(1, len(alpha_chars))
        max_cons = _max_consecutive_consonants(primary_label)

        # Deterministic demo trigger keywords
        if "testdga" in clean or "dga-malware" in clean:
            rf_score = 0.94
            cnn_score = 0.96
        else:
            # Heuristic score simulating RF (statistical features) + CNN (character patterns)
            rf_raw = 0.05
            if ent >= 3.8:
                rf_raw += 0.42
            elif ent >= 3.4:
                rf_raw += 0.22
            if len(primary_label) >= 14:
                rf_raw += 0.18
            elif len(primary_label) >= 10:
                rf_raw += 0.08
            if digit_ratio >= 0.25:
                rf_raw += 0.18
            elif digit_ratio >= 0.12:
                rf_raw += 0.08
            if max_cons >= 5:
                rf_raw += 0.20
            elif max_cons >= 4:
                rf_raw += 0.10
            if len(alpha_chars) >= 6 and vowel_ratio < 0.18:
                rf_raw += 0.15

            # Slight offset for simulated CNN score
            cnn_raw = rf_raw + (0.04 if (ent >= 3.5 and max_cons >= 4) else -0.02)
            rf_score = round(_clamp(rf_raw), 4)
            cnn_score = round(_clamp(cnn_raw), 4)

        risk_score = round((rf_score + cnn_score) / 2.0, 4)
        is_malicious = risk_score >= 0.50

        return {
            "is_malicious": is_malicious,
            "attack_type": "DGA" if is_malicious else "NORMAL",
            "risk_score": risk_score,
            "entropy": round(ent, 4),
            "model_details": {
                "rf_score": rf_score,
                "cnn_score": cnn_score,
            },
        }

    def predict_tunneling(self, behavior_features: Dict[str, Any]) -> Dict[str, Any]:
        """Predict DNS Tunneling from the 60-second behavioral feature dict (8 keys)."""
        if not behavior_features:
            return {
                "is_malicious": False,
                "attack_type": "NORMAL",
                "risk_score": 0.0,
                "model_details": {"rf_score": 0.0, "iforest_score": 0.0},
            }

        query_count = float(behavior_features.get("query_count", 0))
        max_subs = float(behavior_features.get("max_subdomains_per_root", 0))
        avg_len = float(behavior_features.get("avg_domain_len", 0.0))
        max_len = float(behavior_features.get("max_domain_len", 0))
        avg_ent = float(behavior_features.get("avg_entropy", 0.0))
        txt_ratio = float(behavior_features.get("txt_null_ratio", 0.0))
        qps = float(behavior_features.get("query_rate_per_sec", 0.0))

        # RF-like supervised score from tunneling indicators
        rf_raw = 0.04
        if max_subs >= 15:
            rf_raw += 0.35
        elif max_subs >= 6:
            rf_raw += 0.22
        elif max_subs >= 3:
            rf_raw += 0.10

        if avg_len >= 45 or max_len >= 60:
            rf_raw += 0.25
        elif avg_len >= 32 or max_len >= 45:
            rf_raw += 0.12

        if txt_ratio >= 0.40:
            rf_raw += 0.25
        elif txt_ratio >= 0.20:
            rf_raw += 0.12

        if avg_ent >= 3.7:
            rf_raw += 0.15
        elif avg_ent >= 3.3:
            rf_raw += 0.07

        if query_count >= 30 or qps >= 0.5:
            rf_raw += 0.12
        elif query_count >= 12:
            rf_raw += 0.06

        # Isolation Forest-like anomaly score
        iforest_raw = 0.05
        if max_subs >= 10 and avg_len >= 38:
            iforest_raw += 0.42
        elif max_subs >= 5 and avg_len >= 30:
            iforest_raw += 0.25
        if txt_ratio >= 0.35 and query_count >= 8:
            iforest_raw += 0.28
        if avg_ent >= 3.6 and max_len >= 48:
            iforest_raw += 0.20

        rf_score = round(_clamp(rf_raw), 4)
        iforest_score = round(_clamp(iforest_raw), 4)
        risk_score = round((rf_score * 0.6) + (iforest_score * 0.4), 4)
        is_malicious = risk_score >= 0.50

        return {
            "is_malicious": is_malicious,
            "attack_type": "TUNNELING" if is_malicious else "NORMAL",
            "risk_score": risk_score,
            "model_details": {
                "rf_score": rf_score,
                "iforest_score": iforest_score,
            },
        }
