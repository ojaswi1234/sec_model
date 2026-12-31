"""Robust trimmed-quantile adaptive conformal alert gate for Aegis-CTM.

Enforces finite-sample FPR control under up to epsilon upper-tail calibration
contamination using the trimmed-quantile rule (alpha' = alpha * (1 + 2 * eps)),
with scoped severity multipliers and 3-way Blue-Team deferral decisions.
"""

from __future__ import annotations

import bisect
import math
from typing import List, Optional, Tuple

from .schema import Decision


class TrimmedConformalGate:
    """Poisoning-resistant streaming conformal calibration & 3-way decision gate."""

    def __init__(
        self,
        *,
        alpha_low: float = 0.01,
        alpha_high: float = 0.001,
        eps_contamination: float = 0.02,
        max_buffer: int = 10000,
        min_warmup: int = 100,
    ) -> None:
        self.alpha_low = alpha_low
        self.alpha_high = alpha_high
        self.eps = eps_contamination
        self.max_buffer = max_buffer
        self.min_warmup = min_warmup
        self._sorted: List[float] = []
        self._fifo: List[float] = []
        self.rejected_updates: int = 0

    def __len__(self) -> int:
        return len(self._sorted)

    def add_benign_score(self, score: float, *, blocked_by_firewall: bool = False) -> bool:
        """Add score to guarded calibration buffer; returns True if accepted."""
        if blocked_by_firewall or not math.isfinite(score):
            self.rejected_updates += 1
            return False
        if len(self._fifo) >= self.max_buffer:
            old = self._fifo.pop(0)
            idx = bisect.bisect_left(self._sorted, old)
            if idx < len(self._sorted):
                self._sorted.pop(idx)
        self._fifo.append(score)
        bisect.insort(self._sorted, score)
        return True

    def trimmed_threshold(self, alpha: float, *, alpha_mult: float = 1.0) -> float:
        """Compute robust trimmed-quantile threshold for effective level ``alpha * alpha_mult``."""
        n = len(self._sorted)
        if n < self.min_warmup:
            return math.inf
        eff_alpha = min(0.49, max(1e-6, alpha * alpha_mult))
        alpha_prime = min(0.49, eff_alpha * (1.0 + 2.0 * self.eps))
        n_trim = math.ceil(self.eps * n)
        usable = n - n_trim
        if usable <= 1:
            return self._sorted[-1]
        q = 1.0 - alpha_prime
        idx = min(usable - 1, max(0, math.ceil(q * usable) - 1))
        return self._sorted[idx]

    def p_value(self, score: float) -> float:
        """Conservative trimmed empirical conformal p-value."""
        n = len(self._sorted)
        if n < self.min_warmup:
            return 1.0
        n_trim = math.ceil(self.eps * n)
        usable = max(1, n - n_trim)
        # Count clean trimmed calibration scores >= observed score
        pos = bisect.bisect_left(self._sorted, score, 0, usable)
        exceed = usable - pos
        return (exceed + 1.0) / (usable + 1.0)

    def decide(
        self,
        score: float,
        *,
        alpha_mult: float = 1.0,
        critical_invariant_hit: bool = False,
        any_invariant_hit: bool = False,
    ) -> Tuple[Decision, float, float]:
        """Return ``(decision, p_value, threshold_low)``."""
        if critical_invariant_hit:
            return Decision.CONTAIN_RECOMMEND, 0.0, self.trimmed_threshold(self.alpha_low, alpha_mult=alpha_mult)

        p = self.p_value(score)
        thr_low = self.trimmed_threshold(self.alpha_low, alpha_mult=alpha_mult)
        thr_high = self.trimmed_threshold(self.alpha_high, alpha_mult=alpha_mult)

        if score >= thr_high:
            return Decision.CONTAIN_RECOMMEND, p, thr_low
        if score >= thr_low or any_invariant_hit:
            return Decision.DEFER_ENRICH, p, thr_low
        return Decision.AUTO_CLOSE, p, thr_low
