"""Robust trimmed-quantile adaptive conformal alert gate for Aegis-CTM (v0.3).

Fixes:
  - Uses ``collections.deque`` for O(1) FIFO eviction (replaces O(n) list.pop(0)).
  - Caps effective alpha at <= 0.15 so S4 escalation never causes 48% benign floods.
  - Consistent trimmed conformal ``p_value`` aligned with ``trimmed_threshold``.
"""

from __future__ import annotations

import bisect
import math
from collections import deque
from typing import Deque, List, Tuple

from .schema import Decision


class TrimmedConformalGate:
    def __init__(
        self,
        *,
        alpha_low: float = 0.01,
        alpha_high: float = 0.001,
        eps_contamination: float = 0.02,
        max_buffer: int = 10000,
        min_warmup: int = 100,
        max_eff_alpha: float = 0.15,
    ) -> None:
        self.alpha_low = alpha_low
        self.alpha_high = alpha_high
        self.eps = eps_contamination
        self.max_buffer = max_buffer
        self.min_warmup = min_warmup
        self.max_eff_alpha = max_eff_alpha
        self._sorted: List[float] = []
        self._fifo: Deque[float] = deque()
        self.rejected_updates: int = 0

    def __len__(self) -> int:
        return len(self._sorted)

    def add_benign_score(self, score: float, *, blocked_by_firewall: bool = False) -> bool:
        if blocked_by_firewall or not math.isfinite(score):
            self.rejected_updates += 1
            return False
        if len(self._fifo) >= self.max_buffer:
            old = self._fifo.popleft()
            idx = bisect.bisect_left(self._sorted, old)
            if idx < len(self._sorted):
                self._sorted.pop(idx)
        self._fifo.append(score)
        bisect.insort(self._sorted, score)
        return True

    def trimmed_threshold(self, alpha: float, *, alpha_mult: float = 1.0) -> float:
        n = len(self._sorted)
        if n < self.min_warmup:
            return math.inf
        eff_alpha = min(self.max_eff_alpha, max(1e-6, alpha * alpha_mult))
        alpha_prime = min(self.max_eff_alpha, eff_alpha * (1.0 + 2.0 * self.eps))
        n_trim = math.ceil(self.eps * n)
        usable = n - n_trim
        if usable <= 1:
            return self._sorted[-1]
        q = 1.0 - alpha_prime
        idx = min(usable - 1, max(0, math.ceil(q * usable) - 1))
        return self._sorted[idx]

    def p_value(self, score: float, *, alpha_mult: float = 1.0) -> float:
        """Conservative trimmed empirical conformal p-value (scaled consistently)."""
        n = len(self._sorted)
        if n < self.min_warmup:
            return 1.0
        n_trim = math.ceil(self.eps * n)
        usable = max(1, n - n_trim)
        pos = bisect.bisect_left(self._sorted, score, 0, usable)
        exceed = usable - pos
        raw_p = (exceed + 1.0) / (usable + 1.0)
        return min(1.0, raw_p / max(1e-6, 1.0 + 2.0 * self.eps) * (1.0 / max(1.0, alpha_mult)))

    def decide(
        self,
        score: float,
        *,
        alpha_mult: float = 1.0,
        critical_invariant_hit: bool = False,
        any_invariant_hit: bool = False,
    ) -> Tuple[Decision, float, float]:
        if critical_invariant_hit:
            return Decision.CONTAIN_RECOMMEND, 0.0, self.trimmed_threshold(self.alpha_low, alpha_mult=alpha_mult)

        p = self.p_value(score, alpha_mult=alpha_mult)
        thr_low = self.trimmed_threshold(self.alpha_low, alpha_mult=alpha_mult)
        thr_high = self.trimmed_threshold(self.alpha_high, alpha_mult=alpha_mult)

        if score >= thr_high:
            return Decision.CONTAIN_RECOMMEND, p, thr_low
        if score >= thr_low or any_invariant_hit:
            return Decision.DEFER_ENRICH, p, thr_low
        return Decision.AUTO_CLOSE, p, thr_low
