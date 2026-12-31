"""Bounded two-tier entity memory, contractive Delta-CfC state, taint & attribution.

Zero-dependency pure-Python implementation for edge/ARM64/tests and exact parity
with the PyTorch training kernel in ``aegis_ctm.torch_model``.

Key properties:
  - Theorem 1: BIBO stability via ||k||_2 = 1, beta in (0, 1), a <= a_max < 1,
    and bounded values ||v||_inf <= v_max.
  - Prop 2: Monotonic causal taint lattice immune to additive mimicry chaff.
  - Two-tier shard protection: pinned risk/tainted entities cannot be evicted
    by untainted ephemeral PID-spray DoS.
  - Elastic attribution ring-buffer (K expands from 4 at S0 up to 128 at S4)
    giving high Quality of Attribution (QoA) without full-graph traversal.
"""

from __future__ import annotations

import math
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .schema import CanonicalEvent, CapabilityCoords, EntityType, TaintBit, Verb


def _unit_vec(vec: List[float]) -> List[float]:
    n = math.sqrt(sum(x * x for x in vec)) + 1e-12
    return [x / n for x in vec]


def _phi_dt(dt_sec: float, tau0: float = 1e-3) -> float:
    return math.log1p(max(0.0, dt_sec) / tau0)


def birth_taint(event: CanonicalEvent, taint_bits: int = 16) -> List[float]:
    """Deterministic semantic taint introduced at event boundaries."""
    t = [0.0] * taint_bits
    c = event.cap
    if c.is_ingress >= 0.5 or event.src.entity_type == EntityType.SOCKET and c.trust_src < 0.3:
        t[int(TaintBit.EXT_NET)] = 1.0
    if c.trust_src < 0.3 and c.crosses_trust_boundary:
        t[int(TaintBit.UNTRUSTED_CONTENT)] = 1.0
    if c.priv_src < 0.3:
        t[int(TaintBit.LOW_PRIV)] = 1.0
    if c.touches_cred >= 0.5 or event.verb == Verb.ACCESS_CRED:
        t[int(TaintBit.CRED_STORE)] = 1.0
    if c.touches_kernel_or_mem >= 0.5 or event.verb == Verb.INJECT:
        t[int(TaintBit.MEM_OR_LSASS)] = 1.0
    if c.touches_persistence >= 0.5:
        t[int(TaintBit.PERSISTENCE)] = 1.0
    if c.is_ai_tool_boundary >= 0.5 or event.src.entity_type == EntityType.AI_AGENT:
        t[int(TaintBit.AI_PROMPT_SURFACE)] = 1.0
    if event.src.entity_type == EntityType.TOOL_MCP or event.verb == Verb.INVOKE_TOOL:
        t[int(TaintBit.AI_TOOL_OUTPUT)] = 1.0
    if c.touches_audit >= 0.5 or event.verb == Verb.AUDIT_TAMPER:
        t[int(TaintBit.AUDIT_LOG)] = 1.0
    if c.is_encoded_or_packed >= 0.5:
        t[int(TaintBit.ENCODED_PAYLOAD)] = 1.0
    if c.is_lateral >= 0.5:
        t[int(TaintBit.LATERAL_HOP)] = 1.0
    if c.is_egress >= 0.5 or event.verb == Verb.EXFIL:
        t[int(TaintBit.EXFIL_CHANNEL)] = 1.0
    if event.verb == Verb.MODIFY_POLICY:
        t[int(TaintBit.POLICY_MODIFIED)] = 1.0
    if c.is_honeytoken >= 0.5:
        t[int(TaintBit.HONEYTOKEN)] = 1.0
    return t


_PROPAGATING_VERBS = frozenset(
    {
        Verb.EXEC,
        Verb.READ,
        Verb.WRITE,
        Verb.CONNECT,
        Verb.AUTH,
        Verb.ELEVATE,
        Verb.INJECT,
        Verb.INVOKE_TOOL,
        Verb.MODIFY_POLICY,
        Verb.SPAWN,
        Verb.EXFIL,
        Verb.ACCESS_CRED,
    }
)


@dataclass(frozen=True)
class AttrEdge:
    """Single compact parent pointer inside an entity's attribution ring-buffer."""

    src_hash: int
    dst_hash: int
    verb: Verb
    timestamp: float
    energy: float
    taint_delta: float
    priority: float


@dataclass
class EntitySlot:
    key_hash: int
    entity_type: EntityType
    role_id: int
    s_fast: List[List[float]]
    s_slow: List[List[float]]
    taint: List[float]
    last_time: float = 0.0
    pinned: bool = False
    event_count: int = 0
    stages_seen: Set[int] = field(default_factory=set)
    attr_ring: List[AttrEdge] = field(default_factory=list)


class BoundedEntityMemory:
    """Fixed-capacity two-tier entity memory with Delta-CfC + taint + QoA ring-buffer."""

    def __init__(
        self,
        *,
        total_slots: int = 4096,
        risk_shard_ratio: float = 0.2,
        d_key: int = 12,
        d_val: int = 12,
        taint_bits: int = 16,
        v_max: float = 1.0,
        taint_half_life_sec: float = 14.0 * 86400.0,
        tau0_sec: float = 1e-3,
    ) -> None:
        self.total_slots = max(16, total_slots)
        self.risk_cap = max(4, int(self.total_slots * risk_shard_ratio))
        self.gen_cap = max(12, self.total_slots - self.risk_cap)
        self.d_key = d_key
        self.d_val = d_val
        self.taint_bits = taint_bits
        self.v_max = v_max
        self.taint_lam = math.log(2.0) / max(1.0, taint_half_life_sec)
        self.tau0_sec = tau0_sec

        self._risk_shard: OrderedDict[int, EntitySlot] = OrderedDict()
        self._gen_shard: OrderedDict[int, EntitySlot] = OrderedDict()
        self.evictions_gen: int = 0
        self.evictions_risk: int = 0
        self.new_entity_times: deque[float] = deque(maxlen=4096)

    def _new_slot(self, key_hash: int, etype: EntityType, role_id: int, now: float) -> EntitySlot:
        return EntitySlot(
            key_hash=key_hash,
            entity_type=etype,
            role_id=role_id,
            s_fast=[[0.0] * self.d_key for _ in range(self.d_val)],
            s_slow=[[0.0] * self.d_key for _ in range(self.d_val)],
            taint=[0.0] * self.taint_bits,
            last_time=now,
        )

    def get(self, key_hash: int) -> Optional[EntitySlot]:
        if key_hash in self._risk_shard:
            return self._risk_shard[key_hash]
        return self._gen_shard.get(key_hash)

    def get_or_create(self, key_hash: int, etype: EntityType, role_id: int, now: float) -> EntitySlot:
        if key_hash in self._risk_shard:
            slot = self._risk_shard[key_hash]
            self._risk_shard.move_to_end(key_hash)
            return slot
        if key_hash in self._gen_shard:
            slot = self._gen_shard[key_hash]
            self._gen_shard.move_to_end(key_hash)
            return slot

        slot = self._new_slot(key_hash, etype, role_id, now)
        self.new_entity_times.append(now)
        if len(self._gen_shard) >= self.gen_cap:
            self._gen_shard.popitem(last=False)
            self.evictions_gen += 1
        self._gen_shard[key_hash] = slot
        return slot

    def pin(self, key_hash: int) -> None:
        """Promote entity into the protected risk shard so PID-spray cannot evict it."""
        if key_hash in self._risk_shard:
            self._risk_shard[key_hash].pinned = True
            self._risk_shard.move_to_end(key_hash)
            return
        slot = self._gen_shard.pop(key_hash, None)
        if slot is None:
            return
        slot.pinned = True
        if len(self._risk_shard) >= self.risk_cap:
            self._risk_shard.popitem(last=False)
            self.evictions_risk += 1
        self._risk_shard[key_hash] = slot

    def host_churn_rate(self, now: float, window_sec: float = 10.0) -> float:
        """New entities spawned per second in the recent window (PID-spray indicator)."""
        cutoff = now - window_sec
        count = sum(1 for ts in self.new_entity_times if ts >= cutoff)
        return count / max(1e-3, window_sec)

    @staticmethod
    def _delta_step(
        s: List[List[float]],
        k_unit: List[float],
        v: List[float],
        a_decay: float,
        beta: float,
    ) -> float:
        """In-place contractive Delta-CfC update; returns pre-update prediction residual."""
        dv = len(s)
        dk = len(k_unit)
        sq_err = 0.0
        for i in range(dv):
            sk = sum(s[i][j] * k_unit[j] for j in range(dk))
            err = v[i] - sk
            sq_err += err * err
            row = s[i]
            for j in range(dk):
                row[j] = a_decay * (row[j] - beta * sk * k_unit[j]) + beta * v[i] * k_unit[j]
        return math.sqrt(sq_err)

    def _project_event(self, event: CanonicalEvent) -> Tuple[List[float], List[float]]:
        """Deterministic lightweight projection (mirrors learned encoder input interface)."""
        c = event.cap.as_tuple()
        k_raw = [0.0] * self.d_key
        v_raw = [0.0] * self.d_val
        verb_oh = (int(event.verb) + 1) / 17.0
        for i in range(self.d_key):
            cv = c[i % len(c)]
            sv = event.shape[i % len(event.shape)] if event.shape else 0.0
            k_raw[i] = cv + 0.3 * sv + 0.25 * math.sin((i + 1) * verb_oh * math.pi)
        for i in range(self.d_val):
            cv = c[(i * 3 + 1) % len(c)]
            sv = event.shape[(i * 2) % len(event.shape)] if event.shape else 0.0
            v_raw[i] = self.v_max * math.tanh(cv + 0.4 * sv + 0.2 * math.cos((i + 1) * verb_oh * math.pi))
        return _unit_vec(k_raw), v_raw

    def _update_taint(
        self,
        event: CanonicalEvent,
        src: EntitySlot,
        dst: EntitySlot,
    ) -> Tuple[List[float], List[float], float]:
        dt_dst = max(0.0, event.timestamp - dst.last_time)
        dt_src = max(0.0, event.timestamp - src.last_time)
        d_dst = math.exp(-self.taint_lam * dt_dst)
        d_src = math.exp(-self.taint_lam * dt_src)

        src_decayed = [x * d_src for x in src.taint]
        old_dst = dst.taint
        born = birth_taint(event, self.taint_bits)
        propagates = event.verb in _PROPAGATING_VERBS

        new_dst = [0.0] * self.taint_bits
        taint_delta = 0.0
        for i in range(self.taint_bits):
            prop_val = src_decayed[i] if propagates else 0.0
            val = max(old_dst[i] * d_dst, prop_val, born[i])
            new_dst[i] = val
            if val > old_dst[i]:
                taint_delta += val - old_dst[i]

        src.taint = src_decayed
        dst.taint = new_dst
        return src_decayed, new_dst, taint_delta

    def _update_attr_ring(self, dst: EntitySlot, edge: AttrEdge, max_k: int) -> None:
        ring = dst.attr_ring
        ring.append(edge)
        if len(ring) > max_k:
            # Keep highest-priority causal edges (energy + taint delta)
            ring.sort(key=lambda e: e.priority, reverse=True)
            del ring[max_k:]

    def update(
        self,
        event: CanonicalEvent,
        *,
        a_max_fast: float = 0.99,
        a_max_slow: float = 0.9999,
        attr_ring_k: int = 8,
        energy_hint: float = 0.0,
    ) -> Tuple[Tuple[float, ...], Tuple[float, ...], float, float, float]:
        """Process one edge src -> dst.

        Returns ``(src_taint, dst_taint, delta_residual, taint_delta, churn_rate)``.
        """
        src = self.get_or_create(event.src.key_hash, event.src.entity_type, event.src.role_id, event.timestamp)
        dst = self.get_or_create(event.dst.key_hash, event.dst.entity_type, event.dst.role_id, event.timestamp)

        dt_dst = max(0.0, event.timestamp - dst.last_time)
        phi = _phi_dt(dt_dst, self.tau0_sec)
        a_fast = min(a_max_fast, math.exp(-0.08 * phi))
        a_slow = min(a_max_slow, math.exp(-0.002 * phi))

        # Taint propagation first (anti-mimicry lineage)
        src_taint, dst_taint, taint_delta = self._update_taint(event, src, dst)

        # Contractive Delta-CfC update (fast & slow timescales)
        k_unit, v_vec = self._project_event(event)
        # Surprise-gated write strength strictly in (0, 1)
        prev_pred_err = 0.0
        for i in range(self.d_val):
            sk = sum(dst.s_fast[i][j] * k_unit[j] for j in range(self.d_key))
            prev_pred_err += (v_vec[i] - sk) ** 2
        surprise = math.sqrt(prev_pred_err)
        beta_fast = 1.0 / (1.0 + math.exp(-(0.5 * surprise + 0.5 * taint_delta - 0.5)))
        beta_slow = 1.0 / (1.0 + math.exp(-(0.35 * surprise + 0.7 * taint_delta - 1.2)))
        beta_fast = min(0.999, max(0.001, beta_fast))
        beta_slow = min(0.999, max(0.001, beta_slow))

        self._delta_step(dst.s_fast, k_unit, v_vec, a_fast, beta_fast)
        self._delta_step(dst.s_slow, k_unit, v_vec, a_slow, beta_slow)

        dst.last_time = max(dst.last_time, event.timestamp)
        src.last_time = max(src.last_time, event.timestamp)
        dst.event_count += 1
        src.event_count += 1

        # Update bounded causal attribution ring-buffer
        priority = max(energy_hint, surprise) + 2.0 * taint_delta
        self._update_attr_ring(
            dst,
            AttrEdge(
                src_hash=event.src.key_hash,
                dst_hash=event.dst.key_hash,
                verb=event.verb,
                timestamp=event.timestamp,
                energy=max(energy_hint, surprise),
                taint_delta=taint_delta,
                priority=priority,
            ),
            max_k=max(4, attr_ring_k),
        )

        # Track coarse kill-chain stages on dst for progression bonuses
        if event.cap.is_ingress >= 0.5:
            dst.stages_seen.add(1)
        if event.cap.is_elevated_exec >= 0.5 or event.verb in (Verb.ELEVATE, Verb.INJECT):
            dst.stages_seen.add(2)
        if event.cap.touches_cred >= 0.5 or event.verb == Verb.ACCESS_CRED:
            dst.stages_seen.add(3)
        if event.cap.is_lateral >= 0.5:
            dst.stages_seen.add(4)
        if event.cap.is_egress >= 0.5 or event.verb == Verb.EXFIL:
            dst.stages_seen.add(5)

        churn = self.host_churn_rate(event.timestamp)
        return tuple(src_taint), tuple(dst_taint), surprise, taint_delta, churn

    def backtrack_subgraph(
        self,
        root_hash: int,
        *,
        max_depth: int = 6,
        max_nodes: int = 25,
    ) -> Tuple[List[int], List[AttrEdge]]:
        """Compact QoA causal incident reconstruction using only bounded ring-buffers."""
        visited: Set[int] = {root_hash}
        edges: List[AttrEdge] = []
        queue: deque[Tuple[int, int]] = deque([(root_hash, 0)])

        while queue and len(visited) < max_nodes:
            node, depth = queue.popleft()
            if depth >= max_depth:
                continue
            slot = self.get(node)
            if slot is None:
                continue
            for edge in sorted(slot.attr_ring, key=lambda e: e.priority, reverse=True):
                edges.append(edge)
                if edge.src_hash not in visited and len(visited) < max_nodes:
                    visited.add(edge.src_hash)
                    queue.append((edge.src_hash, depth + 1))

        return list(visited), edges

    def suggest_minimal_cut(self, root_hash: int) -> Optional[int]:
        """Identify the single highest-centrality parent/entity to sever the taint chain."""
        nodes, edges = self.backtrack_subgraph(root_hash, max_depth=6, max_nodes=25)
        if not edges:
            return root_hash if nodes else None
        score: Dict[int, float] = {}
        for e in edges:
            score[e.src_hash] = score.get(e.src_hash, 0.0) + e.priority
        if not score:
            return root_hash
        return max(score, key=lambda k: score[k])

    @property
    def active_counts(self) -> Tuple[int, int]:
        return len(self._risk_shard), len(self._gen_shard)
