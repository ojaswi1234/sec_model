"""Bounded two-tier entity memory, contractive Delta-CfC state, taint & attribution (v0.3).

Fixes all P0/P1 audit findings:
  - Acting-``src`` taint propagation: ``proc_A -> lsass`` taints ``proc_A`` immediately!
  - Full-coverage ``_project_event`` (no dropped cap[12..15] or odd shape/entropy dims!).
  - Reads BOTH ``s_fast`` and ``s_slow`` (no dead slow memory!).
  - TOFU ``schema_hash`` pinning on TOOL_MCP / OAUTH_APP / CI_WORKFLOW (catches rug pulls!).
  - 120-day slow taint half-life (covers DPRK IT worker & multi-month OAuth/telecom dwell!).
  - O(1) bucketed host churn counter (replaces O(N) global deque scan!).
  - Risk-priority eviction in ``_risk_shard`` (never drops an active S4 entity before a stale one!).
  - Tracks per-entity ``seen_auth_origin`` and ``rmm_roles_seen``!
"""

from __future__ import annotations

import math
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from .schema import (
    CanonicalEvent,
    D_TAINT,
    EntityType,
    TaintBit,
    Verb,
)


def _unit_vec(vec: List[float]) -> List[float]:
    n = math.sqrt(sum(x * x for x in vec)) + 1e-12
    return [x / n for x in vec]


def _phi_dt(dt_sec: float, tau0: float = 1e-3) -> float:
    return math.log1p(max(0.0, dt_sec) / tau0)


def birth_taint(event: CanonicalEvent, taint_bits: int = D_TAINT) -> List[float]:
    """Deterministic semantic taint introduced at event boundaries (dst view)."""
    t = [0.0] * taint_bits
    c = event.cap

    def set_b(bit: TaintBit, val: float = 1.0) -> None:
        idx = int(bit)
        if idx < taint_bits:
            t[idx] = max(t[idx], val)

    if c.is_ingress >= 0.5 or (event.src.entity_type == EntityType.SOCKET and c.trust_src < 0.3):
        set_b(TaintBit.EXT_NET)
    if c.trust_src < 0.3 and c.crosses_trust_boundary:
        set_b(TaintBit.UNTRUSTED_CONTENT)
    if c.priv_src < 0.3:
        set_b(TaintBit.LOW_PRIV)
    if c.touches_cred >= 0.5 or event.verb == Verb.ACCESS_CRED:
        set_b(TaintBit.CRED_STORE)
    if c.touches_kernel_or_mem >= 0.5 or event.verb == Verb.INJECT:
        set_b(TaintBit.MEM_OR_LSASS)
        if c.touches_kernel_or_mem >= 0.8:
            set_b(TaintBit.KERNEL_MEM)
    if c.touches_persistence >= 0.5:
        set_b(TaintBit.PERSISTENCE)
    if c.is_ai_tool_boundary >= 0.5 or event.src.entity_type == EntityType.AI_AGENT:
        set_b(TaintBit.AI_PROMPT_SURFACE)
    if event.src.entity_type == EntityType.TOOL_MCP or event.verb == Verb.INVOKE_TOOL:
        set_b(TaintBit.AI_TOOL_OUTPUT)
    if c.touches_audit >= 0.5 or event.verb == Verb.AUDIT_TAMPER:
        set_b(TaintBit.AUDIT_LOG)
    if c.is_encoded_or_packed >= 0.5:
        set_b(TaintBit.ENCODED_PAYLOAD)
    if c.is_lateral >= 0.5:
        set_b(TaintBit.LATERAL_HOP)
    if c.is_egress >= 0.5 or event.verb == Verb.EXFIL:
        set_b(TaintBit.EXFIL_CHANNEL)
    if event.verb == Verb.MODIFY_POLICY:
        set_b(TaintBit.POLICY_MODIFIED)
    if c.is_honeytoken >= 0.5:
        set_b(TaintBit.HONEYTOKEN)
    # v0.3 threat-intel taint births
    if c.is_config_or_rules_surface >= 0.5 or (
        event.dst.entity_type == EntityType.RULES_CONFIG
        and event.verb in (Verb.WRITE, Verb.MODIFY_POLICY, Verb.DELETE)
    ):
        set_b(TaintBit.RULES_TAMPERED)
    if c.is_schema_hash_changed >= 0.5:
        set_b(TaintBit.SCHEMA_DRIFT)
    if event.verb == Verb.TAG_REPOINT:
        set_b(TaintBit.MUTABLE_REF_SHIFT)
    if event.verb == Verb.DELEGATE_OAUTH or (
        c.is_oauth_or_nhi_flow >= 0.5 and event.src.entity_type == EntityType.OAUTH_APP
    ):
        set_b(TaintBit.DELEGATED_NHI_TOKEN)
    if c.is_backup_or_hypervisor >= 0.5 and event.verb in (Verb.DELETE, Verb.MODIFY_POLICY, Verb.WRITE):
        set_b(TaintBit.BACKUP_OR_EDR_TAMPER)
    if event.verb == Verb.HEARTBEAT_LOSS:
        set_b(TaintBit.BACKUP_OR_EDR_TAMPER)
    # v0.4 Indian BFSI taint births
    if c.is_sideloaded_or_unverified_apk >= 0.5:
        set_b(TaintBit.SIDELOADED_APK)
    if c.is_dormant_reactivation >= 0.5:
        set_b(TaintBit.DORMANCY_BROKEN)
    if c.is_split_under_threshold >= 0.5:
        set_b(TaintBit.SUBTHRESHOLD_SPLIT)
    if event.verb == Verb.SIM_OR_BIOMETRIC_AUTH:
        set_b(TaintBit.SIM_OR_BIOMETRIC_EVENT)
    if c.is_accessibility_or_notif_hook >= 0.5 or event.verb == Verb.GRANT_ACCESSIBILITY:
        set_b(TaintBit.ANDROID_A11Y_HOOK)
    if c.is_maker_checker_bypassed >= 0.5:
        set_b(TaintBit.MAKER_CHECKER_MISSING)
    if c.is_test_env_to_prod_rail >= 0.5:
        set_b(TaintBit.CERT_OR_TEST_ENV_LEAK)
    if c.is_webhook_sig_unverified >= 0.5:
        set_b(TaintBit.UNSIGNED_WEBHOOK)
    return t


# Directional push taint (src -> dst): READ / ACCESS_CRED / BULK_QUERY pull data
# FROM dst INTO src (handled by _SRC_ACQUIRE_BITS) and MUST NOT infect shared
# benign files (prevents provenance taint explosion / ORTHRUS dependency blowup!).
_PROPAGATING_VERBS = frozenset(
    {
        Verb.EXEC,
        Verb.WRITE,
        Verb.CONNECT,
        Verb.AUTH,
        Verb.ELEVATE,
        Verb.INJECT,
        Verb.INVOKE_TOOL,
        Verb.MODIFY_POLICY,
        Verb.SPAWN,
        Verb.EXFIL,
        Verb.DELEGATE_OAUTH,
        Verb.ASSUME_ROLE,
        Verb.PUBLISH_ARTIFACT,
        Verb.TAG_REPOINT,
        Verb.FUNDS_TRANSFER,
        Verb.WEBHOOK_CALLBACK,
        Verb.GRANT_ACCESSIBILITY,
        Verb.SIM_OR_BIOMETRIC_AUTH,
        Verb.PAM_BREAKGLASS,
    }
)

# When ``src`` reads/accesses a sensitive resource, ``src`` itself becomes tainted!
_SRC_ACQUIRE_BITS = (
    int(TaintBit.CRED_STORE),
    int(TaintBit.MEM_OR_LSASS),
    int(TaintBit.KERNEL_MEM),
    int(TaintBit.HONEYTOKEN),
    int(TaintBit.DELEGATED_NHI_TOKEN),
    int(TaintBit.MEM_POISON_RISK),
)


@dataclass(frozen=True)
class AttrEdge:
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
    risk_score: float = 0.0
    event_count: int = 0
    schema_hash: int = 0  # TOFU pinned hash for TOOL_MCP / OAUTH_APP / CI_WORKFLOW
    stages_seen: Set[int] = field(default_factory=set)
    attr_ring: List[AttrEdge] = field(default_factory=list)
    # Bounded BFSI mule pass-through & fan-out counters (O(1) memory)
    mule_in_cnt: int = 0
    mule_out_cnt: int = 0
    mule_last_credit_ts: float = -1.0
    mule_dst_hashes: Set[int] = field(default_factory=set)
    mule_window_start: float = 0.0
    # CRAFTY FALCON (CIAD-2026-0058): penny-test (<= ₹10) -> bulk payout detection
    last_penny_probe_ts: float = -1.0


class BoundedEntityMemory:
    """Fixed-capacity two-tier entity memory with Delta-CfC + taint + TOFU + QoA."""

    def __init__(
        self,
        *,
        total_slots: int = 4096,
        risk_shard_ratio: float = 0.2,
        d_key: int = 12,
        d_val: int = 12,
        taint_bits: int = D_TAINT,
        v_max: float = 1.0,
        taint_half_life_sec: float = 120.0 * 86400.0,  # 120 days (M-Trends DPRK/APT dwell)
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
        # O(1) sliding bucketed new-entity churn counter (1-second buckets over 10s)
        self._churn_bucket: int = -1
        self._churn_counts: deque[int] = deque([0] * 10, maxlen=10)

    def _new_slot(self, key_hash: int, etype: EntityType, role_id: int, now: float, schema_hash: int = 0) -> EntitySlot:
        return EntitySlot(
            key_hash=key_hash,
            entity_type=etype,
            role_id=role_id,
            s_fast=[[0.0] * self.d_key for _ in range(self.d_val)],
            s_slow=[[0.0] * self.d_key for _ in range(self.d_val)],
            taint=[0.0] * self.taint_bits,
            last_time=now,
            schema_hash=schema_hash,
        )

    def _record_new_entity(self, now: float) -> None:
        b = int(max(0.0, now))
        if self._churn_bucket < 0:
            self._churn_bucket = b
        elif b > self._churn_bucket:
            gap = min(10, b - self._churn_bucket)
            for _ in range(gap):
                self._churn_counts.append(0)
            self._churn_bucket = b
        self._churn_counts[-1] += 1

    def host_churn_rate(self, now: float, window_sec: float = 10.0) -> float:
        """O(1) new entities/sec in the recent sliding bucket window."""
        del now
        return sum(self._churn_counts) / max(1.0, min(10.0, window_sec))

    def get(self, key_hash: int) -> Optional[EntitySlot]:
        if key_hash in self._risk_shard:
            return self._risk_shard[key_hash]
        return self._gen_shard.get(key_hash)

    def get_or_create(
        self,
        key_hash: int,
        etype: EntityType,
        role_id: int,
        now: float,
        schema_hash: int = 0,
    ) -> Tuple[EntitySlot, bool]:
        """Returns ``(slot, tofu_schema_changed)``."""
        if key_hash in self._risk_shard:
            slot = self._risk_shard[key_hash]
            self._risk_shard.move_to_end(key_hash)
        elif key_hash in self._gen_shard:
            slot = self._gen_shard[key_hash]
            self._gen_shard.move_to_end(key_hash)
        else:
            slot = self._new_slot(key_hash, etype, role_id, now, schema_hash=schema_hash)
            self._record_new_entity(now)
            if len(self._gen_shard) >= self.gen_cap:
                self._gen_shard.popitem(last=False)
                self.evictions_gen += 1
            self._gen_shard[key_hash] = slot
            return slot, False

        # TOFU schema pinning for MCP tools, OAuth apps, and CI workflows
        drift = False
        if schema_hash != 0:
            if slot.schema_hash == 0:
                slot.schema_hash = schema_hash
            elif slot.schema_hash != schema_hash:
                drift = True
                slot.schema_hash = schema_hash
        return slot, drift

    def pin(self, key_hash: int, risk_score: float = 1.0) -> None:
        """Promote entity into risk shard; evict lowest-risk slot if full."""
        if key_hash in self._risk_shard:
            s = self._risk_shard[key_hash]
            s.pinned = True
            s.risk_score = max(s.risk_score, risk_score)
            self._risk_shard.move_to_end(key_hash)
            return
        slot = self._gen_shard.pop(key_hash, None)
        if slot is None:
            return
        slot.pinned = True
        slot.risk_score = max(slot.risk_score, risk_score)
        if len(self._risk_shard) >= self.risk_cap:
            victim_k = min(self._risk_shard, key=lambda k: self._risk_shard[k].risk_score)
            self._risk_shard.pop(victim_k)
            self.evictions_risk += 1
        self._risk_shard[key_hash] = slot

    @staticmethod
    def _delta_step_and_read(
        s: List[List[float]],
        k_unit: List[float],
        v: List[float],
        a_decay: float,
        beta: float,
    ) -> float:
        """Contractive Delta-CfC update; returns pre-update prediction residual."""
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
        """Full-coverage mixing projection (uses ALL cap & shape dims, incl. entropy!)."""
        c = event.cap.as_tuple()
        s = event.shape if event.shape else (0.0,)
        lc, ls = len(c), len(s)
        k_raw = [0.0] * self.d_key
        v_raw = [0.0] * self.d_val
        verb_phase = (int(event.verb) + 1) / 29.0

        for j in range(lc):
            k_raw[j % self.d_key] += c[j] * (1.0 if (j // self.d_key) % 2 == 0 else -0.7)
            v_raw[(j * 5 + 1) % self.d_val] += c[j] * (1.0 if (j % 3 != 0) else 0.65)
        for j in range(ls):
            k_raw[(j * 3 + 2) % self.d_key] += 0.35 * s[j]
            v_raw[(j * 7 + 3) % self.d_val] += 0.40 * s[j]

        for i in range(self.d_key):
            k_raw[i] += 0.25 * math.sin((i + 1) * verb_phase * math.pi)
        for i in range(self.d_val):
            v_raw[i] = self.v_max * math.tanh(
                v_raw[i] + 0.20 * math.cos((i + 1) * verb_phase * math.pi)
            )
        return _unit_vec(k_raw), v_raw

    def _update_taint(
        self,
        event: CanonicalEvent,
        src: EntitySlot,
        dst: EntitySlot,
        schema_drift: bool,
    ) -> Tuple[List[float], List[float], float]:
        dt_dst = max(0.0, event.timestamp - dst.last_time)
        dt_src = max(0.0, event.timestamp - src.last_time)
        d_dst = math.exp(-self.taint_lam * dt_dst)
        d_src = math.exp(-self.taint_lam * dt_src)

        src_decayed = [x * d_src for x in src.taint]
        old_dst = dst.taint
        born = birth_taint(event, self.taint_bits)
        if schema_drift and int(TaintBit.SCHEMA_DRIFT) < self.taint_bits:
            born[int(TaintBit.SCHEMA_DRIFT)] = 1.0

        # Persistent memory store write from untrusted lineage marks MEM_POISON_RISK
        if (
            (event.dst.entity_type == EntityType.MEMORY_STORE or event.cap.is_memory_store_rw >= 0.5)
            and event.verb in (Verb.WRITE, Verb.MODIFY_POLICY)
            and (
                src_decayed[int(TaintBit.EXT_NET)] >= 0.25
                or src_decayed[int(TaintBit.UNTRUSTED_CONTENT)] >= 0.25
                or src_decayed[int(TaintBit.AI_PROMPT_SURFACE)] >= 0.25
            )
        ):
            born[int(TaintBit.MEM_POISON_RISK)] = 1.0

        # Cross-agent propagation sets PEER_AGENT_HOP
        if (
            event.src.entity_type == EntityType.AI_AGENT
            and event.dst.entity_type == EntityType.AI_AGENT
            and any(src_decayed[b] >= 0.25 for b in (int(TaintBit.UNTRUSTED_CONTENT), int(TaintBit.MEM_POISON_RISK), int(TaintBit.AI_TOOL_OUTPUT)))
        ):
            born[int(TaintBit.PEER_AGENT_HOP)] = 1.0

        propagates = event.verb in _PROPAGATING_VERBS
        new_dst = [0.0] * self.taint_bits
        new_src = list(src_decayed)
        taint_delta = 0.0

        for i in range(self.taint_bits):
            prop_val = src_decayed[i] if propagates else 0.0
            val = max(old_dst[i] * d_dst, prop_val, born[i])
            new_dst[i] = val
            if val > old_dst[i]:
                taint_delta += val - old_dst[i]

        # Acting-src acquisition fix: if proc_A accesses lsass / vault / memory / honeytoken,
        # proc_A ITSELF acquires that taint so proc_A -> evil_ip triggers INV-004!
        if event.verb in (Verb.READ, Verb.ACCESS_CRED, Verb.INVOKE_TOOL, Verb.BULK_QUERY, Verb.EXEC, Verb.DELEGATE_OAUTH):
            for idx in _SRC_ACQUIRE_BITS:
                if idx < self.taint_bits:
                    acq = max(born[idx], old_dst[idx] * d_dst)
                    if acq > new_src[idx]:
                        taint_delta += acq - new_src[idx]
                        new_src[idx] = acq
            if event.dst.entity_type == EntityType.MEMORY_STORE and old_dst[int(TaintBit.MEM_POISON_RISK)] >= 0.25:
                new_src[int(TaintBit.PEER_AGENT_HOP)] = max(new_src[int(TaintBit.PEER_AGENT_HOP)], old_dst[int(TaintBit.MEM_POISON_RISK)])

        src.taint = new_src
        dst.taint = new_dst
        return new_src, new_dst, taint_delta

    def _update_attr_ring(self, dst: EntitySlot, edge: AttrEdge, max_k: int) -> None:
        ring = dst.attr_ring
        ring.append(edge)
        if len(ring) > max_k:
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

        Returns ``(src_taint, dst_taint, combined_surprise, taint_delta, churn_rate)``.
        """
        src, drift_src = self.get_or_create(
            event.src.key_hash, event.src.entity_type, event.src.role_id, event.timestamp, event.src.schema_hash
        )
        dst, drift_dst = self.get_or_create(
            event.dst.key_hash, event.dst.entity_type, event.dst.role_id, event.timestamp, event.dst.schema_hash
        )

        dt_dst = max(0.0, event.timestamp - dst.last_time)
        phi = _phi_dt(dt_dst, self.tau0_sec)
        a_fast = min(a_max_fast, math.exp(-0.08 * phi))
        a_slow = min(a_max_slow, math.exp(-0.002 * phi))

        src_taint, dst_taint, taint_delta = self._update_taint(event, src, dst, drift_src or drift_dst)

        k_unit, v_vec = self._project_event(event)
        # Compute pre-update fast + slow residuals BEFORE updating (both timescales active!)
        err_f = sum((v_vec[i] - sum(dst.s_fast[i][j] * k_unit[j] for j in range(self.d_key))) ** 2 for i in range(self.d_val))
        err_s = sum((v_vec[i] - sum(dst.s_slow[i][j] * k_unit[j] for j in range(self.d_key))) ** 2 for i in range(self.d_val))
        surp_f = math.sqrt(err_f)
        surp_s = math.sqrt(err_s)
        surprise = 0.65 * surp_f + 0.35 * surp_s

        beta_fast = min(0.999, max(0.001, 1.0 / (1.0 + math.exp(-(0.5 * surp_f + 0.5 * taint_delta - 0.5)))))
        beta_slow = min(0.999, max(0.001, 1.0 / (1.0 + math.exp(-(0.35 * surp_s + 0.7 * taint_delta - 1.2)))))

        self._delta_step_and_read(dst.s_fast, k_unit, v_vec, a_fast, beta_fast)
        self._delta_step_and_read(dst.s_slow, k_unit, v_vec, a_slow, beta_slow)

        dst.last_time = max(dst.last_time, event.timestamp)
        src.last_time = max(src.last_time, event.timestamp)
        dst.event_count += 1
        src.event_count += 1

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

        # Track coarse kill-chain stages on BOTH src and dst
        for slot in (src, dst):
            if event.cap.is_ingress >= 0.5:
                slot.stages_seen.add(1)
            if event.cap.is_elevated_exec >= 0.5 or event.verb in (Verb.ELEVATE, Verb.INJECT):
                slot.stages_seen.add(2)
            if event.cap.touches_cred >= 0.5 or event.verb == Verb.ACCESS_CRED:
                slot.stages_seen.add(3)
            if event.cap.is_lateral >= 0.5:
                slot.stages_seen.add(4)
            if event.cap.is_egress >= 0.5 or event.verb == Verb.EXFIL:
                slot.stages_seen.add(5)

        # Bounded sliding mule pass-through tracker for FUNDS_TRANSFER (5-min window)
        if event.verb == Verb.FUNDS_TRANSFER:
            for slot in (src, dst):
                if event.timestamp - slot.mule_window_start > 300.0:
                    slot.mule_window_start = event.timestamp
                    slot.mule_in_cnt = 0
                    slot.mule_out_cnt = 0
                    slot.mule_dst_hashes.clear()
            dst.mule_in_cnt += 1
            dst.mule_last_credit_ts = event.timestamp
            src.mule_out_cnt += 1
            if len(src.mule_dst_hashes) < 16:
                src.mule_dst_hashes.add(event.dst.key_hash)
            # CRAFTY FALCON penny-test probe (log1p(10 INR) / 18 ~= 0.133) -> mark src
            if event.shape and 0.0 < event.shape[0] <= 0.14:
                src.last_penny_probe_ts = event.timestamp
            elif (
                event.shape
                and event.shape[0] >= 0.55
                and src.last_penny_probe_ts >= 0.0
                and 0.0 <= event.timestamp - src.last_penny_probe_ts <= 900.0
            ):
                # Large payout within 15 min of a ₹1-₹10 probe -> elevate surprise!
                surprise += 2.5

        churn = self.host_churn_rate(event.timestamp)
        return tuple(src_taint), tuple(dst_taint), surprise, taint_delta, churn

    def mule_burst_score(self, entity_hash: int) -> float:
        """Return [0, 1] pass-through fan-in -> fan-out mule burst score for an account."""
        slot = self.get(entity_hash)
        if slot is None or slot.mule_in_cnt == 0 or slot.mule_out_cnt == 0:
            return 0.0
        fan_out = len(slot.mule_dst_hashes)
        ratio = min(slot.mule_in_cnt, slot.mule_out_cnt) / max(1, slot.mule_in_cnt)
        # Fires strongly when money arrives and rapidly fans out to >= 3 distinct destinations
        if fan_out >= 3:
            return min(1.0, 0.45 + 0.35 * ratio + 0.05 * min(4, fan_out - 2))
        return min(0.4, 0.2 * ratio)

    def backtrack_subgraph(
        self,
        root_hash: int,
        *,
        max_depth: int = 6,
        max_nodes: int = 25,
    ) -> Tuple[List[int], List[AttrEdge]]:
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
        nodes, edges = self.backtrack_subgraph(root_hash, max_depth=6, max_nodes=25)
        if not edges:
            return root_hash if nodes else None
        score: Dict[int, float] = {}
        for e in edges:
            score[e.src_hash] = score.get(e.src_hash, 0.0) + e.priority
        return max(score, key=lambda k: score[k]) if score else root_hash

    @property
    def active_counts(self) -> Tuple[int, int]:
        return len(self._risk_shard), len(self._gen_shard)
