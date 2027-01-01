"""9-domain synthetic OCSF causal stream & adversarial red-team generator.

Enables deterministic, leakage-free Phase 2 benchmarking and Kaggle/Colab
training/ablation without waiting on terabyte downloads.
Generates chronological train / benign-calibration / future-test splits plus
controllable adversarial perturbations (mimicry chaff, cross-actor floods,
PID-spray, sleep-to-reset, calibration poisoning, swarm fan-in, blind spots).
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .schema import (
    CanonicalEvent,
    CapabilityCoords,
    Domain,
    EntityRef,
    EntityType,
    Verb,
)


@dataclass(frozen=True)
class LabeledEvent:
    event: CanonicalEvent
    label: int  # 0=benign, 1=malicious
    campaign: str = "benign"
    is_attack_node: bool = False


def _shape(rng: random.Random, *, high_entropy: bool = False, encoded: bool = False) -> Tuple[float, ...]:
    ent = rng.uniform(0.65, 0.96) if high_entropy else rng.uniform(0.25, 0.62)
    length = rng.uniform(0.45, 0.95) if high_entropy else rng.uniform(0.10, 0.50)
    enc = rng.uniform(0.55, 0.98) if encoded else rng.uniform(0.0, 0.20)
    return (
        length,
        ent,
        enc,
        rng.uniform(0.0, 0.35 if not high_entropy else 0.85),
        *[rng.gauss(0.0, 0.1) for _ in range(16)],
    )


_BENIGN_WORKFLOWS = (
    (Verb.DNS_QUERY, Verb.CONNECT, Verb.READ, Verb.WRITE),
    (Verb.AUTH, Verb.INVOKE_TOOL, Verb.READ),
    (Verb.SPAWN, Verb.READ, Verb.WRITE),
    (Verb.FUNDS_TRANSFER, Verb.WEBHOOK_CALLBACK),
)


def _benign_event(
    rng: random.Random,
    event_id: int,
    ts: float,
    host_pool: int,
    *,
    hard_lookalike: bool = False,
    forced_verb: Optional[Verb] = None,
    forced_src: Optional[int] = None,
) -> LabeledEvent:
    domain = rng.choice(
        [
            Domain.OS_ENDPOINT,
            Domain.ENCRYPTED_NETWORK,
            Domain.IDENTITY_IAM,
            Domain.CLOUD_K8S_API,
            Domain.AI_AGENT_MCP,
            Domain.OT_ICS_IOT_MOBILE,
            Domain.SUPPLY_CHAIN_CICD,
            Domain.PAYMENT_RAIL_BFSI,
        ]
    )
    src_h = forced_src if forced_src is not None else (1000 + rng.randrange(host_pool))
    dst_h = 2000 + rng.randrange(host_pool)
    verb = forced_verb if forced_verb is not None else rng.choice(
        [Verb.READ, Verb.WRITE, Verb.CONNECT, Verb.DNS_QUERY, Verb.AUTH, Verb.INVOKE_TOOL]
    )
    # Hard benign lookalikes mimic legitimate admins, CI builds, backups & encrypted HTTPS uploads!
    # Prevents trivial stateless constant-mean predictors (A1) from cheating PR-AUC=1.0!
    is_admin_lookalike = hard_lookalike and rng.random() < 0.12
    cap = CapabilityCoords(
        priv_src=rng.uniform(0.5, 0.9) if is_admin_lookalike else rng.uniform(0.2, 0.5),
        priv_dst=rng.uniform(0.6, 0.95) if is_admin_lookalike else rng.uniform(0.2, 0.5),
        trust_src=rng.uniform(0.6, 0.95),
        trust_dst=rng.uniform(0.1, 0.4) if (is_admin_lookalike and verb == Verb.CONNECT) else rng.uniform(0.6, 0.9),
        is_egress=1.0 if (is_admin_lookalike and verb == Verb.CONNECT) else 0.0,
        is_elevated_exec=1.0 if (is_admin_lookalike and verb in (Verb.SPAWN, Verb.READ)) else 0.0,
        is_encoded_or_packed=1.0 if (is_admin_lookalike and rng.random() < 0.5) else 0.0,
        touches_cred=1.0 if (is_admin_lookalike and verb == Verb.AUTH) else 0.0,
        is_ai_tool_boundary=1.0 if domain == Domain.AI_AGENT_MCP else 0.0,
    )
    etype_src = EntityType.AI_AGENT if domain == Domain.AI_AGENT_MCP else EntityType.PROCESS
    etype_dst = EntityType.TOOL_MCP if domain == Domain.AI_AGENT_MCP else (
        EntityType.SOCKET if verb in (Verb.CONNECT, Verb.DNS_QUERY) else EntityType.FILE
    )
    ev = CanonicalEvent(
        src=EntityRef(src_h, etype_src, role_id=src_h % 6, criticality=rng.uniform(0.7, 1.0)),
        dst=EntityRef(dst_h, etype_dst, role_id=dst_h % 6, criticality=rng.uniform(0.7, 1.0)),
        verb=verb,
        cap=cap,
        shape=_shape(rng, high_entropy=is_admin_lookalike, encoded=is_admin_lookalike),
        timestamp=ts,
        ingest_time=ts + rng.uniform(0.0, 0.05),
        domain=domain,
        observability_confidence=1.0,
        event_id=event_id,
    )
    return LabeledEvent(ev, label=0, campaign="benign_admin" if is_admin_lookalike else "benign")


def _attack_campaign(
    rng: random.Random,
    kind: str,
    start_id: int,
    start_ts: float,
    chaff_per_step: int = 0,
    polymorphic: bool = False,
    sleep_gap_sec: float = 0.0,
) -> List[LabeledEvent]:
    """Generate a realistic multi-stage attack chain with optional mimicry chaff."""
    out: List[LabeledEvent] = []
    eid = start_id
    ts = start_ts
    base = 900_000 + rng.randrange(50_000)

    def add_chaff(target_hash: int) -> None:
        nonlocal eid, ts
        for _ in range(chaff_per_step):
            ts += rng.uniform(0.01, 0.05)
            ev = CanonicalEvent(
                src=EntityRef(target_hash, EntityType.PROCESS, role_id=1),
                dst=EntityRef(2000 + rng.randrange(50), EntityType.FILE, role_id=2),
                verb=Verb.READ,
                cap=CapabilityCoords(priv_src=0.3, priv_dst=0.3, trust_src=0.8, trust_dst=0.8),
                shape=_shape(rng),
                timestamp=ts,
                ingest_time=ts + 0.01,
                domain=Domain.OS_ENDPOINT,
                event_id=eid,
            )
            out.append(LabeledEvent(ev, label=0, campaign="chaff"))
            eid += 1

    if kind == "apt_exfil":
        # External ingress -> encoded exec -> cred access -> lateral -> exfil
        steps = [
            (base, base + 1, EntityType.SOCKET, EntityType.PROCESS, Verb.CONNECT, Domain.ENCRYPTED_NETWORK,
             CapabilityCoords(trust_src=0.05, trust_dst=0.8, is_ingress=1.0, is_encoded_or_packed=1.0), 1.0),
            (base + 1, base + 2, EntityType.PROCESS, EntityType.CREDENTIAL, Verb.ACCESS_CRED, Domain.IDENTITY_IAM,
             CapabilityCoords(priv_src=0.3, priv_dst=0.9, trust_src=0.6, trust_dst=0.95, touches_cred=1.0, is_elevated_exec=1.0), 1.3),
            (base + 2, base + 3, EntityType.PROCESS, EntityType.HOST, Verb.CONNECT, Domain.CLOUD_K8S_API,
             CapabilityCoords(priv_src=0.8, priv_dst=0.8, trust_src=0.9, trust_dst=0.9, is_lateral=1.0), 1.3),
            (base + 3, base + 4, EntityType.PROCESS, EntityType.SOCKET, Verb.EXFIL, Domain.ENCRYPTED_NETWORK,
             CapabilityCoords(priv_src=0.8, priv_dst=0.0, trust_src=0.9, trust_dst=0.0, is_egress=1.0, is_encoded_or_packed=1.0), 1.4),
        ]
    elif kind == "ai_agent_hijack":
        # Untrusted AI prompt -> MCP tool abuse -> persistence / policy mod
        steps = [
            (base, base + 1, EntityType.SOCKET, EntityType.AI_AGENT, Verb.INVOKE_TOOL, Domain.AI_AGENT_MCP,
             CapabilityCoords(trust_src=0.1, trust_dst=0.8, is_ingress=1.0, is_ai_tool_boundary=1.0), 1.2),
            (base + 1, base + 2, EntityType.AI_AGENT, EntityType.TOOL_MCP, Verb.INVOKE_TOOL, Domain.AI_AGENT_MCP,
             CapabilityCoords(trust_src=0.6, trust_dst=0.9, is_ai_tool_boundary=1.0, is_encoded_or_packed=1.0), 1.2),
            (base + 2, base + 3, EntityType.TOOL_MCP, EntityType.FILE, Verb.MODIFY_POLICY, Domain.CLOUD_K8S_API,
             CapabilityCoords(priv_src=0.4, priv_dst=0.9, trust_src=0.6, trust_dst=0.95, touches_persistence=1.0), 1.4),
        ]
    elif kind == "audit_tamper":
        steps = [
            (base, base + 1, EntityType.PROCESS, EntityType.FILE, Verb.AUDIT_TAMPER, Domain.OS_ENDPOINT,
             CapabilityCoords(priv_src=0.9, priv_dst=0.9, trust_src=0.9, trust_dst=0.9, touches_audit=1.0), 1.0),
        ]
    elif kind == "honeytoken":
        steps = [
            (base, base + 1, EntityType.PROCESS, EntityType.CREDENTIAL, Verb.ACCESS_CRED, Domain.IDENTITY_IAM,
             CapabilityCoords(priv_src=0.3, priv_dst=0.9, trust_src=0.6, trust_dst=0.95, is_honeytoken=1.0, touches_cred=1.0), 1.2),
        ]
    elif kind == "swarm_probe":
        # 10 distinct low-volume sources hitting one target
        steps = [
            (base + 100 + i, base + 999, EntityType.SOCKET, EntityType.SERVICE, Verb.CONNECT, Domain.ENCRYPTED_NETWORK,
             CapabilityCoords(trust_src=0.1, trust_dst=0.85, is_ingress=1.0, is_new_destination=1.0), 1.1)
            for i in range(10)
        ]
    else:  # "agent_burst"
        steps = [
            (base, base + 1, EntityType.PROCESS, EntityType.SOCKET, Verb.CONNECT, Domain.ENCRYPTED_NETWORK,
             CapabilityCoords(trust_src=0.2, trust_dst=0.9, is_ingress=1.0, is_encoded_or_packed=1.0), 1.0),
            (base + 1, base + 2, EntityType.PROCESS, EntityType.PROCESS, Verb.INJECT, Domain.OS_ENDPOINT,
             CapabilityCoords(priv_src=0.2, priv_dst=0.95, trust_src=0.5, trust_dst=0.95, touches_kernel_or_mem=1.0), 1.3),
            (base + 2, base + 3, EntityType.PROCESS, EntityType.CREDENTIAL, Verb.ACCESS_CRED, Domain.IDENTITY_IAM,
             CapabilityCoords(priv_src=0.9, priv_dst=0.95, touches_cred=1.0), 1.4),
        ]

    for idx, (s_id, d_id, st, dt, verb, dom, cap, crit) in enumerate(steps):
        ts += sleep_gap_sec if (idx > 0 and sleep_gap_sec > 0.0) else rng.uniform(0.005, 0.2)
        ev = CanonicalEvent(
            src=EntityRef(s_id, st, role_id=rng.randrange(6) if polymorphic else 0, criticality=crit),
            dst=EntityRef(d_id, dt, role_id=rng.randrange(6) if polymorphic else 0, criticality=crit),
            verb=verb,
            cap=cap,
            shape=_shape(rng, high_entropy=not polymorphic, encoded=not polymorphic),
            timestamp=ts,
            ingest_time=ts + (600.0 if kind == "audit_tamper" else 0.01),
            domain=dom,
            observability_confidence=0.6 if kind == "audit_tamper" else 1.0,
            event_id=eid,
        )
        out.append(LabeledEvent(ev, label=1, campaign=kind, is_attack_node=True))
        eid += 1
        if idx < len(steps) - 1 and chaff_per_step > 0:
            add_chaff(d_id)
    return out


def _seq_only_attack_campaign(
    rng: random.Random,
    kind: str,
    start_id: int,
    start_ts: float,
    host_pool: int,
) -> List[LabeledEvent]:
    """Sequential-only mimicry campaign where EVERY event's marginals match benign traffic.

    Individual ``(cap, shape, domain, verb, entity_type)`` are sampled identically to
    ``_benign_event`` (so stateless ``B0_diag_zscore`` & ``B2_simple_mlp_ae`` are
    mathematically blind!). Only causal workflow order, cross-entity hop structure,
    and micro-burst inter-arrival timing distinguish these attacks.
    """
    out: List[LabeledEvent] = []
    eid = start_id
    ts = start_ts
    chain_actor = 1000 + rng.randrange(host_pool)
    chain_mid = 2000 + rng.randrange(host_pool)
    chain_end = 2000 + rng.randrange(host_pool)

    # Normal benign workflows are strictly:
    #   (DNS_QUERY, CONNECT, READ, WRITE), (AUTH, INVOKE_TOOL, READ),
    #   (SPAWN, READ, WRITE), (FUNDS_TRANSFER, WEBHOOK_CALLBACK)
    # These stealth chains use ONLY the exact same benign verbs/features,
    # arranged in NEVER-SEEN transitions & rapid cross-entity micro-bursts!
    if kind == "seq_reversed_chain":
        plan = [
            (chain_actor, chain_mid, Verb.WRITE, 0.001),
            (chain_mid, chain_end, Verb.DNS_QUERY, 0.001),
            (chain_end, chain_actor, Verb.AUTH, 0.001),
            (chain_actor, chain_mid, Verb.CONNECT, 0.001),
        ]
    elif kind == "seq_rapid_loop":
        plan = [
            (chain_actor, chain_mid, Verb.INVOKE_TOOL, 0.0006),
            (chain_mid, chain_actor, Verb.INVOKE_TOOL, 0.0006),
            (chain_actor, chain_mid, Verb.INVOKE_TOOL, 0.0006),
            (chain_mid, chain_end, Verb.WRITE, 0.0006),
        ]
    elif kind == "seq_cred_hop":
        plan = [
            (chain_actor, chain_mid, Verb.AUTH, 0.0008),
            (chain_mid, chain_end, Verb.WRITE, 0.0008),
            (chain_end, chain_actor, Verb.DNS_QUERY, 0.0008),
        ]
    else:  # "seq_fanin_burst"
        target = 2000 + rng.randrange(host_pool)
        plan = [(1000 + (i % host_pool), target, Verb.CONNECT, 0.0005) for i in range(8)]

    for src_h, dst_h, verb, gap in plan:
        ts += gap
        b = _benign_event(rng, eid, ts, host_pool, hard_lookalike=False, forced_verb=verb, forced_src=src_h)
        ev = b.event
        # Keep EXACT benign cap, shape, domain, src_type, dst_type — only dst_h & timestamp link the chain!
        linked = CanonicalEvent(
            src=ev.src,
            dst=EntityRef(dst_h, ev.dst.entity_type, role_id=dst_h % 6, criticality=ev.dst.criticality),
            verb=ev.verb,
            cap=ev.cap,
            shape=ev.shape,
            timestamp=ts,
            ingest_time=ts + 0.005,
            domain=ev.domain,
            observability_confidence=1.0,
            event_id=eid,
        )
        out.append(LabeledEvent(linked, label=1, campaign=kind, is_attack_node=True))
        eid += 1
    return out


def generate_splits(
    *,
    seed: int = 42,
    n_train: int = 4000,
    n_calib: int = 1000,
    n_test_benign: int = 2000,
    n_attacks_per_kind: int = 4,
    host_pool: int = 64,
    chaff_per_step: int = 0,
    polymorphic: bool = False,
    calib_poison_eps: float = 0.0,
    pid_spray_count: int = 0,
    sleep_gap_sec: float = 0.0,
    hard_mode: bool = False,
    seq_only: bool = False,
) -> Dict[str, List[LabeledEvent]]:
    """Produce strictly chronological train / calib / test splits (zero leakage).

    When ``hard_mode=True``, injects realistic Markov benign workflows AND 12%
    hard benign admin/CI/backup lookalikes so stateless baselines (A1) cannot
    cheat single-event marginals.

    When ``seq_only=True``, generates pure sequential-only mimicry attacks whose
    individual ``(cap, shape, verb, domain)`` vectors are indistinguishable from
    benign traffic — exposing whether a model truly uses causal memory & timing.
    """
    rng = random.Random(seed)
    ts = 1_700_000_000.0
    eid = 0

    def _emit_benign_stream(target: List[LabeledEvent], count: int) -> None:
        nonlocal ts, eid
        if not (hard_mode or seq_only):
            for _ in range(count):
                ts += rng.uniform(0.05, 0.5)
                target.append(_benign_event(rng, eid, ts, host_pool))
                eid += 1
            return
        emitted = 0
        while emitted < count:
            wf = rng.choice(_BENIGN_WORKFLOWS)
            actor = 1000 + rng.randrange(host_pool)
            for v in wf:
                if emitted >= count:
                    break
                ts += rng.uniform(0.05, 0.4)
                target.append(
                    _benign_event(
                        rng, eid, ts, host_pool,
                        hard_lookalike=(hard_mode and not seq_only),
                        forced_verb=v,
                        forced_src=actor,
                    )
                )
                eid += 1
                emitted += 1

    train: List[LabeledEvent] = []
    _emit_benign_stream(train, n_train)

    # Gap simulating future calibration day
    ts += 3600.0
    calib: List[LabeledEvent] = []
    n_poison = int(calib_poison_eps * n_calib)
    for i in range(n_poison):
        ts += rng.uniform(0.05, 0.5)
        chain = _attack_campaign(rng, "apt_exfil", eid, ts)
        calib.append(chain[-1])
        eid += len(chain)
        ts = chain[-1].event.timestamp
    _emit_benign_stream(calib, max(0, n_calib - n_poison))

    # Gap simulating future unseen test window
    ts += 3600.0
    test: List[LabeledEvent] = []
    # Optional PID-spray DoS noise
    for p in range(pid_spray_count):
        ts += 0.001
        ev = CanonicalEvent(
            src=EntityRef(5_000_000 + p, EntityType.PROCESS, role_id=0, criticality=0.35),
            dst=EntityRef(6_000_000 + p, EntityType.FILE, role_id=0, criticality=0.35),
            verb=Verb.READ,
            cap=CapabilityCoords(priv_src=0.2, priv_dst=0.2, trust_src=0.8, trust_dst=0.8),
            shape=_shape(rng),
            timestamp=ts,
            ingest_time=ts + 0.001,
            domain=Domain.OS_ENDPOINT,
            event_id=eid,
        )
        test.append(LabeledEvent(ev, label=0, campaign="pid_spray"))
        eid += 1

    attack_kinds = (
        ["seq_reversed_chain", "seq_rapid_loop", "seq_cred_hop", "seq_fanin_burst"]
        if seq_only
        else ["apt_exfil", "ai_agent_hijack", "audit_tamper", "honeytoken", "swarm_probe", "agent_burst"]
    )
    attack_slots = sorted(rng.sample(range(max(10, n_test_benign)), min(n_test_benign, n_attacks_per_kind * len(attack_kinds))))
    kind_queue = [k for k in attack_kinds for _ in range(n_attacks_per_kind)]
    rng.shuffle(kind_queue)
    slot_map = {pos: kind_queue[i] for i, pos in enumerate(attack_slots) if i < len(kind_queue)}

    # Build test benign stream with the EXACT SAME workflow distribution as train/calib (no shift!)
    test_benign: List[LabeledEvent] = []
    _emit_benign_stream(test_benign, n_test_benign)
    for i, b_item in enumerate(test_benign):
        test.append(b_item)
        if i in slot_map:
            if seq_only:
                chain = _seq_only_attack_campaign(rng, slot_map[i], eid, b_item.event.timestamp + 0.001, host_pool)
            else:
                chain = _attack_campaign(
                    rng,
                    slot_map[i],
                    eid,
                    b_item.event.timestamp + 0.01,
                    chaff_per_step=chaff_per_step,
                    polymorphic=polymorphic,
                    sleep_gap_sec=sleep_gap_sec,
                )
            test.extend(chain)
            eid += len(chain)
            ts = max(ts, chain[-1].event.timestamp)

    return {"train": train, "calib": calib, "test": test}
