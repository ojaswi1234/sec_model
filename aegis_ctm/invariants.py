"""Auditable symbolic invariant firewall grounded in MITRE ATT&CK / D3FEND.

Provides:
1. Immutable safety floor (cannot be poisoned or erased by online adaptation).
2. Explainable ATT&CK tactic/technique + D3FEND countermeasure mappings.
3. Adaptation firewall flag blocking tainted/suspicious events from baseline updates.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from .schema import CanonicalEvent, TaintBit, Verb


@dataclass(frozen=True)
class InvariantHit:
    rule_id: str
    severity: int  # 1=low, 2=medium, 3=high, 4=critical
    attack_ref: str  # MITRE ATT&CK reference
    d3fend_ref: str  # MITRE D3FEND countermeasure hint
    rationale: str


def _has(taint: Tuple[float, ...], bit: TaintBit, thresh: float = 0.25) -> bool:
    return int(bit) < len(taint) and taint[int(bit)] >= thresh


def evaluate_invariants(
    event: CanonicalEvent,
    src_taint: Tuple[float, ...],
    dst_taint: Tuple[float, ...],
) -> List[InvariantHit]:
    """Evaluate deterministic security invariants on one transition."""
    hits: List[InvariantHit] = []
    cap = event.cap

    # INV-001: Audit / telemetry tampering
    if event.verb == Verb.AUDIT_TAMPER or cap.touches_audit >= 0.8 and event.verb in (
        Verb.DELETE,
        Verb.MODIFY_POLICY,
        Verb.WRITE,
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-001",
                severity=4,
                attack_ref="T1562 / T1070 (Impair Defenses / Indicator Removal)",
                d3fend_ref="D3-PA / D3-SFA (Process & System File Analysis)",
                rationale="Direct modification or deletion targeting audit/logging surface.",
            )
        )

    # INV-002: Honeytoken / decoy credential interaction
    if cap.is_honeytoken >= 0.5 or _has(src_taint, TaintBit.HONEYTOKEN):
        hits.append(
            InvariantHit(
                rule_id="INV-002",
                severity=4,
                attack_ref="T1078 / T1003 (Valid Accounts / Credential Access)",
                d3fend_ref="D3-DC / D3-DH (Decoy Credentials / Honeytoken)",
                rationale="Interaction with decoy/honeytoken asset indicating probing or compromise.",
            )
        )

    # INV-003: Untrusted external / AI-tool lineage reaching credential store
    if (
        _has(src_taint, TaintBit.EXT_NET)
        or _has(src_taint, TaintBit.UNTRUSTED_CONTENT)
        or _has(src_taint, TaintBit.AI_TOOL_OUTPUT)
    ) and (cap.touches_cred >= 0.5 or event.verb == Verb.ACCESS_CRED):
        hits.append(
            InvariantHit(
                rule_id="INV-003",
                severity=3,
                attack_ref="T1003 / T1552 (Credential Access)",
                d3fend_ref="D3-CAC / D3-NI (Credential Access Control / Network Isolation)",
                rationale="Process carrying untrusted external or AI-tool taint accessed credential surface.",
            )
        )

    # INV-004: Sensitive / credential taint flowing to external egress
    if (
        _has(src_taint, TaintBit.CRED_STORE)
        or _has(src_taint, TaintBit.MEM_OR_LSASS)
        or _has(src_taint, TaintBit.STAGING_ARCHIVE)
    ) and (cap.is_egress >= 0.5 or event.verb == Verb.EXFIL):
        hits.append(
            InvariantHit(
                rule_id="INV-004",
                severity=4,
                attack_ref="T1041 / T1567 (Exfiltration)",
                d3fend_ref="D3-NI / D3-OTF (Network Isolation / Outbound Traffic Filtering)",
                rationale="Entity tainted by credential, memory, or staging access initiated external egress.",
            )
        )

    # INV-005: Cross-boundary process injection or privilege jump from untrusted source
    if (
        event.verb == Verb.INJECT
        or (cap.priv_delta >= 0.5 and _has(src_taint, TaintBit.EXT_NET))
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-005",
                severity=3,
                attack_ref="T1055 / T1068 (Process Injection / Privilege Escalation)",
                d3fend_ref="D3-MVI / D3-PSA (Memory Verification / Process Spawn Analysis)",
                rationale="Untrusted lineage attempted injection or sharp privilege escalation jump.",
            )
        )

    # INV-006: Untrusted AI prompt/tool output crossing into policy/persistence surface
    if (
        _has(src_taint, TaintBit.AI_PROMPT_SURFACE)
        or _has(src_taint, TaintBit.AI_TOOL_OUTPUT)
    ) and (cap.touches_persistence >= 0.5 or event.verb == Verb.MODIFY_POLICY):
        hits.append(
            InvariantHit(
                rule_id="INV-006",
                severity=3,
                attack_ref="T1547 / AI Tool Abuse (Persistence via Agent Surface)",
                d3fend_ref="D3-AM / D3-EXEC (Agent Mediation / Execution Isolation)",
                rationale="AI prompt or tool-output taint reached persistence or security policy modification.",
            )
        )

    return hits


def blocks_baseline_update(
    hits: List[InvariantHit],
    src_taint: Tuple[float, ...],
    energy: float,
    guard_threshold: float,
) -> bool:
    """Adaptation firewall: returns True if event MUST NOT update baseline or calibration."""
    if hits:
        return True
    if energy > guard_threshold:
        return True
    if any(t >= 0.5 for t in src_taint):
        return True
    return False
