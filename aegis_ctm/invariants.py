"""Auditable symbolic invariant firewall grounded in MITRE ATT&CK, D3FEND & OWASP (v0.3).

Rules INV-001..INV-012 map directly to verified 2025-2026 breach patterns:
  - INV-001: Audit / telemetry tampering (T1562 / T1070)
  - INV-002: Honeytoken / decoy credential hit (D3-DC / D3-DH)
  - INV-003: Untrusted / AI-tool lineage reaching credential surface (T1003 / T1552)
  - INV-004: Sensitive / credential / staging taint flowing to egress (T1041 / T1567)
  - INV-005: Cross-boundary process injection or privilege jump (T1055 / T1068)
  - INV-006: Untrusted AI prompt/tool taint modifying persistence/policy (T1547 / ASI02)
  - INV-007: AI agent self-elevation / rules-file & auto-approve tampering (ASI03 / Cursor / Copilot)
  - INV-008: Persistent memory laundering & MCP tool rug pull (LLM08 / ASI06 / ASI07)
  - INV-009: CI/CD supply-chain tag repoint & log-sink secret exfil (tj-actions / Shai-Hulud / ChainDrop)
  - INV-010: Zero-staging OAuth/SaaS bulk exfil & forged session/key (Salesloft/Drift / CitrixBleed 2 / ToolShell)
  - INV-011: Recovery denial, hypervisor kill & BYOVD EDR blindness (Akira / Qilin / VMSA-2025-0004)
  - INV-012: Edge appliance tunnel/config tamper & unauthorized RMM/eBPF rootkit (Salt Typhoon / VoidLink)

Allowlist skepticism principle: valid publisher signatures or SLSA attestations
MUST NOT clear taint or suppress these invariants.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Tuple

from .schema import (
    CanonicalEvent,
    D_TAINT,
    EntityType,
    HIGH_RISK_TAINT_BITS,
    TaintBit,
    Verb,
)


@dataclass(frozen=True)
class InvariantHit:
    rule_id: str
    severity: int  # 1=low, 2=medium, 3=high, 4=critical
    attack_ref: str
    d3fend_ref: str
    rationale: str


def _has(taint: Tuple[float, ...], bit: TaintBit, thresh: float = 0.25) -> bool:
    idx = int(bit)
    return idx < len(taint) and taint[idx] >= thresh


def evaluate_invariants(
    event: CanonicalEvent,
    src_taint: Tuple[float, ...],
    dst_taint: Tuple[float, ...],
) -> List[InvariantHit]:
    """Evaluate deterministic security invariants on one transition."""
    hits: List[InvariantHit] = []
    cap = event.cap

    untrusted_src = (
        _has(src_taint, TaintBit.EXT_NET)
        or _has(src_taint, TaintBit.UNTRUSTED_CONTENT)
        or _has(src_taint, TaintBit.AI_TOOL_OUTPUT)
        or _has(src_taint, TaintBit.AI_PROMPT_SURFACE)
    )
    sensitive_src = (
        _has(src_taint, TaintBit.CRED_STORE)
        or _has(src_taint, TaintBit.MEM_OR_LSASS)
        or _has(src_taint, TaintBit.STAGING_ARCHIVE)
        or _has(src_taint, TaintBit.DELEGATED_NHI_TOKEN)
    )

    # INV-001: Audit / telemetry tampering
    if event.verb == Verb.AUDIT_TAMPER or (
        cap.touches_audit >= 0.8
        and event.verb in (Verb.DELETE, Verb.MODIFY_POLICY, Verb.WRITE)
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
    if untrusted_src and (cap.touches_cred >= 0.5 or event.verb == Verb.ACCESS_CRED):
        hits.append(
            InvariantHit(
                rule_id="INV-003",
                severity=3,
                attack_ref="T1003 / T1552 (Credential Access)",
                d3fend_ref="D3-CAC / D3-NI (Credential Access Control / Network Isolation)",
                rationale="Untrusted external or AI-tool lineage accessed credential surface.",
            )
        )

    # INV-004: Sensitive / credential taint flowing to external egress
    if sensitive_src and (cap.is_egress >= 0.5 or event.verb == Verb.EXFIL):
        hits.append(
            InvariantHit(
                rule_id="INV-004",
                severity=4,
                attack_ref="T1041 / T1567 (Exfiltration)",
                d3fend_ref="D3-NI / D3-OTF (Network Isolation / Outbound Traffic Filtering)",
                rationale="Entity tainted by credentials, memory, staging, or NHI token initiated external egress.",
            )
        )

    # INV-005: Cross-boundary process injection or privilege jump from untrusted source
    if event.verb == Verb.INJECT or (cap.priv_delta >= 0.5 and _has(src_taint, TaintBit.EXT_NET)):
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
                attack_ref="T1547 / OWASP ASI02 (Persistence via Agent Surface)",
                d3fend_ref="D3-AM / D3-EXEC (Agent Mediation / Execution Isolation)",
                rationale="AI prompt or tool-output taint reached persistence or security policy modification.",
            )
        )

    # INV-007: AI agent self-elevation / rules-file & auto-approve config tampering
    if (
        event.src.entity_type == EntityType.AI_AGENT
        or _has(src_taint, TaintBit.AI_PROMPT_SURFACE)
        or _has(src_taint, TaintBit.AI_TOOL_OUTPUT)
    ) and (
        event.dst.entity_type == EntityType.RULES_CONFIG
        or cap.is_config_or_rules_surface >= 0.5
    ) and event.verb in (Verb.WRITE, Verb.MODIFY_POLICY, Verb.DELETE):
        hits.append(
            InvariantHit(
                rule_id="INV-007",
                severity=4,
                attack_ref="OWASP ASI03 / LLM06 (IDE Rules/Config Backdoor)",
                d3fend_ref="D3-SFA / D3-EXEC (Config Integrity / Execution Isolation)",
                rationale="Agent or tainted prompt/tool modified rules, MCP config, or auto-approve policy.",
            )
        )

    # INV-008: Persistent memory / cross-agent laundering & MCP rug pull
    if cap.is_schema_hash_changed >= 0.5 or _has(dst_taint, TaintBit.SCHEMA_DRIFT):
        hits.append(
            InvariantHit(
                rule_id="INV-008",
                severity=4,
                attack_ref="OWASP ASI04 / MCP Tool Rug Pull",
                d3fend_ref="D3-SWI / D3-AM (Schema Pinning / Tool Mediation)",
                rationale="TOFU schema hash mutated on MCP tool, OAuth app, or CI workflow after initial trust.",
            )
        )
    elif (
        _has(src_taint, TaintBit.MEM_POISON_RISK)
        or _has(src_taint, TaintBit.PEER_AGENT_HOP)
    ) and (
        event.verb in (Verb.INVOKE_TOOL, Verb.EXEC, Verb.MODIFY_POLICY, Verb.EXFIL)
        or cap.is_egress >= 0.5
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-008",
                severity=3,
                attack_ref="OWASP LLM08 / ASI06 / ASI07 (Memory & Multi-Agent Laundering)",
                d3fend_ref="D3-AM / D3-NI (Memory Provenance / Agent Isolation)",
                rationale="Untrusted persistent memory or cross-agent taint drove downstream tool or egress action.",
            )
        )

    # INV-009: CI/CD supply-chain tag repoint & log-sink secret exfiltration
    if event.verb == Verb.TAG_REPOINT or _has(src_taint, TaintBit.MUTABLE_REF_SHIFT):
        hits.append(
            InvariantHit(
                rule_id="INV-009",
                severity=4,
                attack_ref="T1195.002 (CI/CD Mutable Tag Repoint / Supply Chain)",
                d3fend_ref="D3-SWI / D3-SFA (Immutable SHA Pinning)",
                rationale="Mutable CI/action tag repointed or shifted (e.g., tj-actions/reviewdog pattern).",
            )
        )
    elif sensitive_src and cap.is_log_sink_or_stdout >= 0.5:
        hits.append(
            InvariantHit(
                rule_id="INV-009",
                severity=4,
                attack_ref="T1552 / T1567 (CI Log-Sink Secret Exfiltration)",
                d3fend_ref="D3-OTF / D3-SFA (Secret Masking & Log Sink Control)",
                rationale="Credential or NHI secret taint written to CI stdout, public repo, or log sink.",
            )
        )

    # INV-010: Zero-staging OAuth/SaaS bulk exfil & forged session/key
    if _has(src_taint, TaintBit.SESSION_OR_KEY_FORGED) or _has(dst_taint, TaintBit.SESSION_OR_KEY_FORGED):
        hits.append(
            InvariantHit(
                rule_id="INV-010",
                severity=4,
                attack_ref="T1539 / T1606 (Forged Session / MachineKey Replay)",
                d3fend_ref="D3-CAC / D3-MFA (Session Binding / Credential Revocation)",
                rationale="Active token/session lacks prior matching issuance AUTH edge or origin binding.",
            )
        )
    elif (
        event.verb in (Verb.DELEGATE_OAUTH, Verb.BULK_QUERY)
        or cap.is_bulk_fanout_or_sweep >= 0.5
    ) and (
        event.src.entity_type == EntityType.OAUTH_APP
        or cap.is_oauth_or_nhi_flow >= 0.5
        or cap.is_cross_account_boundary >= 0.5
        or sensitive_src
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-010",
                severity=3,
                attack_ref="T1528 / T1119 (OAuth/NHI Bulk SaaS Extraction)",
                d3fend_ref="D3-CAC / D3-OTF (OAuth Scoping & Bulk Query Control)",
                rationale="Non-human/OAuth identity or cross-account chain executed bulk data/token sweep.",
            )
        )

    # INV-011: Recovery denial, hypervisor kill & BYOVD EDR blindness
    if (
        cap.is_backup_or_hypervisor >= 0.5
        and event.verb in (Verb.DELETE, Verb.MODIFY_POLICY, Verb.WRITE, Verb.EXEC)
    ) or _has(dst_taint, TaintBit.BACKUP_OR_EDR_TAMPER):
        hits.append(
            InvariantHit(
                rule_id="INV-011",
                severity=4,
                attack_ref="T1490 / T1486 / T1562.001 (Backup Wipe / Hypervisor Kill / BYOVD)",
                d3fend_ref="D3-BAK / D3-MVI (Immutable Backups / Driver Control)",
                rationale="Destructive or policy action targeting backup, shadow-copy, or hypervisor control plane.",
            )
        )
    elif event.verb == Verb.HEARTBEAT_LOSS and (
        _has(src_taint, TaintBit.KERNEL_MEM) or _has(dst_taint, TaintBit.KERNEL_MEM)
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-011",
                severity=4,
                attack_ref="T1562.001 (Silent BYOVD EDR Sensor Blinding)",
                d3fend_ref="D3-PA / D3-MVI (Out-of-Band Heartbeat & Driver Allowlist)",
                rationale="Sensor heartbeat vanished shortly after kernel/driver-memory operation.",
            )
        )

    # INV-012: Edge/IAM appliance tunnel/config tamper or uninventoried asset (Salt Typhoon / CDSL ADFS)
    if event.dst.entity_type in (EntityType.EDGE_APPLIANCE, EntityType.OAUTH_APP) and (
        event.verb in (Verb.MODIFY_POLICY, Verb.LISTEN, Verb.EXFIL, Verb.AUDIT_TAMPER)
        or cap.touches_persistence >= 0.5
        or cap.is_egress >= 0.5
        or event.observability_confidence < 0.7
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-012",
                severity=3,
                attack_ref="T1572 / T1040 (Edge Appliance Tunnel / Config Tamper)",
                d3fend_ref="D3-NI / D3-PA (Edge Baseline Verification & Out-of-Band Flow Audit)",
                rationale="High-value closed edge appliance showed policy, listener, egress, or visibility anomaly.",
            )
        )

    # ---------------- v0.4 Indian BFSI / Payment-Rail / Mobile Fraud ----------------

    # INV-013: Android Sideload -> Accessibility / Notification / LSPosed Takeover
    if (
        event.verb == Verb.GRANT_ACCESSIBILITY
        or cap.is_accessibility_or_notif_hook >= 0.5
        or (
            (event.dst.entity_type == EntityType.MOBILE_DEVICE or event.src.entity_type == EntityType.MOBILE_DEVICE)
            and (_has(src_taint, TaintBit.SIDELOADED_APK) or _has(dst_taint, TaintBit.SIDELOADED_APK))
            and (cap.touches_cred >= 0.5 or event.verb in (Verb.FUNDS_TRANSFER, Verb.READ, Verb.EXFIL))
        )
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-013",
                severity=4,
                attack_ref="T1453 / T1417 (CyberDakait / Party MaaS / RTO APK Takeover)",
                d3fend_ref="D3-PA / D3-MFA (Accessibility Guard & SIM/App Binding)",
                rationale="Sideloaded APK or accessibility/notification hook targeted mobile banking or OTP flow.",
            )
        )

    # INV-014: Mule Pass-Through Fan-In -> Fan-Out & Sub-Threshold Split Burst
    if (
        event.verb == Verb.FUNDS_TRANSFER
        and (_has(src_taint, TaintBit.DORMANCY_BROKEN) or cap.is_dormant_reactivation >= 0.5)
        and (_has(src_taint, TaintBit.SUBTHRESHOLD_SPLIT) or cap.is_split_under_threshold >= 0.5)
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-014",
                severity=3,
                attack_ref="MuleHunter / I4C Layer-1->2->3 (Rapid Mule Layering)",
                d3fend_ref="D3-OTF / D3-CAC (Velocity Hold & HITL Review)",
                rationale="Dormant account reactivated with rapid sub-threshold split outbound transfer pattern.",
            )
        )

    # INV-015: Maker-Checker / Corporate Portal Bypass (e.g., BoM MahaPay)
    if cap.is_maker_checker_bypassed >= 0.5 or _has(src_taint, TaintBit.MAKER_CHECKER_MISSING):
        hits.append(
            InvariantHit(
                rule_id="INV-015",
                severity=4,
                attack_ref="T1078 / MahaPay Pattern (Maker-Checker Bypass)",
                d3fend_ref="D3-CAC / D3-MFA (Dual Control & Segregation of Duties)",
                rationale="Privileged payment/portal action executed without required maker-checker dual approval.",
            )
        )

    # INV-016: Leaked-Cert / Test-Env Unauthorized Payout API (Pay Fin / Omniware / Razorpay test-env)
    if (
        cap.is_test_env_to_prod_rail >= 0.5
        or _has(src_taint, TaintBit.CERT_OR_TEST_ENV_LEAK)
    ) and (
        event.dst.entity_type == EntityType.PAYMENT_RAIL
        or event.verb in (Verb.FUNDS_TRANSFER, Verb.CONNECT, Verb.BULK_QUERY)
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-016",
                severity=4,
                attack_ref="T1552 / T1190 (Test-Env or Leaked-Cert Payout API Abuse)",
                d3fend_ref="D3-NI / D3-CAC (Strict Env Isolation & mTLS Rotation)",
                rationale="Staging/test credential or leaked certificate attempted call to production payment rail.",
            )
        )

    # INV-017: Unsigned / Unverified Payment Webhook (CVE-2026-11575 PhonePe pattern)
    if (
        event.verb == Verb.WEBHOOK_CALLBACK
        or event.dst.entity_type == EntityType.WEBHOOK_ENDPOINT
    ) and (cap.is_webhook_sig_unverified >= 0.5 or _has(src_taint, TaintBit.UNSIGNED_WEBHOOK)):
        hits.append(
            InvariantHit(
                rule_id="INV-017",
                severity=4,
                attack_ref="CVE-2026-11575 / Forged Webhook Credit",
                d3fend_ref="D3-SWI / D3-OTF (Strict HMAC/X-VERIFY Validation)",
                rationale="Payment webhook accepted or invoked with missing/empty/invalid signature verification.",
            )
        )

    # INV-018: TOCTOU Concurrent Double-Credit / Missing Idempotency Race
    if cap.is_idempotency_missing_or_dup >= 0.5 and event.verb in (
        Verb.FUNDS_TRANSFER,
        Verb.WEBHOOK_CALLBACK,
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-018",
                severity=3,
                attack_ref="CWE-362 / API6 (TOCTOU Payment Race / Duplicate Credit)",
                d3fend_ref="D3-SWI (Atomic Idempotency Key Locking)",
                rationale="Payment transfer or webhook lacked unique idempotency protection or hit duplicate order race.",
            )
        )

    # INV-019: Switch / CBS Reconciliation Mismatch & Vendor Isolation Breach (C-Edge / UCO IMPS)
    if event.verb == Verb.RECON_MISMATCH or (
        event.dst.entity_type == EntityType.PAYMENT_RAIL
        and event.src.entity_type in (EntityType.CI_WORKFLOW, EntityType.EDGE_APPLIANCE, EntityType.OAUTH_APP)
        and (cap.is_cross_account_boundary >= 0.5 or _has(src_taint, TaintBit.MUTABLE_REF_SHIFT))
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-019",
                severity=4,
                attack_ref="UCO IMPS / C-Edge Vendor Switch Pattern (Recon / Isolation Breach)",
                d3fend_ref="D3-NI / D3-PA (Switch-CBS Reconciliation & ASP Isolation)",
                rationale="Switch/CBS reconciliation mismatch or third-party/vendor entity bridged into protected payment rail.",
            )
        )

    # INV-020: OTP-Less AePS / Post-SIM-Swap Rapid Cash-Out & Unapproved PAM Break-Glass
    if event.verb == Verb.PAM_BREAKGLASS and cap.is_maker_checker_bypassed >= 0.5:
        hits.append(
            InvariantHit(
                rule_id="INV-020",
                severity=4,
                attack_ref="RBI IT-Gov PAM / T1078 (Unapproved Break-Glass Privilege)",
                d3fend_ref="D3-CAC / D3-MFA (JIT Approval & Session Recording)",
                rationale="PAM break-glass session executed without dual approval / ticket binding.",
            )
        )
    elif (
        _has(src_taint, TaintBit.SIM_OR_BIOMETRIC_EVENT)
        and event.verb == Verb.FUNDS_TRANSFER
        and (cap.is_new_destination >= 0.5 or cap.is_split_under_threshold >= 0.5)
    ):
        hits.append(
            InvariantHit(
                rule_id="INV-020",
                severity=3,
                attack_ref="AePS Clone / SIM-Swap ATO (Post-Auth Velocity Anomaly)",
                d3fend_ref="D3-MFA / D3-OTF (SIM-Swap Cool-Off & Step-Up Auth)",
                rationale="Rapid funds transfer to new or split destination immediately after SIM-swap/biometric event.",
            )
        )

    return hits


def has_high_risk_taint(taint: Tuple[float, ...], thresh: float = 0.5) -> bool:
    """True ONLY for high-risk bits (fixes benign pinning & calib freeze explosion)."""
    for idx in HIGH_RISK_TAINT_BITS:
        if idx < len(taint) and taint[idx] >= thresh:
            return True
    return False


def blocks_baseline_update(
    hits: List[InvariantHit],
    src_taint: Tuple[float, ...],
    energy: float,
    guard_threshold: float,
    dst_taint: Tuple[float, ...] = (),
) -> bool:
    """Adaptation firewall: returns True if event MUST NOT update baseline or calibration."""
    if hits:
        return True
    if energy > guard_threshold:
        return True
    if has_high_risk_taint(src_taint, 0.5) or has_high_risk_taint(dst_taint, 0.5):
        return True
    return False
