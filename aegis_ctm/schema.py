"""Canonical OCSF-aligned capability-boundary event schema for Aegis-CTM (v0.4).

Adds Indian BFSI / payment-rail / UPI / IMPS / AePS / Android APK / webhook /
maker-checker / mule-network / RBI RAAI 2026 governance ontology while staying
zero-dependency and strictly bounded.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional, Tuple

D_CAP = 32
D_SHAPE = 20
D_TAINT = 32
N_VERBS = 28
N_ENTITY_TYPES = 20
N_DOMAINS = 10


class EntityType(IntEnum):
    PROCESS = 0
    FILE = 1
    SOCKET = 2
    USER = 3
    CREDENTIAL = 4
    SERVICE = 5
    AI_AGENT = 6
    TOOL_MCP = 7
    HOST = 8
    REGISTRY = 9
    # v0.3 AI / Cloud / CI / Edge
    MEMORY_STORE = 10
    RULES_CONFIG = 11
    LLM_GATEWAY = 12
    OAUTH_APP = 13
    CI_WORKFLOW = 14
    EDGE_APPLIANCE = 15
    # v0.4 Indian BFSI / Payment-Rail / Mobile Fraud
    PAYMENT_RAIL = 16      # UPI / IMPS / NEFT / RTGS / AePS / CBS / Switch
    BANK_ACCOUNT = 17      # Keyed-hashed account / VPA / wallet / merchant ID
    WEBHOOK_ENDPOINT = 18  # Payment gateway webhook / callback handler
    MOBILE_DEVICE = 19     # Android/iOS client device (APK / accessibility / SIM)


class Verb(IntEnum):
    EXEC = 0
    READ = 1
    WRITE = 2
    CONNECT = 3
    LISTEN = 4
    AUTH = 5
    ELEVATE = 6
    INJECT = 7
    INVOKE_TOOL = 8
    DELETE = 9
    MODIFY_POLICY = 10
    DNS_QUERY = 11
    AUDIT_TAMPER = 12
    SPAWN = 13
    EXFIL = 14
    ACCESS_CRED = 15
    # v0.3
    DELEGATE_OAUTH = 16
    ASSUME_ROLE = 17
    PUBLISH_ARTIFACT = 18
    BULK_QUERY = 19
    TAG_REPOINT = 20
    HEARTBEAT_LOSS = 21
    # v0.4 Indian BFSI / Payment-Rail / Mobile Fraud
    FUNDS_TRANSFER = 22
    WEBHOOK_CALLBACK = 23
    GRANT_ACCESSIBILITY = 24
    SIM_OR_BIOMETRIC_AUTH = 25
    RECON_MISMATCH = 26
    PAM_BREAKGLASS = 27


class TaintBit(IntEnum):
    """Canonical 32-bit semantic causal taint lattice."""

    EXT_NET = 0
    UNTRUSTED_CONTENT = 1
    LOW_PRIV = 2
    CRED_STORE = 3
    MEM_OR_LSASS = 4
    PERSISTENCE = 5
    KERNEL_MEM = 6
    AI_PROMPT_SURFACE = 7
    AI_TOOL_OUTPUT = 8
    AUDIT_LOG = 9
    ENCODED_PAYLOAD = 10
    LATERAL_HOP = 11
    STAGING_ARCHIVE = 12
    EXFIL_CHANNEL = 13
    POLICY_MODIFIED = 14
    HONEYTOKEN = 15
    # v0.3
    MEM_POISON_RISK = 16
    RULES_TAMPERED = 17
    SCHEMA_DRIFT = 18
    PEER_AGENT_HOP = 19
    MUTABLE_REF_SHIFT = 20
    DELEGATED_NHI_TOKEN = 21
    SESSION_OR_KEY_FORGED = 22
    BACKUP_OR_EDR_TAMPER = 23
    # v0.4 Indian BFSI (context vs high-risk carefully separated!)
    SIDELOADED_APK = 24          # context
    DORMANCY_BROKEN = 25         # context
    SUBTHRESHOLD_SPLIT = 26      # context
    SIM_OR_BIOMETRIC_EVENT = 27  # context
    ANDROID_A11Y_HOOK = 28       # HIGH_RISK
    MAKER_CHECKER_MISSING = 29   # HIGH_RISK
    CERT_OR_TEST_ENV_LEAK = 30   # HIGH_RISK
    UNSIGNED_WEBHOOK = 31        # HIGH_RISK


HIGH_RISK_TAINT_BITS = frozenset(
    {
        int(TaintBit.CRED_STORE),
        int(TaintBit.MEM_OR_LSASS),
        int(TaintBit.PERSISTENCE),
        int(TaintBit.KERNEL_MEM),
        int(TaintBit.AUDIT_LOG),
        int(TaintBit.HONEYTOKEN),
        int(TaintBit.POLICY_MODIFIED),
        int(TaintBit.MEM_POISON_RISK),
        int(TaintBit.RULES_TAMPERED),
        int(TaintBit.SCHEMA_DRIFT),
        int(TaintBit.MUTABLE_REF_SHIFT),
        int(TaintBit.DELEGATED_NHI_TOKEN),
        int(TaintBit.SESSION_OR_KEY_FORGED),
        int(TaintBit.BACKUP_OR_EDR_TAMPER),
        # v0.4 high-risk BFSI bits (keeps retail UPI benign traffic unpinned!)
        int(TaintBit.ANDROID_A11Y_HOOK),
        int(TaintBit.MAKER_CHECKER_MISSING),
        int(TaintBit.CERT_OR_TEST_ENV_LEAK),
        int(TaintBit.UNSIGNED_WEBHOOK),
    }
)


class Decision(IntEnum):
    AUTO_CLOSE = 0
    DEFER_ENRICH = 1
    CONTAIN_RECOMMEND = 2


class AutonomyMode(IntEnum):
    """RBI RAAI 2026 governance tiers."""

    HOTL = 0  # Human-on-the-loop (S0-S1 monitoring)
    HITL = 1  # Human-in-the-loop BEFORE customer account freeze/block (S2-S3)
    HIC = 2   # Human-in-command kill-switch oversight (S4)


class SeverityTier(IntEnum):
    S0_AMBIENT = 0
    S1_WATCH = 1
    S2_ELEVATED = 2
    S3_HIGH = 3
    S4_CRITICAL = 4


class ComputeDepth(IntEnum):
    FAST_PATH = 0
    STANDARD = 1
    STANDARD_PLUS = 2
    DEEP = 3
    FORENSIC_MAX = 4


class SensingDemand(IntEnum):
    COARSE = 0
    STANDARD = 1
    DETAILED = 2
    FULL = 3
    CAPTURE_ALL = 4


class Domain(IntEnum):
    OS_ENDPOINT = 0
    ENCRYPTED_NETWORK = 1
    IDENTITY_IAM = 2
    CLOUD_K8S_API = 3
    AI_AGENT_MCP = 4
    OT_ICS_IOT_MOBILE = 5
    SUPPLY_CHAIN_CICD = 6
    INSIDER_LOTL = 7
    SOCIAL_FINANCIAL = 8
    PAYMENT_RAIL_BFSI = 9  # v0.4: UPI / IMPS / NEFT / RTGS / AePS / CBS / Switches


@dataclass(frozen=True)
class EntityRef:
    key_hash: int
    entity_type: EntityType
    role_id: int = 0
    criticality: float = 1.0
    schema_hash: int = 0


@dataclass(frozen=True)
class CapabilityCoords:
    """Invariant security-boundary coordinates (32 floats)."""

    priv_src: float = 0.0
    priv_dst: float = 0.0
    trust_src: float = 0.0
    trust_dst: float = 0.0
    is_egress: float = 0.0
    is_ingress: float = 0.0
    is_lateral: float = 0.0
    touches_cred: float = 0.0
    touches_persistence: float = 0.0
    touches_kernel_or_mem: float = 0.0
    touches_audit: float = 0.0
    is_ai_tool_boundary: float = 0.0
    is_honeytoken: float = 0.0
    is_new_destination: float = 0.0
    is_elevated_exec: float = 0.0
    is_encoded_or_packed: float = 0.0
    # v0.3
    is_config_or_rules_surface: float = 0.0
    is_memory_store_rw: float = 0.0
    is_schema_hash_changed: float = 0.0
    is_oauth_or_nhi_flow: float = 0.0
    is_cross_account_boundary: float = 0.0
    is_bulk_fanout_or_sweep: float = 0.0
    is_backup_or_hypervisor: float = 0.0
    is_log_sink_or_stdout: float = 0.0
    # v0.4 Indian BFSI / Payment-Rail / Mobile Fraud
    is_sideloaded_or_unverified_apk: float = 0.0
    is_accessibility_or_notif_hook: float = 0.0
    is_dormant_reactivation: float = 0.0
    is_split_under_threshold: float = 0.0
    is_maker_checker_bypassed: float = 0.0
    is_test_env_to_prod_rail: float = 0.0
    is_webhook_sig_unverified: float = 0.0
    is_idempotency_missing_or_dup: float = 0.0

    def as_tuple(self) -> Tuple[float, ...]:
        return (
            self.priv_src,
            self.priv_dst,
            self.trust_src,
            self.trust_dst,
            self.is_egress,
            self.is_ingress,
            self.is_lateral,
            self.touches_cred,
            self.touches_persistence,
            self.touches_kernel_or_mem,
            self.touches_audit,
            self.is_ai_tool_boundary,
            self.is_honeytoken,
            self.is_new_destination,
            self.is_elevated_exec,
            self.is_encoded_or_packed,
            self.is_config_or_rules_surface,
            self.is_memory_store_rw,
            self.is_schema_hash_changed,
            self.is_oauth_or_nhi_flow,
            self.is_cross_account_boundary,
            self.is_bulk_fanout_or_sweep,
            self.is_backup_or_hypervisor,
            self.is_log_sink_or_stdout,
            self.is_sideloaded_or_unverified_apk,
            self.is_accessibility_or_notif_hook,
            self.is_dormant_reactivation,
            self.is_split_under_threshold,
            self.is_maker_checker_bypassed,
            self.is_test_env_to_prod_rail,
            self.is_webhook_sig_unverified,
            self.is_idempotency_missing_or_dup,
        )

    @property
    def priv_delta(self) -> float:
        return self.priv_dst - self.priv_src

    @property
    def crosses_trust_boundary(self) -> bool:
        return abs(self.trust_dst - self.trust_src) >= 0.5


@dataclass(frozen=True)
class CanonicalEvent:
    src: EntityRef
    dst: EntityRef
    verb: Verb
    cap: CapabilityCoords
    shape: Tuple[float, ...] = field(default_factory=tuple)
    timestamp: float = 0.0
    ingest_time: Optional[float] = None
    domain: Domain = Domain.OS_ENDPOINT
    observability_confidence: float = 1.0
    ntp_offset_ms: Optional[float] = None  # NIC/NPL NTP health (CERT-In)
    event_id: int = 0

    @property
    def clock_skew_sec(self) -> float:
        if self.ingest_time is None:
            return 0.0
        return self.ingest_time - self.timestamp
