"""Canonical OCSF-aligned capability-boundary event schema for Aegis-CTM.

Zero external dependencies so this schema runs natively on constrained edge/ARM64
environments and serves as the stable contract across Phases 1-5.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional, Tuple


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


class TaintBit(IntEnum):
    """Canonical 16-bit semantic causal taint lattice."""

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


class Decision(IntEnum):
    AUTO_CLOSE = 0
    DEFER_ENRICH = 1
    CONTAIN_RECOMMEND = 2


class SeverityTier(IntEnum):
    """Five-level dynamic incident severity driving elastic compute/memory/response."""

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
    """Active feedback signal requesting dynamic sensor capture granularity."""

    COARSE = 0
    STANDARD = 1
    DETAILED = 2
    FULL = 3
    CAPTURE_ALL = 4


class Domain(IntEnum):
    """Unified multi-domain defense surfaces lifted into one capability manifold."""

    OS_ENDPOINT = 0
    ENCRYPTED_NETWORK = 1
    IDENTITY_IAM = 2
    CLOUD_K8S_API = 3
    AI_AGENT_MCP = 4
    OT_ICS_IOT_MOBILE = 5
    SUPPLY_CHAIN_CICD = 6
    INSIDER_LOTL = 7
    SOCIAL_FINANCIAL = 8


@dataclass(frozen=True)
class EntityRef:
    """Hashed, privacy-preserving entity reference with structural role and criticality."""

    key_hash: int  # 64-bit stable hash of canonical entity ID
    entity_type: EntityType
    role_id: int = 0  # Archetype prior ID (e.g., web_server, shell, cron, mcp_client)
    criticality: float = 1.0  # [0.25, 1.50] e.g., sandbox=0.35, IdP/DB/AI-orch=1.40


@dataclass(frozen=True)
class CapabilityCoords:
    """Invariant security-boundary coordinates (16 floats, syntax/hash invariant)."""

    priv_src: float = 0.0  # [0, 1] 0=untrusted/guest, 1=root/SYSTEM/kernel
    priv_dst: float = 0.0
    trust_src: float = 0.0  # [0, 1] 0=external internet, 1=core internal vault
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
        )

    @property
    def priv_delta(self) -> float:
        return self.priv_dst - self.priv_src

    @property
    def crosses_trust_boundary(self) -> bool:
        return abs(self.trust_dst - self.trust_src) >= 0.5


@dataclass(frozen=True)
class CanonicalEvent:
    """Single streaming OCSF-aligned event consumed by Aegis-CTM."""

    src: EntityRef
    dst: EntityRef
    verb: Verb
    cap: CapabilityCoords
    shape: Tuple[float, ...] = field(default_factory=tuple)  # Fixed-budget non-LLM bytes/entropy features
    timestamp: float = 0.0  # Sensor-reported event time (seconds)
    ingest_time: Optional[float] = None  # Receiver monotonic clock for dual-clock tamper detection
    domain: Domain = Domain.OS_ENDPOINT
    observability_confidence: float = 1.0  # [0, 1] 1=full telemetry, <1=missing/blind-spot gap
    event_id: int = 0

    @property
    def clock_skew_sec(self) -> float:
        if self.ingest_time is None:
            return 0.0
        return self.ingest_time - self.timestamp
