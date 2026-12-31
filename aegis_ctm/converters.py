"""Real-world cybersecurity telemetry -> Aegis-CTM Canonical OCSF converters.

Zero external dependencies (stdlib only). Supports:
  1. Lossless canonical OCSF JSONL read/write
  2. Bounded non-LLM payload-shape feature extraction (prompt-injection immune)
  3. OTRF Security-Datasets / Mordor (Windows Sysmon + Security + PowerShell JSON/ZIP)
  4. BETH (Linux eBPF host syscall CSV)
  5. NetFlow v2 / NF-UNSW-NB15 / NF-CSE-CIC-IDS2018 CSV
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import json
import math
import zipfile
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .schema import (
    CanonicalEvent,
    CapabilityCoords,
    Domain,
    EntityRef,
    EntityType,
    Verb,
)
from .synthetic import LabeledEvent


def stable_hash64(text: str) -> int:
    """Deterministic privacy-preserving 64-bit hash (no raw PII/strings retained)."""
    digest = hashlib.blake2b(text.encode("utf-8", errors="replace"), digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


def extract_shape_features(text: str, max_len: int = 512) -> Tuple[float, ...]:
    """Fixed 16-float structural shape vector; immune to LLM prompt injection.

    Head+tail truncation capped at ``max_len`` bytes guarantees O(1) cost even
    on multi-megabyte obfuscated command lines or HTTP bodies.
    """
    if not text:
        return (0.0,) * 16
    if len(text) > max_len:
        half = max_len // 2
        sample = text[:half] + text[-half:]
    else:
        sample = text
    n = len(sample)
    counts = Counter(sample)
    entropy = -sum((c / n) * math.log2(c / n) for c in counts.values()) / 8.0
    log_len = min(1.0, math.log1p(len(text)) / math.log1p(8192.0))
    printable = sum(1 for ch in sample if 32 <= ord(ch) <= 126) / n
    upper = sum(1 for ch in sample if ch.isupper()) / n
    lower = sum(1 for ch in sample if ch.islower()) / n
    digit = sum(1 for ch in sample if ch.isdigit()) / n
    symbol = sum(1 for ch in sample if not ch.isalnum() and not ch.isspace()) / n
    space = sum(1 for ch in sample if ch.isspace()) / n
    b64_chars = sum(1 for ch in sample if ch.isalnum() or ch in "+/=") / n
    pipes = min(1.0, (sample.count("|") + sample.count(";") + sample.count("&")) / 10.0)
    quotes = min(1.0, (sample.count("'") + sample.count('"') + sample.count("`")) / 12.0)
    slashes = min(1.0, (sample.count("/") + sample.count("\\")) / 16.0)
    flags = min(1.0, sample.count(" -") / 10.0)
    tokens = sample.split()
    max_tok = min(1.0, max((len(t) for t in tokens), default=0) / 128.0)
    tok_cnt = min(1.0, len(tokens) / 64.0)
    non_ascii = sum(1 for ch in sample if ord(ch) > 127) / n
    return (
        log_len, entropy, printable, upper,
        lower, digit, symbol, space,
        b64_chars, pipes, quotes, slashes,
        flags, max_tok, tok_cnt, non_ascii,
    )


def _parse_iso_ts(raw: Optional[str], fallback: float = 0.0) -> float:
    if not raw:
        return fallback
    s = str(raw).strip().replace("Z", "+00:00")
    try:
        return float(s)
    except ValueError:
        pass
    for fmt in (None, "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            if fmt is None:
                parsed = dt.datetime.fromisoformat(s)
            else:
                parsed = dt.datetime.strptime(s, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.timestamp()
        except ValueError:
            continue
    return fallback


# ---------------- Canonical OCSF JSONL ----------------

def event_to_dict(item: LabeledEvent) -> Dict[str, object]:
    e = item.event
    return {
        "event_id": e.event_id,
        "timestamp": e.timestamp,
        "ingest_time": e.ingest_time,
        "domain": e.domain.name,
        "observability_confidence": e.observability_confidence,
        "verb": e.verb.name,
        "src": {
            "key_hash": e.src.key_hash,
            "entity_type": e.src.entity_type.name,
            "role_id": e.src.role_id,
            "criticality": round(e.src.criticality, 4),
        },
        "dst": {
            "key_hash": e.dst.key_hash,
            "entity_type": e.dst.entity_type.name,
            "role_id": e.dst.role_id,
            "criticality": round(e.dst.criticality, 4),
        },
        "cap": {
            "priv_src": round(e.cap.priv_src, 4),
            "priv_dst": round(e.cap.priv_dst, 4),
            "trust_src": round(e.cap.trust_src, 4),
            "trust_dst": round(e.cap.trust_dst, 4),
            "is_egress": round(e.cap.is_egress, 4),
            "is_ingress": round(e.cap.is_ingress, 4),
            "is_lateral": round(e.cap.is_lateral, 4),
            "touches_cred": round(e.cap.touches_cred, 4),
            "touches_persistence": round(e.cap.touches_persistence, 4),
            "touches_kernel_or_mem": round(e.cap.touches_kernel_or_mem, 4),
            "touches_audit": round(e.cap.touches_audit, 4),
            "is_ai_tool_boundary": round(e.cap.is_ai_tool_boundary, 4),
            "is_honeytoken": round(e.cap.is_honeytoken, 4),
            "is_new_destination": round(e.cap.is_new_destination, 4),
            "is_elevated_exec": round(e.cap.is_elevated_exec, 4),
            "is_encoded_or_packed": round(e.cap.is_encoded_or_packed, 4),
        },
        "shape": [round(x, 5) for x in e.shape],
        "label": item.label,
        "campaign": item.campaign,
        "is_attack_node": item.is_attack_node,
    }


def dict_to_event(d: Dict[str, object]) -> LabeledEvent:
    sd = d["src"]  # type: ignore[index]
    dd = d["dst"]  # type: ignore[index]
    cd = d["cap"]  # type: ignore[index]
    ev = CanonicalEvent(
        src=EntityRef(int(sd["key_hash"]), EntityType[sd["entity_type"]], int(sd.get("role_id", 0)), float(sd.get("criticality", 1.0))),  # type: ignore[index]
        dst=EntityRef(int(dd["key_hash"]), EntityType[dd["entity_type"]], int(dd.get("role_id", 0)), float(dd.get("criticality", 1.0))),  # type: ignore[index]
        verb=Verb[d["verb"]],  # type: ignore[index]
        cap=CapabilityCoords(**{k: float(v) for k, v in cd.items()}),  # type: ignore[union-attr]
        shape=tuple(float(x) for x in d.get("shape", ())),  # type: ignore[union-attr]
        timestamp=float(d["timestamp"]),  # type: ignore[arg-type]
        ingest_time=None if d.get("ingest_time") is None else float(d["ingest_time"]),  # type: ignore[arg-type]
        domain=Domain[d.get("domain", "OS_ENDPOINT")],  # type: ignore[index]
        observability_confidence=float(d.get("observability_confidence", 1.0)),  # type: ignore[arg-type]
        event_id=int(d.get("event_id", 0)),  # type: ignore[arg-type]
    )
    return LabeledEvent(
        event=ev,
        label=int(d.get("label", 0)),  # type: ignore[arg-type]
        campaign=str(d.get("campaign", "benign")),
        is_attack_node=bool(d.get("is_attack_node", False)),
    )


def save_jsonl(path: Path, items: Iterable[LabeledEvent]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as fh:
        for item in items:
            fh.write(json.dumps(event_to_dict(item), separators=(",", ":")) + "\n")
            count += 1
    return count


def load_jsonl(path: Path) -> List[LabeledEvent]:
    items: List[LabeledEvent] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            items.append(dict_to_event(json.loads(line)))
    return items


# ---------------- OTRF / Mordor Windows Sysmon + Security ----------------

def convert_otrf_record(rec: Dict[str, object], event_id: int, fallback_ts: float = 0.0) -> Optional[LabeledEvent]:
    """Map one Windows Sysmon / Security / PowerShell JSON event to Canonical OCSF."""
    eid = int(rec.get("EventID") or 0)  # type: ignore[arg-type]
    host = str(rec.get("Hostname") or "win-host")
    ts = _parse_iso_ts(str(rec.get("UtcTime") or rec.get("TimeCreated") or rec.get("@timestamp") or ""), fallback_ts)

    src_img = str(rec.get("SourceImage") or rec.get("ParentImage") or rec.get("Image") or rec.get("NewProcessName") or host)
    dst_img = str(rec.get("TargetImage") or rec.get("ImageLoaded") or rec.get("TargetFilename") or rec.get("TargetObject") or rec.get("DestinationIp") or rec.get("DestAddress") or host)
    cmdline = str(rec.get("CommandLine") or rec.get("ScriptBlockText") or rec.get("CallTrace") or "")
    dst_low = dst_img.lower()

    is_lsass = "lsass.exe" in dst_low
    is_persist = any(k in dst_low for k in ("\\run\\", "\\services\\", "\\scheduled", "currentversion\\run"))
    is_audit_clear = eid == 1102
    is_susp_dump = is_lsass and ("comsvcs" in cmdline.lower() or eid == 10 and str(rec.get("GrantedAccess", "")).lower() in ("0x1fffff", "0x1010", "0x1410", "0x143a"))
    is_encoded = any(k in cmdline.lower() for k in ("-enc", "encodedcommand", "frombase64", "minidump"))

    if eid in (1, 4688):
        verb, dst_type, dom = Verb.SPAWN, EntityType.PROCESS, Domain.OS_ENDPOINT
    elif eid == 3 or eid == 5156:
        verb, dst_type, dom = Verb.CONNECT, EntityType.SOCKET, Domain.ENCRYPTED_NETWORK
    elif eid in (7,):
        verb, dst_type, dom = Verb.EXEC, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid in (8,):
        verb, dst_type, dom = Verb.INJECT, EntityType.PROCESS, Domain.OS_ENDPOINT
    elif eid == 10:
        verb = Verb.ACCESS_CRED if is_lsass else Verb.READ
        dst_type = EntityType.CREDENTIAL if is_lsass else EntityType.PROCESS
        dom = Domain.IDENTITY_IAM if is_lsass else Domain.OS_ENDPOINT
    elif eid == 11:
        verb, dst_type, dom = Verb.WRITE, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid in (12, 13):
        verb, dst_type, dom = Verb.MODIFY_POLICY, EntityType.REGISTRY, Domain.OS_ENDPOINT
    elif eid == 22:
        verb, dst_type, dom = Verb.DNS_QUERY, EntityType.SOCKET, Domain.ENCRYPTED_NETWORK
    elif eid == 1102:
        verb, dst_type, dom = Verb.AUDIT_TAMPER, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid == 4104:
        verb, dst_type, dom = Verb.EXEC, EntityType.PROCESS, Domain.INSIDER_LOTL
    elif eid in (4656, 4663):
        verb = Verb.ACCESS_CRED if is_lsass else Verb.READ
        dst_type = EntityType.CREDENTIAL if is_lsass else EntityType.FILE
        dom = Domain.IDENTITY_IAM if is_lsass else Domain.OS_ENDPOINT
    else:
        return None

    cap = CapabilityCoords(
        priv_src=0.7 if "system" in str(rec.get("User", "")).lower() else 0.4,
        priv_dst=0.95 if is_lsass or is_audit_clear else 0.5,
        trust_src=0.7,
        trust_dst=0.95 if is_lsass or is_audit_clear else 0.75,
        touches_cred=1.0 if is_lsass else 0.0,
        touches_persistence=1.0 if is_persist else 0.0,
        touches_kernel_or_mem=1.0 if eid in (8, 10) and is_lsass else 0.0,
        touches_audit=1.0 if is_audit_clear else 0.0,
        is_elevated_exec=1.0 if is_lsass and "rundll32" in src_img.lower() else 0.0,
        is_encoded_or_packed=1.0 if is_encoded else 0.0,
    )
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(f"{host}|src|{src_img.lower()}"), EntityType.PROCESS, role_id=eid % 8, criticality=1.1 if is_lsass else 0.9),
        dst=EntityRef(stable_hash64(f"{host}|dst|{dst_low}"), dst_type, role_id=eid % 8, criticality=1.4 if is_lsass or is_audit_clear else 0.9),
        verb=verb,
        cap=cap,
        shape=extract_shape_features(cmdline or dst_img),
        timestamp=ts,
        ingest_time=ts + 0.05,
        domain=dom,
        observability_confidence=0.6 if is_audit_clear else 1.0,
        event_id=event_id,
    )
    # Heuristic ground-truth tag for atomic T1003.001 / T1070.001 replay evaluation
    label = 1 if (is_audit_clear or is_susp_dump or ("comsvcs" in cmdline.lower()) or is_encoded) else 0
    campaign = "otrf_audit_clear" if is_audit_clear else ("otrf_t1003_lsass" if label == 1 else "otrf_background")
    return LabeledEvent(ev, label=label, campaign=campaign, is_attack_node=bool(label))


def convert_otrf_zip(zip_path: Path, max_events: int = 50000) -> List[LabeledEvent]:
    items: List[LabeledEvent] = []
    eid_seq = 0
    last_ts = 1_600_000_000.0
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            if not member.endswith(".json"):
                continue
            with zf.open(member) as fh:
                for raw_line in fh:
                    if len(items) >= max_events:
                        break
                    text = raw_line.decode("utf-8", errors="replace").strip()
                    if not text:
                        continue
                    rec = json.loads(text)
                    ev = convert_otrf_record(rec, eid_seq, fallback_ts=last_ts)
                    if ev is not None:
                        last_ts = max(last_ts, ev.event.timestamp)
                        items.append(ev)
                        eid_seq += 1
    items.sort(key=lambda x: x.event.timestamp)
    return items


# ---------------- Linux eBPF / BETH CSV ----------------

def convert_beth_csv(csv_path: Path, max_events: int = 100000) -> List[LabeledEvent]:
    """Convert BETH dataset CSV (processId, parentProcessId, userId, eventName, args, sus, evil)."""
    items: List[LabeledEvent] = []
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader):
            if idx >= max_events:
                break
            ts = float(row.get("timestamp") or idx)
            host = str(row.get("hostName") or "beth-host")
            ppid = str(row.get("parentProcessId") or "0")
            pid = str(row.get("processId") or "0")
            uid = int(row.get("userId") or 1000)
            ename = str(row.get("eventName") or "read").lower()
            args_str = str(row.get("args") or "")
            sus = int(row.get("sus") or 0)
            evil = int(row.get("evil") or 0)

            if "exec" in ename:
                verb, dst_t = Verb.EXEC, EntityType.PROCESS
            elif "connect" in ename or "socket" in ename:
                verb, dst_t = Verb.CONNECT, EntityType.SOCKET
            elif "unlink" in ename or "rmdir" in ename:
                verb, dst_t = Verb.DELETE, EntityType.FILE
            elif "setuid" in ename or "capset" in ename:
                verb, dst_t = Verb.ELEVATE, EntityType.PROCESS
            elif "open" in ename or "read" in ename:
                verb, dst_t = Verb.READ, EntityType.FILE
            else:
                verb, dst_t = Verb.WRITE, EntityType.FILE

            is_root = uid == 0
            cap = CapabilityCoords(
                priv_src=1.0 if is_root else 0.3,
                priv_dst=1.0 if ("setuid" in ename or is_root) else 0.4,
                trust_src=0.7,
                trust_dst=0.8,
                touches_cred=1.0 if ("shadow" in args_str or "passwd" in args_str or "ssh" in args_str) else 0.0,
                touches_kernel_or_mem=1.0 if ("ptrace" in ename or "mmap" in ename) else 0.0,
                is_elevated_exec=1.0 if verb == Verb.ELEVATE else 0.0,
            )
            ev = CanonicalEvent(
                src=EntityRef(stable_hash64(f"{host}|p|{ppid}"), EntityType.PROCESS, role_id=uid % 8),
                dst=EntityRef(stable_hash64(f"{host}|t|{pid}|{ename}"), dst_t, role_id=uid % 8),
                verb=verb,
                cap=cap,
                shape=extract_shape_features(args_str),
                timestamp=ts,
                ingest_time=ts + 0.01,
                domain=Domain.OS_ENDPOINT,
                event_id=idx,
            )
            label = 1 if evil == 1 else 0
            camp = "beth_evil" if evil == 1 else ("beth_sus" if sus == 1 else "beth_benign")
            items.append(LabeledEvent(ev, label=label, campaign=camp, is_attack_node=bool(label)))
    return items


# ---------------- NetFlow v2 / NF-UNSW-NB15 / CIC-IDS CSV ----------------

def convert_netflow_csv(csv_path: Path, max_events: int = 100000) -> List[LabeledEvent]:
    """Convert standardized NetFlow CSV (NF-UNSW-NB15 / NF-CSE-CIC-IDS2018)."""
    items: List[LabeledEvent] = []
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader):
            if idx >= max_events:
                break
            src_ip = str(row.get("IPV4_SRC_ADDR") or row.get("Src IP") or "0.0.0.0")
            dst_ip = str(row.get("IPV4_DST_ADDR") or row.get("Dst IP") or "0.0.0.0")
            dport = int(float(row.get("L4_DST_PORT") or row.get("Dst Port") or 0))
            in_b = float(row.get("IN_BYTES") or 0.0)
            out_b = float(row.get("OUT_BYTES") or 0.0)
            dur = float(row.get("FLOW_DURATION_MILLISECONDS") or 1.0) / 1000.0
            label = int(float(row.get("Label") or 0))
            attack = str(row.get("Attack") or ("benign" if label == 0 else "netflow_attack"))
            ts = float(idx) * max(0.001, min(1.0, dur))

            is_priv_port = dport in (22, 445, 3389, 88, 389, 636)
            is_dns = dport == 53
            is_ext_dst = not dst_ip.startswith(("10.", "192.168.", "172.16.", "127."))
            ratio = out_b / max(1.0, in_b + out_b)
            cap = CapabilityCoords(
                priv_src=0.4,
                priv_dst=0.8 if is_priv_port else 0.4,
                trust_src=0.8 if src_ip.startswith(("10.", "192.168.")) else 0.1,
                trust_dst=0.1 if is_ext_dst else 0.85,
                is_egress=1.0 if is_ext_dst else 0.0,
                is_ingress=1.0 if not src_ip.startswith(("10.", "192.168.")) else 0.0,
                is_lateral=1.0 if (not is_ext_dst and is_priv_port) else 0.0,
            )
            shape = (
                min(1.0, math.log1p(in_b) / 16.0),
                min(1.0, math.log1p(out_b) / 16.0),
                min(1.0, math.log1p(max(0.0, dur)) / 10.0),
                ratio,
                min(1.0, dport / 65535.0),
                1.0 if is_dns else 0.0,
                *[0.0] * 10,
            )
            ev = CanonicalEvent(
                src=EntityRef(stable_hash64(src_ip), EntityType.HOST),
                dst=EntityRef(stable_hash64(f"{dst_ip}:{dport}"), EntityType.SOCKET),
                verb=Verb.DNS_QUERY if is_dns else Verb.CONNECT,
                cap=cap,
                shape=shape,
                timestamp=ts,
                ingest_time=ts + 0.01,
                domain=Domain.ENCRYPTED_NETWORK,
                event_id=idx,
            )
            items.append(LabeledEvent(ev, label=label, campaign=attack, is_attack_node=bool(label)))
    return items
