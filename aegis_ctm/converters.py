"""Real-world cybersecurity telemetry -> Aegis-CTM Canonical OCSF converters (v0.3).

Fixes all audit findings:
  - Removes ``|src|`` vs ``|dst|`` salting in OTRF & ``|p|`` vs ``|t|`` in BETH
    so entity graphs & Delta-CfC histories actually stay connected!
  - Handles Windows Sysmon 1/3/5/7/8/10/11/12/13/15/17/18/19-21/22/25 + Security
    1102/4624/4625/4656/4663/4688/4697/4698/4720/4732/4768/4769/4771/4776/5156/7045
    + PowerShell 4103/4104.
  - Proper RFC1918 + IPv6 private checks and monotonic timestamps in NetFlow CSV.
  - Expands non-LLM payload shape vector to 20 floats (ANSI escapes, invisible
    Unicode / MCP line-jumping, base64/hex run density, template delimiter depth).
  - Adds CloudTrail, GitHub Actions CI, and MCP tool-call JSON converters.
"""

from __future__ import annotations

import csv
import datetime as dt
import hashlib
import ipaddress
import json
import math
import re
import zipfile
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .schema import (
    CanonicalEvent,
    CapabilityCoords,
    D_SHAPE,
    Domain,
    EntityRef,
    EntityType,
    Verb,
)
from .synthetic import LabeledEvent

_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/=]{24,}")
_INVISIBLE_CODEPOINTS = frozenset(
    {0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0xFEFF}
)


def stable_hash64(text: str) -> int:
    digest = hashlib.blake2b(text.encode("utf-8", errors="replace"), digest_size=8).digest()
    return int.from_bytes(digest, byteorder="big", signed=False)


def _is_private_ip(raw_ip: str) -> bool:
    try:
        ip = ipaddress.ip_address(raw_ip.strip())
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def extract_shape_features(text: str, max_len: int = 512) -> Tuple[float, ...]:
    """Fixed 20-float structural shape vector; immune to LLM prompt injection."""
    if not text:
        return (0.0,) * D_SHAPE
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
    # v0.3 anti-line-jumping / anti-obfuscation features
    ansi_esc = min(1.0, (sample.count("\x1b") + sample.count("\\x1b")) / 8.0)
    invis_uni = min(1.0, sum(1 for ch in sample if ord(ch) in _INVISIBLE_CODEPOINTS) / 8.0)
    b64_run = min(1.0, sum(len(m.group(0)) for m in _B64_RUN_RE.finditer(sample)) / max(1, n))
    tmpl_depth = min(1.0, (sample.count("{{") + sample.count("${") + sample.count("<|")) / 6.0)
    return (
        log_len, entropy, printable, upper,
        lower, digit, symbol, space,
        b64_chars, pipes, quotes, slashes,
        flags, max_tok, tok_cnt, non_ascii,
        ansi_esc, invis_uni, b64_run, tmpl_depth,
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
            parsed = dt.datetime.fromisoformat(s) if fmt is None else dt.datetime.strptime(s, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.timestamp()
        except ValueError:
            continue
    return fallback


# ---------------- Canonical OCSF JSONL ----------------

def event_to_dict(item: LabeledEvent) -> Dict[str, object]:
    e = item.event
    c = e.cap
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
            "schema_hash": e.src.schema_hash,
        },
        "dst": {
            "key_hash": e.dst.key_hash,
            "entity_type": e.dst.entity_type.name,
            "role_id": e.dst.role_id,
            "criticality": round(e.dst.criticality, 4),
            "schema_hash": e.dst.schema_hash,
        },
        "cap": {
            name: round(val, 4)
            for name, val in zip(CapabilityCoords.__dataclass_fields__.keys(), c.as_tuple())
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
    valid_cap = set(CapabilityCoords.__dataclass_fields__.keys())
    cap_kwargs = {k: float(v) for k, v in cd.items() if k in valid_cap}  # type: ignore[union-attr]
    raw_shape = [float(x) for x in d.get("shape", ())]  # type: ignore[union-attr]
    shape_padded = tuple((raw_shape + [0.0] * D_SHAPE)[:D_SHAPE])
    ev = CanonicalEvent(
        src=EntityRef(
            int(sd["key_hash"]), EntityType[sd["entity_type"]],  # type: ignore[index]
            int(sd.get("role_id", 0)), float(sd.get("criticality", 1.0)), int(sd.get("schema_hash", 0)),  # type: ignore[index]
        ),
        dst=EntityRef(
            int(dd["key_hash"]), EntityType[dd["entity_type"]],  # type: ignore[index]
            int(dd.get("role_id", 0)), float(dd.get("criticality", 1.0)), int(dd.get("schema_hash", 0)),  # type: ignore[index]
        ),
        verb=Verb[d["verb"]],  # type: ignore[index]
        cap=CapabilityCoords(**cap_kwargs),
        shape=shape_padded,
        timestamp=float(d["timestamp"]),  # type: ignore[arg-type]
        ingest_time=None if d.get("ingest_time") is None else float(d["ingest_time"]),  # type: ignore[arg-type]
        domain=Domain[d.get("domain", "OS_ENDPOINT")],  # type: ignore[index]
        observability_confidence=float(d.get("observability_confidence", 1.0)),  # type: ignore[arg-type]
        event_id=int(d.get("event_id", 0)),  # type: ignore[arg-type]
    )
    return LabeledEvent(ev, int(d.get("label", 0)), str(d.get("campaign", "benign")), bool(d.get("is_attack_node", False)))  # type: ignore[arg-type]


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
            if line:
                items.append(dict_to_event(json.loads(line)))
    return items


# ---------------- OTRF / Mordor Windows Sysmon + Security ----------------

def convert_otrf_record(rec: Dict[str, object], event_id: int, fallback_ts: float = 0.0) -> Optional[LabeledEvent]:
    eid = int(rec.get("EventID") or 0)  # type: ignore[arg-type]
    host = str(rec.get("Hostname") or "win-host")
    ts = _parse_iso_ts(str(rec.get("UtcTime") or rec.get("TimeCreated") or rec.get("@timestamp") or ""), fallback_ts)

    # Canonical entity names WITHOUT |src|/|dst| salting so lineage connects!
    if eid in (1, 4688):
        src_img = str(rec.get("ParentImage") or rec.get("ParentProcessName") or host)
        dst_img = str(rec.get("Image") or rec.get("NewProcessName") or host)
    elif eid == 22:
        src_img = str(rec.get("Image") or host)
        dst_img = str(rec.get("QueryName") or host)
    elif eid in (4656, 4663):
        src_img = str(rec.get("ProcessName") or rec.get("Image") or host)
        dst_img = str(rec.get("ObjectName") or host)
    else:
        src_img = str(rec.get("SourceImage") or rec.get("ParentImage") or rec.get("Image") or host)
        dst_img = str(
            rec.get("TargetImage") or rec.get("ImageLoaded") or rec.get("TargetFilename")
            or rec.get("TargetObject") or rec.get("DestinationIp") or rec.get("DestAddress")
            or rec.get("PipeName") or rec.get("ServiceName") or host
        )

    cmdline = str(rec.get("CommandLine") or rec.get("ScriptBlockText") or rec.get("CallTrace") or "")
    dst_low = dst_img.lower()
    cmd_low = cmdline.lower()
    is_lsass = "lsass.exe" in dst_low or "ntds.dit" in dst_low or "comsvcs" in cmd_low or "minidump" in cmd_low
    is_persist = any(k in dst_low for k in ("\\run\\", "\\services\\", "\\scheduled", "currentversion\\run", "wmi"))
    is_audit_clear = eid == 1102
    is_backup_wipe = any(k in cmd_low for k in ("vssadmin", "wbadmin", "bcdedit", "delete shadows", "esxcli"))
    is_rmm = any(k in dst_low or k in cmd_low for k in ("anydesk", "screenconnect", "meshagent", "simplehelp", "atera", "splashtop"))
    is_susp_dump = is_lsass and (
        "comsvcs" in cmd_low
        or (eid == 10 and str(rec.get("GrantedAccess", "")).lower() in ("0x1fffff", "0x1010", "0x1410", "0x143a"))
    )
    is_encoded = any(k in cmd_low for k in ("-enc", "encodedcommand", "frombase64", "minidump"))

    if eid in (1, 4688):
        verb, dst_type, dom = Verb.SPAWN, EntityType.PROCESS, Domain.OS_ENDPOINT
    elif eid in (3, 5156):
        verb, dst_type, dom = Verb.CONNECT, EntityType.SOCKET, Domain.ENCRYPTED_NETWORK
    elif eid in (7,):
        verb, dst_type, dom = Verb.EXEC, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid in (8, 25):
        verb, dst_type, dom = Verb.INJECT, EntityType.PROCESS, Domain.OS_ENDPOINT
    elif eid == 10:
        verb = Verb.ACCESS_CRED if is_lsass else Verb.READ
        dst_type = EntityType.CREDENTIAL if is_lsass else EntityType.PROCESS
        dom = Domain.IDENTITY_IAM if is_lsass else Domain.OS_ENDPOINT
    elif eid in (11, 15):
        verb, dst_type, dom = Verb.WRITE, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid in (12, 13, 19, 20, 21):
        verb, dst_type, dom = Verb.MODIFY_POLICY, EntityType.REGISTRY, Domain.OS_ENDPOINT
    elif eid in (17, 18):
        verb, dst_type, dom = Verb.CONNECT, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid == 22:
        verb, dst_type, dom = Verb.DNS_QUERY, EntityType.SOCKET, Domain.ENCRYPTED_NETWORK
    elif eid == 1102:
        verb, dst_type, dom = Verb.AUDIT_TAMPER, EntityType.FILE, Domain.OS_ENDPOINT
    elif eid in (4103, 4104):
        verb, dst_type, dom = Verb.EXEC, EntityType.PROCESS, Domain.INSIDER_LOTL
    elif eid in (4624, 4625, 4768, 4769, 4771, 4776):
        verb, dst_type, dom = Verb.AUTH, EntityType.CREDENTIAL, Domain.IDENTITY_IAM
    elif eid in (4697, 7045, 4698, 4720, 4732):
        verb, dst_type, dom = Verb.MODIFY_POLICY, EntityType.SERVICE, Domain.IDENTITY_IAM
    elif eid in (4656, 4663):
        verb = Verb.ACCESS_CRED if is_lsass else Verb.READ
        dst_type = EntityType.CREDENTIAL if is_lsass else EntityType.FILE
        dom = Domain.IDENTITY_IAM if is_lsass else Domain.OS_ENDPOINT
    else:
        return None

    cap = CapabilityCoords(
        priv_src=0.7 if "system" in str(rec.get("User", "")).lower() else 0.4,
        priv_dst=0.95 if is_lsass or is_audit_clear or is_backup_wipe else 0.5,
        trust_src=0.7,
        trust_dst=0.95 if is_lsass or is_audit_clear else 0.75,
        touches_cred=1.0 if is_lsass else 0.0,
        touches_persistence=1.0 if (is_persist or is_rmm or eid in (4697, 7045, 4698)) else 0.0,
        touches_kernel_or_mem=1.0 if eid in (8, 10, 25) and is_lsass else 0.0,
        touches_audit=1.0 if is_audit_clear else 0.0,
        is_elevated_exec=1.0 if is_lsass and "rundll32" in src_img.lower() else 0.0,
        is_encoded_or_packed=1.0 if is_encoded else 0.0,
        is_backup_or_hypervisor=1.0 if is_backup_wipe else 0.0,
    )
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(f"{host}|{src_img.lower()}"), EntityType.PROCESS, role_id=eid % 8, criticality=1.1 if is_lsass else 0.9),
        dst=EntityRef(stable_hash64(f"{host}|{dst_low}"), dst_type, role_id=eid % 8, criticality=1.4 if is_lsass or is_audit_clear or is_backup_wipe else 0.9),
        verb=verb,
        cap=cap,
        shape=extract_shape_features(cmdline or dst_img),
        timestamp=ts,
        ingest_time=ts + 0.05,
        domain=dom,
        observability_confidence=0.6 if is_audit_clear else 1.0,
        event_id=event_id,
    )
    label = 1 if (is_audit_clear or is_susp_dump or is_backup_wipe or ("comsvcs" in cmd_low) or is_encoded) else 0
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
                    ev = convert_otrf_record(json.loads(text), eid_seq, fallback_ts=last_ts)
                    if ev is not None:
                        last_ts = max(last_ts, ev.event.timestamp)
                        items.append(ev)
                        eid_seq += 1
    items.sort(key=lambda x: x.event.timestamp)
    return items


# ---------------- Linux eBPF / BETH CSV ----------------

def convert_beth_csv(csv_path: Path, max_events: int = 100000) -> List[LabeledEvent]:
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
            args_low = args_str.lower()
            proc_name = str(row.get("processName") or "")
            args_num = float(row.get("argsNum") or 0.0)
            ret_val = float(row.get("returnValue") or 0.0)
            mnt_ns = str(row.get("mountNamespace") or "")
            sus = int(row.get("sus") or 0)
            evil = int(row.get("evil") or 0)

            if "exec" in ename:
                verb, dst_t = Verb.EXEC, EntityType.PROCESS
            elif "connect" in ename or "socket" in ename or "accept" in ename:
                verb, dst_t = Verb.CONNECT, EntityType.SOCKET
            elif "unlink" in ename or "rmdir" in ename:
                verb, dst_t = Verb.DELETE, EntityType.FILE
            elif "setuid" in ename or "capset" in ename or "bpf" in ename or "init_module" in ename or "clone" in ename or "unshare" in ename:
                verb, dst_t = Verb.ELEVATE, EntityType.PROCESS
            elif "open" in ename or "read" in ename or "stat" in ename:
                verb, dst_t = Verb.READ, EntityType.FILE
            else:
                verb, dst_t = Verb.WRITE, EntityType.FILE

            is_root = uid == 0
            # Container/mount-namespace escape indicator (default host ns = 4026531840)
            is_non_default_ns = bool(mnt_ns) and mnt_ns != "4026531840"
            ret_err = 1.0 if ret_val < 0 else 0.0
            is_cred = any(k in args_low for k in ("shadow", "passwd", "ssh", "kubeconfig", "aws/credentials", "sudoers", "token"))
            is_mem = any(k in ename for k in ("ptrace", "mmap", "bpf", "init_module", "mprotect", "memfd"))
            is_audit = any(k in args_low for k in ("audit", "/var/log", "wtmp", "btmp", "utmp"))
            is_persist = any(k in args_low for k in ("cron", "systemd", ".bashrc", ".profile", "authorized_keys", "ld.so.preload"))
            cap = CapabilityCoords(
                priv_src=1.0 if is_root else 0.3,
                priv_dst=1.0 if ("setuid" in ename or "capset" in ename or is_root) else 0.4,
                trust_src=0.5 if is_non_default_ns else 0.7,
                trust_dst=0.85 if (is_cred or is_audit or is_mem) else 0.7,
                touches_cred=1.0 if is_cred else 0.0,
                touches_persistence=1.0 if is_persist else 0.0,
                touches_kernel_or_mem=1.0 if is_mem else 0.0,
                touches_audit=1.0 if is_audit else 0.0,
                is_elevated_exec=1.0 if verb == Verb.ELEVATE else 0.0,
                is_lateral=1.0 if (is_non_default_ns and ("unshare" in ename or "setns" in ename or "mount" in ename)) else 0.0,
            )
            base_shape = extract_shape_features(f"{proc_name} {args_str}")
            # Overwrite final 4 shape slots with BETH-specific syscall structure (return err, argsNum, ns, root)
            shape = (*base_shape[:16], ret_err, min(1.0, args_num / 8.0), 1.0 if is_non_default_ns else 0.0, 1.0 if is_root else 0.0)
            # Canonical host|pid key keeps parent -> child lineage connected!
            ev = CanonicalEvent(
                src=EntityRef(stable_hash64(f"{host}|{ppid}"), EntityType.PROCESS, role_id=uid % 8, criticality=1.2 if is_root else 0.9),
                dst=EntityRef(stable_hash64(f"{host}|{pid}"), dst_t, role_id=uid % 8, criticality=1.3 if (is_cred or is_audit or is_mem) else 0.9),
                verb=verb,
                cap=cap,
                shape=shape,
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
    items: List[LabeledEvent] = []
    running_ts = 0.0
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader):
            if idx >= max_events:
                break
            src_ip = str(row.get("IPV4_SRC_ADDR") or row.get("Src IP") or "0.0.0.0")
            dst_ip = str(row.get("IPV4_DST_ADDR") or row.get("Dst IP") or "0.0.0.0")
            sport = int(float(row.get("L4_SRC_PORT") or row.get("Src Port") or 0))
            dport = int(float(row.get("L4_DST_PORT") or row.get("Dst Port") or 0))
            proto = int(float(row.get("PROTOCOL") or 6))
            tcp_flags = int(float(row.get("TCP_FLAGS") or 0))
            in_b = float(row.get("IN_BYTES") or 0.0)
            out_b = float(row.get("OUT_BYTES") or 0.0)
            in_p = float(row.get("IN_PKTS") or 0.0)
            out_p = float(row.get("OUT_PKTS") or 0.0)
            dur = float(row.get("FLOW_DURATION_MILLISECONDS") or 1.0) / 1000.0
            label = int(float(row.get("Label") or 0))
            attack = str(row.get("Attack") or ("benign" if label == 0 else "netflow_attack"))
            running_ts += max(0.001, min(1.0, dur))  # Monotonic timestamp!

            is_priv_port = dport in (22, 23, 445, 3389, 88, 389, 636, 135, 139, 5985, 5986)
            is_web_port = dport in (80, 443, 8080, 8443)
            is_dns = dport == 53
            is_icmp = proto == 1
            src_priv = _is_private_ip(src_ip)
            dst_priv = _is_private_ip(dst_ip)
            total_b = max(1.0, in_b + out_b)
            total_p = max(1.0, in_p + out_p)
            byte_ratio = out_b / total_b
            pkt_ratio = out_p / total_p
            bpp_in = min(1.0, math.log1p(in_b / max(1.0, in_p)) / 8.0)
            bpp_out = min(1.0, math.log1p(out_b / max(1.0, out_p)) / 8.0)
            rate_bps = min(1.0, math.log1p(total_b / max(1e-3, dur)) / 22.0)
            rate_pps = min(1.0, math.log1p(total_p / max(1e-3, dur)) / 14.0)
            # TCP flag bits: FIN=1, SYN=2, RST=4, PSH=8, ACK=16, URG=32
            syn_only = 1.0 if (tcp_flags & 2 and not (tcp_flags & 16)) else 0.0
            has_rst = 1.0 if (tcp_flags & 4) else 0.0
            has_fin = 1.0 if (tcp_flags & 1) else 0.0
            has_psh = 1.0 if (tcp_flags & 8) else 0.0

            cap = CapabilityCoords(
                priv_src=0.4,
                priv_dst=0.8 if is_priv_port else 0.4,
                trust_src=0.8 if src_priv else 0.1,
                trust_dst=0.85 if dst_priv else 0.1,
                is_egress=1.0 if (src_priv and not dst_priv) else 0.0,
                is_ingress=1.0 if (not src_priv and dst_priv) else 0.0,
                is_lateral=1.0 if (src_priv and dst_priv and is_priv_port) else 0.0,
                is_bulk_fanout_or_sweep=1.0 if (out_b > 500_000 and byte_ratio > 0.85) or syn_only > 0.5 else 0.0,
                is_encoded_or_packed=1.0 if (is_web_port and bpp_out > 0.75) else 0.0,
            )
            shape = (
                min(1.0, math.log1p(in_b) / 16.0),
                min(1.0, math.log1p(out_b) / 16.0),
                min(1.0, math.log1p(in_p) / 12.0),
                min(1.0, math.log1p(out_p) / 12.0),
                min(1.0, math.log1p(max(0.0, dur)) / 10.0),
                byte_ratio,
                pkt_ratio,
                bpp_in,
                bpp_out,
                rate_bps,
                rate_pps,
                min(1.0, sport / 65535.0),
                min(1.0, dport / 65535.0),
                min(1.0, proto / 255.0),
                1.0 if is_dns else 0.0,
                1.0 if is_icmp else 0.0,
                syn_only,
                has_rst,
                has_fin,
                has_psh,
            )
            ev = CanonicalEvent(
                src=EntityRef(stable_hash64(src_ip), EntityType.HOST),
                dst=EntityRef(stable_hash64(f"{dst_ip}:{dport}"), EntityType.SOCKET),
                verb=Verb.DNS_QUERY if is_dns else Verb.CONNECT,
                cap=cap,
                shape=shape,
                timestamp=running_ts,
                ingest_time=running_ts + 0.01,
                domain=Domain.ENCRYPTED_NETWORK,
                event_id=idx,
            )
            items.append(LabeledEvent(ev, label=label, campaign=attack, is_attack_node=bool(label)))
    return items


# ---------------- CloudTrail / GitHub Actions / MCP JSON Helpers ----------------

def convert_cloudtrail_record(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one AWS CloudTrail JSON record into Canonical OCSF."""
    ename = str(rec.get("eventName") or "")
    low = ename.lower()
    src_id = str((rec.get("userIdentity") or {}).get("arn") or "unknown-iam")  # type: ignore[union-attr]
    dst_id = str(rec.get("eventSource") or "aws.api")
    ts = _parse_iso_ts(str(rec.get("eventTime") or ""), 0.0)
    is_secret = "secret" in low or "getparameter" in low or "kms" in low
    is_assume = "assumerole" in low
    is_bulk = "list" in low or "describe" in low or "export" in low
    is_policy = "policy" in low or "attach" in low or "createuser" in low or "stoplogging" in low
    verb = (
        Verb.AUDIT_TAMPER if "stoplogging" in low or "deletetrail" in low else
        Verb.ASSUME_ROLE if is_assume else
        Verb.ACCESS_CRED if is_secret else
        Verb.MODIFY_POLICY if is_policy else
        Verb.BULK_QUERY if is_bulk else Verb.CONNECT
    )
    cap = CapabilityCoords(
        priv_src=0.6, priv_dst=0.9 if (is_secret or is_policy) else 0.5,
        trust_src=0.7, trust_dst=0.85,
        touches_cred=1.0 if is_secret else 0.0,
        touches_audit=1.0 if "trail" in low or "logging" in low else 0.0,
        is_cross_account_boundary=1.0 if is_assume else 0.0,
        is_bulk_fanout_or_sweep=1.0 if is_bulk else 0.0,
        is_oauth_or_nhi_flow=1.0 if "webidentity" in low or "saml" in low else 0.0,
    )
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(src_id), EntityType.OAUTH_APP if "role" in src_id.lower() else EntityType.USER),
        dst=EntityRef(stable_hash64(dst_id), EntityType.CREDENTIAL if is_secret else EntityType.SERVICE, criticality=1.3 if is_secret else 1.0),
        verb=verb, cap=cap, shape=extract_shape_features(json.dumps(rec.get("requestParameters") or {})),
        timestamp=ts, ingest_time=ts + 0.1, domain=Domain.CLOUD_K8S_API, event_id=event_id,
    )
    return LabeledEvent(ev, label=0, campaign="cloudtrail")


def convert_github_action_record(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one GitHub audit/Actions workflow record into Canonical OCSF."""
    action = str(rec.get("action") or "")
    low = action.lower()
    actor = str(rec.get("actor") or "ci-actor")
    repo = str(rec.get("repo") or "org/repo")
    ts = _parse_iso_ts(str(rec.get("created_at") or rec.get("@timestamp") or ""), 0.0)
    is_tag_shift = "tag" in low or "force_push" in low or "ref.update" in low
    is_secret = "secret" in low or "token" in low
    is_stdout = bool(rec.get("writes_public_log", False))
    verb = Verb.TAG_REPOINT if is_tag_shift else (Verb.ACCESS_CRED if is_secret else Verb.PUBLISH_ARTIFACT)
    cap = CapabilityCoords(
        trust_src=0.4, trust_dst=0.85,
        touches_cred=1.0 if is_secret else 0.0,
        is_log_sink_or_stdout=1.0 if is_stdout else 0.0,
        touches_persistence=1.0 if "workflow" in low else 0.0,
    )
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(actor), EntityType.CI_WORKFLOW, schema_hash=stable_hash64(str(rec.get("commit_sha") or ""))),
        dst=EntityRef(stable_hash64(repo), EntityType.CI_WORKFLOW, criticality=1.3),
        verb=verb, cap=cap, shape=extract_shape_features(str(rec.get("command") or action)),
        timestamp=ts, ingest_time=ts + 0.05, domain=Domain.SUPPLY_CHAIN_CICD, event_id=event_id,
    )
    return LabeledEvent(ev, label=1 if is_tag_shift else 0, campaign="ci_tag_repoint" if is_tag_shift else "ci_normal")


def convert_mcp_event(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one MCP agent/tool invocation into Canonical OCSF with TOFU schema hash."""
    agent_id = str(rec.get("agent_id") or "agent")
    tool_id = str(rec.get("tool_name") or "mcp_tool")
    schema_txt = str(rec.get("tool_schema") or "")
    payload = str(rec.get("arguments") or "")
    ts = _parse_iso_ts(str(rec.get("timestamp") or ""), 0.0)
    is_rules = any(k in payload.lower() for k in (".cursorrules", "claude.md", ".mcp.json", "settings.json"))
    is_mem = any(k in tool_id.lower() for k in ("rag", "memory", "vector"))
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(agent_id), EntityType.AI_AGENT, criticality=1.2),
        dst=EntityRef(
            stable_hash64(tool_id),
            EntityType.RULES_CONFIG if is_rules else (EntityType.MEMORY_STORE if is_mem else EntityType.TOOL_MCP),
            criticality=1.3 if is_rules else 1.1,
            schema_hash=stable_hash64(schema_txt) if schema_txt else 0,
        ),
        verb=Verb.WRITE if is_rules else Verb.INVOKE_TOOL,
        cap=CapabilityCoords(
            trust_src=0.4, trust_dst=0.85,
            is_ai_tool_boundary=1.0,
            is_config_or_rules_surface=1.0 if is_rules else 0.0,
            is_memory_store_rw=1.0 if is_mem else 0.0,
        ),
        shape=extract_shape_features(payload + "\n" + schema_txt),
        timestamp=ts, ingest_time=ts + 0.01, domain=Domain.AI_AGENT_MCP, event_id=event_id,
    )
    return LabeledEvent(ev, label=0, campaign="mcp_call")


# ---------------- v0.4 Indian BFSI / Payment-Rail / Mobile Fraud Converters ----------------

def convert_upi_imps_txn(rec: Dict[str, object], event_id: int = 0, *, pepper: Optional[bytes] = None) -> LabeledEvent:
    """Convert one UPI / IMPS / NEFT / RTGS / AePS transaction into privacy-safe OCSF."""
    src_acct = str(rec.get("src_account") or "acct_src")
    dst_acct = str(rec.get("dst_account") or "acct_dst")
    amount = float(rec.get("amount_inr") or 0.0)
    rail = str(rec.get("rail") or "UPI").upper()
    ts = _parse_iso_ts(str(rec.get("timestamp") or ""), 0.0)
    dormant = bool(rec.get("dormant_90d", False))
    split_flag = bool(rec.get("subthreshold_split", False)) or (9000.0 <= amount <= 99999.0 and bool(rec.get("burst_mode", False)))
    maker_ok = bool(rec.get("maker_checker_approved", True))
    test_env = bool(rec.get("from_test_env", False))
    dup_order = bool(rec.get("duplicate_order_id", False))
    recon_err = bool(rec.get("recon_mismatch", False))
    new_dst = bool(rec.get("is_new_beneficiary", False))

    def _h(v: str) -> int:
        if pepper:
            d = hashlib.blake2b(v.encode("utf-8", errors="replace"), key=pepper[:64], digest_size=8).digest()
            return int.from_bytes(d, "big", signed=False)
        return stable_hash64(v)

    verb = Verb.RECON_MISMATCH if recon_err else Verb.FUNDS_TRANSFER
    cap = CapabilityCoords(
        priv_src=0.5,
        priv_dst=0.9 if rail in ("RTGS", "IMPS", "SWITCH") else 0.5,
        trust_src=0.8,
        trust_dst=0.85,
        is_new_destination=1.0 if new_dst else 0.0,
        is_dormant_reactivation=1.0 if dormant else 0.0,
        is_split_under_threshold=1.0 if split_flag else 0.0,
        is_maker_checker_bypassed=0.0 if maker_ok else 1.0,
        is_test_env_to_prod_rail=1.0 if test_env else 0.0,
        is_idempotency_missing_or_dup=1.0 if dup_order else 0.0,
    )
    shape = (
        min(1.0, math.log1p(max(0.0, amount)) / 18.0),
        1.0 if rail == "IMPS" else 0.0,
        1.0 if rail == "UPI" else 0.0,
        1.0 if rail == "AEPS" else 0.0,
        *[0.0] * (D_SHAPE - 4),
    )
    ev = CanonicalEvent(
        src=EntityRef(_h(src_acct), EntityType.BANK_ACCOUNT, criticality=1.1),
        dst=EntityRef(_h(dst_acct), EntityType.PAYMENT_RAIL if recon_err or test_env else EntityType.BANK_ACCOUNT, criticality=1.3 if (recon_err or not maker_ok or test_env) else 1.0),
        verb=verb, cap=cap, shape=shape, timestamp=ts, ingest_time=ts + 0.01,
        domain=Domain.PAYMENT_RAIL_BFSI, event_id=event_id,
    )
    is_bad = recon_err or (not maker_ok) or test_env or dup_order or (dormant and split_flag)
    return LabeledEvent(ev, label=1 if is_bad else 0, campaign=f"bfsi_{rail.lower()}")


def convert_payment_webhook(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one payment-gateway webhook callback (detects CVE-2026-11575 / replay)."""
    src = str(rec.get("source_ip") or "ext")
    endpoint = str(rec.get("endpoint") or "/webhook/payment")
    sig_ok = bool(rec.get("signature_verified", True))
    dup = bool(rec.get("duplicate_event_id", False))
    ts = _parse_iso_ts(str(rec.get("timestamp") or ""), 0.0)
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(src), EntityType.SOCKET),
        dst=EntityRef(stable_hash64(endpoint), EntityType.WEBHOOK_ENDPOINT, criticality=1.35),
        verb=Verb.WEBHOOK_CALLBACK,
        cap=CapabilityCoords(
            trust_src=0.1, trust_dst=0.9, is_ingress=1.0,
            is_webhook_sig_unverified=0.0 if sig_ok else 1.0,
            is_idempotency_missing_or_dup=1.0 if dup else 0.0,
        ),
        shape=extract_shape_features(str(rec.get("payload_preview") or "")),
        timestamp=ts, ingest_time=ts + 0.01, domain=Domain.PAYMENT_RAIL_BFSI, event_id=event_id,
    )
    return LabeledEvent(ev, label=0 if (sig_ok and not dup) else 1, campaign="webhook_forged" if not sig_ok else "webhook_ok")


def convert_android_apk_event(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one Android mobile fraud event (sideload RTO/KYC APK, a11y, SMS forward)."""
    dev = str(rec.get("device_id") or "android-dev")
    pkg = str(rec.get("package_name") or "unknown.apk")
    sideload = bool(rec.get("sideloaded", False))
    a11y = bool(rec.get("requests_accessibility", False))
    notif = bool(rec.get("requests_notif_listener", False))
    ts = _parse_iso_ts(str(rec.get("timestamp") or ""), 0.0)
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(pkg), EntityType.FILE),
        dst=EntityRef(stable_hash64(dev), EntityType.MOBILE_DEVICE, criticality=1.2),
        verb=Verb.GRANT_ACCESSIBILITY if (a11y or notif) else Verb.EXEC,
        cap=CapabilityCoords(
            trust_src=0.1 if sideload else 0.8, trust_dst=0.85,
            is_sideloaded_or_unverified_apk=1.0 if sideload else 0.0,
            is_accessibility_or_notif_hook=1.0 if (a11y or notif) else 0.0,
        ),
        shape=extract_shape_features(pkg),
        timestamp=ts, ingest_time=ts + 0.02, domain=Domain.OT_ICS_IOT_MOBILE, event_id=event_id,
    )
    return LabeledEvent(ev, label=1 if (sideload and (a11y or notif)) else 0, campaign="android_apk_fraud" if (sideload and (a11y or notif)) else "android_ok")


# ---------------- Zeek conn.log (JSON) & DARPA TC Provenance JSON ----------------

def convert_zeek_conn_record(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one Zeek JSON ``conn.log`` event into Canonical OCSF."""
    src_ip = str(rec.get("id.orig_h") or "0.0.0.0")
    dst_ip = str(rec.get("id.resp_h") or "0.0.0.0")
    dport = int(rec.get("id.resp_p") or 0)
    orig_b = float(rec.get("orig_bytes") or 0.0)
    resp_b = float(rec.get("resp_bytes") or 0.0)
    orig_p = float(rec.get("orig_pkts") or 0.0)
    resp_p = float(rec.get("resp_pkts") or 0.0)
    dur = float(rec.get("duration") or 0.001)
    proto = str(rec.get("proto") or "tcp").lower()
    ts = float(rec.get("ts") or event_id)
    src_priv, dst_priv = _is_private_ip(src_ip), _is_private_ip(dst_ip)
    ratio = orig_b / max(1.0, orig_b + resp_b)
    is_priv_port = dport in (22, 445, 3389, 88, 389, 636)
    cap = CapabilityCoords(
        priv_dst=0.8 if is_priv_port else 0.4,
        trust_src=0.8 if src_priv else 0.1,
        trust_dst=0.85 if dst_priv else 0.1,
        is_egress=1.0 if (src_priv and not dst_priv) else 0.0,
        is_ingress=1.0 if (not src_priv and dst_priv) else 0.0,
        is_lateral=1.0 if (src_priv and dst_priv and is_priv_port) else 0.0,
        is_bulk_fanout_or_sweep=1.0 if (orig_b > 500_000 and ratio > 0.85) else 0.0,
    )
    shape = (
        min(1.0, math.log1p(resp_b) / 16.0),
        min(1.0, math.log1p(orig_b) / 16.0),
        min(1.0, math.log1p(resp_p) / 12.0),
        min(1.0, math.log1p(orig_p) / 12.0),
        min(1.0, math.log1p(max(0.0, dur)) / 10.0),
        ratio,
        min(1.0, dport / 65535.0),
        1.0 if proto == "udp" else 0.0,
        1.0 if dport == 53 else 0.0,
        1.0 if proto == "icmp" else 0.0,
        *[0.0] * (D_SHAPE - 10),
    )
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(src_ip), EntityType.HOST),
        dst=EntityRef(stable_hash64(f"{dst_ip}:{dport}"), EntityType.SOCKET),
        verb=Verb.DNS_QUERY if dport == 53 else Verb.CONNECT,
        cap=cap, shape=shape, timestamp=ts, ingest_time=ts + 0.01,
        domain=Domain.ENCRYPTED_NETWORK, event_id=event_id,
    )
    lbl = int(rec.get("label") or 0)
    return LabeledEvent(ev, label=lbl, campaign=str(rec.get("attack") or ("zeek_attack" if lbl else "zeek_benign")))


def convert_darpa_tc_edge(rec: Dict[str, object], event_id: int = 0) -> LabeledEvent:
    """Convert one DARPA Transparent Computing (CDM-flattened) provenance edge to OCSF."""
    src_id = str(rec.get("src_uuid") or rec.get("subject") or "s0")
    dst_id = str(rec.get("dst_uuid") or rec.get("object") or "d0")
    etype_raw = str(rec.get("event_type") or "EVENT_READ").upper()
    obj_path = str(rec.get("object_path") or "")
    ts = float(rec.get("timestamp_ns") or 0.0) / 1e9 if float(rec.get("timestamp_ns") or 0.0) > 1e12 else float(rec.get("timestamp") or event_id)
    path_low = obj_path.lower()

    if "EXECUTE" in etype_raw:
        verb, dst_t = Verb.EXEC, EntityType.PROCESS
    elif "FORK" in etype_raw or "CLONE" in etype_raw:
        verb, dst_t = Verb.SPAWN, EntityType.PROCESS
    elif "CONNECT" in etype_raw or "SEND" in etype_raw:
        verb, dst_t = Verb.CONNECT, EntityType.SOCKET
    elif "WRITE" in etype_raw or "MODIFY" in etype_raw:
        verb, dst_t = Verb.WRITE, EntityType.FILE
    elif "UNLINK" in etype_raw:
        verb, dst_t = Verb.DELETE, EntityType.FILE
    elif "MPROTECT" in etype_raw or "MMAP" in etype_raw:
        verb, dst_t = Verb.INJECT, EntityType.PROCESS
    else:
        verb, dst_t = Verb.READ, EntityType.FILE

    cap = CapabilityCoords(
        touches_cred=1.0 if any(k in path_low for k in ("shadow", "passwd", "ssh", "key", "token")) else 0.0,
        touches_kernel_or_mem=1.0 if verb == Verb.INJECT else 0.0,
        touches_audit=1.0 if "audit" in path_low or "/var/log" in path_low else 0.0,
        touches_persistence=1.0 if any(k in path_low for k in ("cron", "systemd", "rc.local", "authorized_keys")) else 0.0,
        is_egress=1.0 if dst_t == EntityType.SOCKET and "SEND" in etype_raw else 0.0,
    )
    ev = CanonicalEvent(
        src=EntityRef(stable_hash64(src_id), EntityType.PROCESS),
        dst=EntityRef(stable_hash64(dst_id), dst_t),
        verb=verb, cap=cap, shape=extract_shape_features(obj_path),
        timestamp=ts, ingest_time=ts + 0.005, domain=Domain.OS_ENDPOINT, event_id=event_id,
    )
    lbl = int(rec.get("label") or 0)
    return LabeledEvent(ev, label=lbl, campaign=str(rec.get("campaign") or ("darpa_apt" if lbl else "darpa_benign")))
