"""Regression tests for v0.4.1 Colab ablation fixes (hard_mode, zero shift, SIGReg centering)."""

from __future__ import annotations

from pathlib import Path

from aegis_ctm.synthetic import generate_splits

ROOT = Path(__file__).resolve().parents[1]


def test_hard_mode_has_admin_lookalikes_across_all_splits() -> None:
    splits = generate_splits(
        seed=101,
        n_train=400,
        n_calib=400,
        n_test_benign=400,
        n_attacks_per_kind=2,
        hard_mode=True,
    )
    for split_name in ("train", "calib", "test"):
        admins = [x for x in splits[split_name] if x.label == 0 and x.campaign == "benign_admin"]
        assert len(admins) >= 20, f"Expected hard benign lookalikes in {split_name}, got {len(admins)}"
        assert any(x.event.cap.is_egress >= 0.5 or x.event.cap.is_elevated_exec >= 0.5 for x in admins)


def test_no_stale_hardcoded_taint_ids_in_trainers() -> None:
    for rel in ("scripts/train_ablation_colab.py", "scripts/train_aegis_ctm.py"):
        src = (ROOT / rel).read_text()
        assert "HIGH_RISK_TAINT_BITS" in src, f"{rel} missing HIGH_RISK_TAINT_BITS"
        assert "(3, 4, 6, 15, 21)" not in src, f"{rel} still has stale hardcoded taint IDs"
        assert "sigreg_weight" in src


def test_torch_model_contains_v041_anti_collapse_and_cosine_fixes() -> None:
    src = (ROOT / "aegis_ctm" / "torch_model.py").read_text()
    assert "self.z_norm = nn.LayerNorm" in src
    assert "self.x_norm = nn.LayerNorm" in src
    assert "manual_seed(12345)" in src  # deterministic eval SIGReg
    assert "1.0 - (y_hat * y_seq).sum(dim=-1)" in src  # cosine surprise
    assert "ema_momentum: float = 0.96" in src
    assert "sigreg_weight: float = 5.0" in src


def test_read_chaff_does_not_taint_shared_benign_file() -> None:
    """Compromised proc reading a shared file MUST NOT poison that file with CRED_STORE taint."""
    from aegis_ctm.memory import BoundedEntityMemory
    from aegis_ctm.schema import CanonicalEvent, CapabilityCoords, EntityRef, EntityType, TaintBit, Verb

    mem = BoundedEntityMemory()
    proc_evil = EntityRef(9001, EntityType.PROCESS)
    lsass = EntityRef(9002, EntityType.CREDENTIAL)
    shared_file = EntityRef(2005, EntityType.FILE)

    # proc_evil reads lsass -> proc_evil acquires CRED_STORE taint
    mem.update(CanonicalEvent(proc_evil, lsass, Verb.ACCESS_CRED, CapabilityCoords(touches_cred=1.0), timestamp=1.0))
    assert mem.get(9001).taint[int(TaintBit.CRED_STORE)] >= 0.99

    # proc_evil reads shared_file as mimicry chaff -> shared_file MUST remain clean!
    mem.update(CanonicalEvent(proc_evil, shared_file, Verb.READ, CapabilityCoords(trust_src=0.8, trust_dst=0.8), timestamp=2.0))
    assert mem.get(2005).taint[int(TaintBit.CRED_STORE)] == 0.0
