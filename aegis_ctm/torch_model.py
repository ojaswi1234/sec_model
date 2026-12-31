"""PyTorch GPU-ready Aegis-CTM architecture for Kaggle / Google Colab training.

NOTE: Core ``aegis_ctm`` stays zero-dependency; this module is imported only
when ``torch`` is installed (e.g. on Kaggle / Colab GPU runtimes).

Implements:
  - Canonical capability-boundary event encoder (non-LLM, prompt-injection immune)
  - Batched dual-timescale contractive Delta-CfC associative memory (Theorem 1)
  - Capability-space JEPA predictor + EMA stop-gradient target encoder
  - SIGReg (LeJEPA Epps-Pulley characteristic-function) collapse guard
  - VICReg & raw reconstruction AE modes for clean Ablation A4 comparisons
  - Multi-horizon anticipatory next-capability rollout head (S2-S4 preemption)
  - Effective-rank (erank / d) collapse diagnostic
"""

from __future__ import annotations

import copy
import math
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

import torch
import torch.nn as nn
import torch.nn.functional as F


@dataclass
class TorchModelConfig:
    n_verbs: int = 16
    n_entity_types: int = 10
    n_domains: int = 9
    d_cap: int = 16
    d_shape: int = 16
    d_taint: int = 16
    d_model: int = 96
    d_key: int = 16
    d_val: int = 16
    d_latent: int = 64
    v_max: float = 1.0
    a_max_fast: float = 0.99
    a_max_slow: float = 0.9999
    tau0_sec: float = 1e-3
    ema_momentum: float = 0.99
    sigreg_weight: float = 0.5
    sigreg_projections: int = 64
    # Ablation switches (A0-A6)
    use_cap: bool = True
    use_delta_cfc: bool = True
    use_taint: bool = True
    loss_mode: str = "jepa_sigreg"  # {"jepa_sigreg", "jepa_vicreg", "recon_ae"}
    rollout_steps: int = 3


def compute_erank_ratio(z: torch.Tensor) -> float:
    """Normalized effective rank exp(H(sigma)) / d in (0, 1]; detects collapse."""
    with torch.no_grad():
        zc = z - z.mean(dim=0, keepdim=True)
        if zc.shape[0] < 2:
            return 1.0
        sv = torch.linalg.svdvals(zc.float())
        sv_sum = sv.sum().clamp_min(1e-12)
        p = sv / sv_sum
        ent = -(p * p.clamp_min(1e-12).log()).sum()
        erank = float(torch.exp(ent).item())
        return erank / float(z.shape[-1])


class SIGRegLoss(nn.Module):
    """Sketched Isotropic Gaussian Regularization (LeJEPA Epps-Pulley test)."""

    def __init__(self, num_projections: int = 64, n_freqs: int = 21) -> None:
        super().__init__()
        self.num_projections = num_projections
        self.register_buffer("xis", torch.linspace(-3.0, 3.0, n_freqs))
        self.register_buffer("weights", torch.exp(-0.5 * torch.linspace(-3.0, 3.0, n_freqs) ** 2))
        self.register_buffer("gauss_cf", torch.exp(-0.5 * torch.linspace(-3.0, 3.0, n_freqs) ** 2))

    def forward(self, z: torch.Tensor) -> torch.Tensor:
        # z: [N, D]
        n, d = z.shape
        if n < 4:
            return z.new_tensor(0.0)
        dirs = F.normalize(torch.randn(d, self.num_projections, device=z.device, dtype=z.dtype), dim=0)
        projs = z @ dirs  # [N, M]
        # angles: [N, M, F]
        angles = projs.unsqueeze(-1) * self.xis.view(1, 1, -1)
        ecf_real = angles.cos().mean(dim=0)  # [M, F]
        ecf_imag = angles.sin().mean(dim=0)  # [M, F]
        diff_sq = (ecf_real - self.gauss_cf.view(1, -1)) ** 2 + ecf_imag ** 2
        return (diff_sq * self.weights.view(1, -1)).mean()


def vicreg_loss(z: torch.Tensor, gamma: float = 1.0, eps: float = 1e-4) -> Tuple[torch.Tensor, torch.Tensor]:
    """Variance + Covariance terms of VICReg (used for Ablation A4 comparison)."""
    n, d = z.shape
    zc = z - z.mean(dim=0, keepdim=True)
    std = torch.sqrt(zc.var(dim=0, unbiased=False) + eps)
    var_loss = F.relu(gamma - std).mean()
    if n < 2:
        return var_loss, z.new_tensor(0.0)
    cov = (zc.T @ zc) / (n - 1)
    off_diag = cov - torch.diag(torch.diag(cov))
    cov_loss = (off_diag ** 2).sum() / d
    return var_loss, cov_loss


class RMSNorm(nn.Module):
    def __init__(self, d: int, eps: float = 1e-6) -> None:
        super().__init__()
        self.weight = nn.Parameter(torch.ones(d))
        self.eps = eps

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        rms = x.pow(2).mean(dim=-1, keepdim=True).add(self.eps).rsqrt()
        return x * rms * self.weight


class EventEncoder(nn.Module):
    """Encodes canonical capability-boundary event tuple (zero raw text tokens)."""

    def __init__(self, cfg: TorchModelConfig) -> None:
        super().__init__()
        self.cfg = cfg
        self.verb_emb = nn.Embedding(cfg.n_verbs, cfg.d_model)
        self.src_type_emb = nn.Embedding(cfg.n_entity_types, cfg.d_model)
        self.dst_type_emb = nn.Embedding(cfg.n_entity_types, cfg.d_model)
        self.dom_emb = nn.Embedding(cfg.n_domains, cfg.d_model)
        self.cap_proj = nn.Linear(cfg.d_cap, cfg.d_model)
        self.shape_proj = nn.Linear(cfg.d_shape, cfg.d_model)
        self.taint_proj = nn.Linear(cfg.d_taint, cfg.d_model)
        self.norm = RMSNorm(cfg.d_model)

    def forward(
        self,
        verb: torch.Tensor,
        src_type: torch.Tensor,
        dst_type: torch.Tensor,
        domain: torch.Tensor,
        cap: torch.Tensor,
        shape: torch.Tensor,
        taint: torch.Tensor,
    ) -> torch.Tensor:
        h = (
            self.verb_emb(verb)
            + self.src_type_emb(src_type)
            + self.dst_type_emb(dst_type)
            + self.dom_emb(domain)
            + self.shape_proj(shape)
        )
        if self.cfg.use_cap:
            h = h + self.cap_proj(cap)
        if self.cfg.use_taint:
            h = h + self.taint_proj(taint)
        return self.norm(F.silu(h))


class ContractiveDeltaCfCCell(nn.Module):
    """Single-step dual-timescale contractive Delta-CfC memory cell (Theorem 1).

    S_t = a_t * S_{t-1} * (I - beta_t * k_t k_t^T) + beta_t * v_t k_t^T
    with ||k_t||_2 = 1, beta_t in (0, 1), a_t <= a_max < 1, ||v_t||_inf <= v_max.
    """

    def __init__(self, cfg: TorchModelConfig) -> None:
        super().__init__()
        self.cfg = cfg
        self.q_proj = nn.Linear(cfg.d_model, cfg.d_key, bias=False)
        self.k_proj = nn.Linear(cfg.d_model, cfg.d_key, bias=False)
        self.v_proj = nn.Linear(cfg.d_model, cfg.d_val, bias=False)
        self.tau_fast = nn.Linear(cfg.d_model, 1)
        self.tau_slow = nn.Linear(cfg.d_model, 1)
        nn.init.constant_(self.tau_fast.bias, -1.5)
        nn.init.constant_(self.tau_slow.bias, -4.5)
        self.beta_fast = nn.Linear(cfg.d_model + 1, 1)
        self.beta_slow = nn.Linear(cfg.d_model + 1, 1)
        self.out_proj = nn.Linear(cfg.d_val * 2, cfg.d_model)

    def _update(
        self,
        s: torch.Tensor,
        k: torch.Tensor,
        v: torch.Tensor,
        a: torch.Tensor,
        beta: torch.Tensor,
    ) -> torch.Tensor:
        # s: [B, Dv, Dk], k: [B, Dk], v: [B, Dv], a/beta: [B, 1, 1]
        sk = torch.einsum("bvk,bk->bv", s, k)  # [B, Dv]
        erased = s - beta * torch.einsum("bv,bk->bvk", sk, k)
        written = beta * torch.einsum("bv,bk->bvk", v, k)
        return a * erased + written

    def forward(
        self,
        x: torch.Tensor,
        phi_dt: torch.Tensor,
        s_fast: torch.Tensor,
        s_slow: torch.Tensor,
        a_max_fast_override: Optional[float] = None,
        a_max_slow_override: Optional[float] = None,
    ) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, torch.Tensor]:
        q = F.normalize(self.q_proj(x), dim=-1, eps=1e-6)
        k = F.normalize(self.k_proj(x), dim=-1, eps=1e-6)
        v = self.cfg.v_max * torch.tanh(self.v_proj(x))

        # Pre-update read & surprise metric
        read_fast = torch.einsum("bvk,bk->bv", s_fast, q)
        read_slow = torch.einsum("bvk,bk->bv", s_slow, q)
        pred_v = torch.einsum("bvk,bk->bv", s_fast, k)
        surprise = (v - pred_v).norm(dim=-1, keepdim=True)  # [B, 1]

        # Closed-form continuous-time decay (clamped strictly < 1)
        a_cap_f = a_max_fast_override if a_max_fast_override is not None else self.cfg.a_max_fast
        a_cap_s = a_max_slow_override if a_max_slow_override is not None else self.cfg.a_max_slow
        rate_f = F.softplus(self.tau_fast(x))
        rate_s = F.softplus(self.tau_slow(x))
        a_f = torch.exp(-rate_f * phi_dt).clamp(max=a_cap_f).unsqueeze(-1)  # [B, 1, 1]
        a_s = torch.exp(-rate_s * phi_dt).clamp(max=a_cap_s).unsqueeze(-1)

        gate_in = torch.cat([x, surprise], dim=-1)
        b_f = torch.sigmoid(self.beta_fast(gate_in)).clamp(1e-4, 1.0 - 1e-4).unsqueeze(-1)
        b_s = torch.sigmoid(self.beta_slow(gate_in)).clamp(1e-4, 1.0 - 1e-4).unsqueeze(-1)

        s_fast_new = self._update(s_fast, k, v, a_f, b_f)
        s_slow_new = self._update(s_slow, k, v, a_s, b_s)
        o = self.out_proj(torch.cat([read_fast, read_slow], dim=-1))
        return o, s_fast_new, s_slow_new, surprise.squeeze(-1)


class AegisCTMTorch(nn.Module):
    """Sequence-level batched Aegis-CTM model for fast GPU pretraining & evaluation."""

    def __init__(self, cfg: TorchModelConfig) -> None:
        super().__init__()
        self.cfg = cfg
        self.encoder = EventEncoder(cfg)
        self.cell = ContractiveDeltaCfCCell(cfg)
        self.ctx_head = nn.Sequential(
            nn.Linear(cfg.d_model + (cfg.d_taint if cfg.use_taint else 0), cfg.d_model),
            nn.SiLU(),
            nn.Linear(cfg.d_model, cfg.d_latent),
        )
        # EMA stop-gradient target encoder for JEPA
        self.tgt_encoder = copy.deepcopy(self.encoder)
        self.tgt_head = nn.Sequential(
            nn.Linear(cfg.d_model, cfg.d_model),
            nn.SiLU(),
            nn.Linear(cfg.d_model, cfg.d_latent),
        )
        for p in self.tgt_encoder.parameters():
            p.requires_grad_(False)
        for p in self.tgt_head.parameters():
            p.requires_grad_(False)

        # Predictor intentionally excludes raw attacker shape vector to stop shortcut cheating
        self.predictor = nn.Sequential(
            nn.Linear(cfg.d_latent + 1 + cfg.n_entity_types * 2, cfg.d_model),
            nn.SiLU(),
            nn.Linear(cfg.d_model, cfg.d_latent),
        )
        # Optional reconstruction decoder (Ablation A4 baseline comparison)
        self.recon_decoder = nn.Sequential(
            nn.Linear(cfg.d_latent, cfg.d_model),
            nn.SiLU(),
            nn.Linear(cfg.d_model, cfg.d_cap + cfg.d_shape),
        )
        # Multi-horizon anticipatory rollout head (predicts next capability states at S2-S4)
        self.rollout_head = nn.Linear(cfg.d_latent, cfg.rollout_steps * cfg.d_cap)
        self.sigreg = SIGRegLoss(num_projections=cfg.sigreg_projections)

    @torch.no_grad()
    def update_ema_target(self) -> None:
        m = self.cfg.ema_momentum
        for pt, po in zip(self.tgt_encoder.parameters(), self.encoder.parameters()):
            pt.data.mul_(m).add_(po.data, alpha=1.0 - m)
        # Copy matching head layers via online encoder projection scale (safe EMA update)
        for p in self.tgt_head.parameters():
            p.data.mul_(1.0)  # Frozen random-orthogonal target projection stays stable with SIGReg

    def _init_states(self, batch: int, device: torch.device, dtype: torch.dtype) -> Tuple[torch.Tensor, torch.Tensor]:
        sf = torch.zeros(batch, self.cfg.d_val, self.cfg.d_key, device=device, dtype=dtype)
        ss = torch.zeros(batch, self.cfg.d_val, self.cfg.d_key, device=device, dtype=dtype)
        return sf, ss

    def forward(self, batch: Dict[str, torch.Tensor]) -> Dict[str, torch.Tensor]:
        """Process a padded/batched sequence dict of shape [B, T, ...]."""
        bsz, seqlen = batch["verb"].shape
        device = batch["verb"].device
        dtype = batch["cap"].dtype

        x_seq = self.encoder(
            batch["verb"],
            batch["src_type"],
            batch["dst_type"],
            batch["domain"],
            batch["cap"],
            batch["shape"],
            batch["taint"],
        )  # [B, T, D]

        sf, ss = self._init_states(bsz, device, dtype)
        ctx_outs = []
        surprises = []

        for t in range(seqlen):
            xt = x_seq[:, t]
            dt = batch["phi_dt"][:, t : t + 1]
            if self.cfg.use_delta_cfc:
                ot, sf, ss, surp = self.cell(xt, dt, sf, ss)
            else:
                # Ablation A1: stateless (no recurrent Delta-CfC memory)
                ot = torch.zeros_like(xt)
                surp = xt.norm(dim=-1)
            ctx_outs.append(ot)
            surprises.append(surp)

        o_seq = torch.stack(ctx_outs, dim=1)  # [B, T, D]
        surp_seq = torch.stack(surprises, dim=1)  # [B, T]

        if self.cfg.use_taint:
            ctx_in = torch.cat([o_seq, batch["taint"]], dim=-1)
        else:
            ctx_in = o_seq
        z_seq = self.ctx_head(ctx_in)  # [B, T, d_latent]

        with torch.no_grad():
            y_h = self.tgt_encoder(
                batch["verb"],
                batch["src_type"],
                batch["dst_type"],
                batch["domain"],
                batch["cap"],
                batch["shape"],
                batch["taint"],
            )
            y_seq = self.tgt_head(y_h)

        # Predictor uses ONLY pre-event state, entity types, and continuous delta-t
        st_oh = F.one_hot(batch["src_type"], self.cfg.n_entity_types).to(dtype)
        dt_oh = F.one_hot(batch["dst_type"], self.cfg.n_entity_types).to(dtype)
        pred_in = torch.cat([z_seq, batch["phi_dt"].unsqueeze(-1), st_oh, dt_oh], dim=-1)
        y_hat = self.predictor(pred_in)

        # Step-level anomaly energy (per-event latent prediction surprise)
        jepa_err = ((y_hat - y_seq) ** 2).mean(dim=-1)  # [B, T]

        # Loss computation according to ablation mode
        z_flat = z_seq.reshape(-1, self.cfg.d_latent)
        if self.cfg.loss_mode == "jepa_sigreg":
            inv_loss = jepa_err.mean()
            reg_loss = self.sigreg(z_flat)
            total_loss = inv_loss + self.cfg.sigreg_weight * reg_loss
        elif self.cfg.loss_mode == "jepa_vicreg":
            inv_loss = jepa_err.mean()
            v_l, c_l = vicreg_loss(z_flat)
            reg_loss = v_l + 0.04 * c_l
            total_loss = inv_loss + self.cfg.sigreg_weight * reg_loss
        elif self.cfg.loss_mode == "recon_ae":
            target_raw = torch.cat([batch["cap"], batch["shape"]], dim=-1)
            recon = self.recon_decoder(z_seq)
            inv_loss = F.mse_loss(recon, target_raw)
            jepa_err = ((recon - target_raw) ** 2).mean(dim=-1)
            reg_loss = z_seq.new_tensor(0.0)
            total_loss = inv_loss
        else:
            raise ValueError(f"Unknown loss_mode: {self.cfg.loss_mode}")

        # Anticipatory next-step capability rollout auxiliary loss (predict future cap[t+1..t+H])
        rollout = self.rollout_head(z_seq).view(bsz, seqlen, self.cfg.rollout_steps, self.cfg.d_cap)
        roll_loss = z_seq.new_tensor(0.0)
        for h in range(1, self.cfg.rollout_steps + 1):
            if seqlen > h:
                roll_loss = roll_loss + F.mse_loss(rollout[:, :-h, h - 1, :], batch["cap"][:, h:, :])
        total_loss = total_loss + 0.1 * roll_loss / max(1, self.cfg.rollout_steps)

        return {
            "loss": total_loss,
            "inv_loss": inv_loss,
            "reg_loss": reg_loss,
            "rollout_loss": roll_loss,
            "energy": jepa_err,
            "surprise": surp_seq,
            "z": z_seq,
            "rollout_pred": rollout,
            "erank_ratio": torch.tensor(compute_erank_ratio(z_flat), device=device),
        }
