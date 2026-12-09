"""Inference for the AdwareGuard multi-view Transformer (the model described in the paper).

Each feature is a token; each view (feature group) has its own residual feed-forward encoder; a [CLS] token and
two pre-norm Transformer layers fuse all views. Explanations are attention-rollout relevance per feature.
"""
import json
import os

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

torch.set_num_threads(int(os.environ.get("TORCH_THREADS", "1")))


class ViewTransformer(nn.Module):
    def __init__(self, n_feat, view_ids, n_views, n_cls, d=32, L=2, H=4, d_ff=64, drop=0.1):
        super().__init__()
        self.register_buffer("view_ids", torch.as_tensor(view_ids, dtype=torch.long))
        self.W = nn.Parameter(torch.randn(n_feat, d) * 0.02)
        self.b = nn.Parameter(torch.zeros(n_feat, d))
        self.view_emb = nn.Embedding(n_views, d)
        self.view_enc = nn.ModuleList([nn.Sequential(nn.LayerNorm(d), nn.Linear(d, d_ff), nn.GELU(),
                                                     nn.Dropout(drop), nn.Linear(d_ff, d)) for _ in range(n_views)])
        self.cls = nn.Parameter(torch.zeros(1, 1, d))
        self.layers = nn.ModuleList([nn.TransformerEncoderLayer(d, H, d_ff, drop, activation="gelu",
                                                                batch_first=True, norm_first=True) for _ in range(L)])
        self.head = nn.Sequential(nn.LayerNorm(d), nn.Linear(d, n_cls))
        self.n_views = n_views

    def tokens(self, x):
        t = x.unsqueeze(-1) * self.W + self.b + self.view_emb(self.view_ids)
        out = t.clone()
        for v in range(self.n_views):
            m = self.view_ids == v
            if m.any():
                out[:, m] = t[:, m] + self.view_enc[v](t[:, m])
        return out

    def forward(self, x, return_attn=False):
        h = torch.cat([self.cls.expand(x.size(0), -1, -1), self.tokens(x)], 1)
        attns = []
        for lyr in self.layers:
            if return_attn:
                y = lyr.norm1(h)
                a_out, a = lyr.self_attn(y, y, y, need_weights=True, average_attn_weights=True)
                attns.append(a)
                h = h + lyr.dropout1(a_out)
                h = h + lyr._ff_block(lyr.norm2(h))
            else:
                h = lyr(h)
        logits = self.head(h[:, 0])
        return (logits, attns) if return_attn else logits


def rollout(attns):
    """Attention rollout (Abnar & Zuidema, 2020): relevance of each feature token for the [CLS] token."""
    B, T, _ = attns[0].shape
    eye = torch.eye(T).expand(B, T, T)
    R = eye.clone()
    for a in attns:
        a = 0.5 * a + 0.5 * eye
        a = a / a.sum(-1, keepdim=True)
        R = a @ R
    return R[:, 0, 1:]


VIEW_LABELS = {
    "composite": "Composite behaviour", "syscall": "System call", "binder": "Binder call",
    "permission": "Manifest permission", "api": "API call", "intent": "Intent action", "command": "Shell command",
}


class Detector:
    """One trained model plus the preprocessing fitted on its training split."""

    def __init__(self, artifact_dir, name):
        p = json.load(open(os.path.join(artifact_dir, f"{name}_prep.json")))
        self.name, self.classes, self.log = name, p["classes"], p["log_transform"]
        self.all_names, self.all_groups = p["all_feature_names"], p["all_feature_groups"]
        self.keep = np.array(p["keep_idx"])
        self.mean, self.scale = np.array(p["mean"]), np.array(p["scale"])
        self.kept_names = [self.all_names[i] for i in self.keep]
        self.kept_groups = [self.all_groups[i] for i in self.keep]
        self.test_metrics, self.seed, cfg = p["test_metrics"], p["seed"], p["config"]
        self.model = ViewTransformer(len(self.keep), p["view_ids"], len(p["views"]), len(self.classes),
                                     cfg["d"], cfg["L"], cfg["H"], cfg["d_ff"], cfg["drop"])
        self.model.load_state_dict(torch.load(os.path.join(artifact_dir, f"{name}_model.pt"), map_location="cpu"))
        self.model.eval()
        self.n_params = sum(t.numel() for t in self.model.parameters())

    def vector_from_mapping(self, values):
        """Build the raw feature vector from {feature_name: value}; missing features count as 0."""
        unknown = [k for k in values if k not in set(self.all_names)]
        x = np.array([float(values.get(n, 0.0)) for n in self.all_names], dtype=np.float64)
        return x, unknown

    def _prep(self, X):
        Z = np.asarray(X, dtype=np.float64)[:, self.keep]
        Z = np.log1p(np.clip(Z, 0, None)) if self.log else Z
        return ((Z - self.mean) / self.scale).astype(np.float32)

    @torch.no_grad()
    def predict(self, X, top_k=10):
        X = np.atleast_2d(np.asarray(X, dtype=np.float64))
        Z = torch.from_numpy(self._prep(X))
        logits, attns = self.model(Z, return_attn=True)
        P = F.softmax(logits, -1).numpy()
        S = rollout(attns).numpy()
        out = []
        for i in range(len(X)):
            order = np.argsort(-S[i])
            indicators = []
            for j in order:
                raw = float(X[i, self.keep[j]])
                if raw == 0:          # only report features the app actually exhibits
                    continue
                indicators.append(dict(feature=self.kept_names[j].rstrip("_"), view=VIEW_LABELS.get(self.kept_groups[j], self.kept_groups[j]),
                                       value=raw, relevance=float(S[i, j])))
                if len(indicators) == top_k:
                    break
            c = int(P[i].argmax())
            out.append(dict(verdict=self.classes[c], confidence=float(P[i, c]),
                            probabilities={k: float(v) for k, v in zip(self.classes, P[i])},
                            indicators=indicators,
                            features_present=int((X[i, self.keep] != 0).sum())))
        return out
