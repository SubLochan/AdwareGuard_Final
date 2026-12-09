"""AdwareGuard: real experiments for the revised paper.

Datasets (real, public):
  * CICMalDroid 2020, dynamic feature file (feature_vectors_syscallsbinders_frequency_5_Cat.csv):
    11,598 apps x 470 behaviour frequencies; categories mapped to Benign / Adware / Malware.
  * Drebin-215 (Yerima & Sezer): 15,036 apps x 215 static binary features; Benign / Malware.

Leakage controls: conflicting-label vectors dropped and exact duplicates removed BEFORE splitting;
stratified 70/15/15 split; feature filter, log transform and scaler fitted on the training split only;
validation used for early stopping; test used once per run. No oversampling (class-weighted loss instead).
"""
import argparse, json, os, re, time, glob, math
import numpy as np, pandas as pd, torch, torch.nn as nn, torch.nn.functional as F
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support, roc_auc_score,
                             confusion_matrix, roc_curve)

torch.set_num_threads(2)
SPLIT_SEED = 42

# ---------------------------------------------------------------- data
def kernel_syscalls():
    names = set()
    for f in glob.glob('/usr/include/**/unistd*.h', recursive=True):
        names |= set(re.findall(r'__NR_([a-z0-9_]+)', open(f, errors='ignore').read()))
    return names

def load_maldroid(path):
    d = pd.read_csv(path)
    # Category IDs mapped by the official per-category counts (UNB / Mahdavifar et al. 2020):
    # Adware 1,253; Banking 2,100; SMS 3,904; Riskware 2,546; Benign 1,795 -> IDs 1..5 respectively.
    counts = d['Class'].value_counts().to_dict()
    assert counts == {1: 1253, 2: 2100, 3: 3904, 4: 2546, 5: 1795}, counts
    y = d['Class'].map({5: 0, 1: 1, 2: 2, 3: 2, 4: 2}).values      # 0 Benign, 1 Adware, 2 Malware
    X = d.drop(columns='Class')
    sysc = kernel_syscalls()
    groups = []
    for c in X.columns:
        if c.upper() == c and re.search('[A-Z]', c):
            groups.append('composite')
        elif re.fullmatch(r'[a-z0-9_]+', c) and (c in sysc or c.startswith('__arm_nr_') or c == 'send'):
            groups.append('syscall')
        else:
            groups.append('binder')
    return X.values.astype(np.float64), y, list(X.columns), groups, ['Benign', 'Adware', 'Malware'], True

def load_drebin(path, cat_path):
    d = pd.read_csv(path, low_memory=False)
    d = d.replace('?', np.nan).dropna()
    y = (d.iloc[:, -1] == 'S').astype(int).values                   # 0 Benign, 1 Malware
    X = d.iloc[:, :-1].astype(float)
    cats = pd.read_csv(cat_path, header=None, names=['f', 'cat'])
    cmap = dict(zip(cats.f, cats.cat))
    short = {'Manifest Permission': 'permission', 'API call signature': 'api', 'Intent': 'intent',
             'Commands signature': 'command'}
    groups = [short[cmap[c]] for c in X.columns]
    return X.values, y, list(X.columns), groups, ['Benign', 'Malware'], False

def dedup(X, y):
    df = pd.DataFrame(X); key = pd.util.hash_pandas_object(df, index=False).values
    s = pd.DataFrame({'k': key, 'y': y})
    conflicting = s.groupby('k')['y'].transform('nunique') > 1
    keep = (~conflicting) & (~s.duplicated(['k']))
    info = dict(raw=int(len(y)), conflicting_rows=int(conflicting.sum()),
                duplicates_removed=int(len(y) - conflicting.sum() - keep.sum()), unique=int(keep.sum()))
    return X[keep.values], y[keep.values], info

def make_splits(X, y):
    idx = np.arange(len(y))
    tr, tmp = train_test_split(idx, test_size=0.30, stratify=y, random_state=SPLIT_SEED)
    va, te = train_test_split(tmp, test_size=0.50, stratify=y[tmp], random_state=SPLIT_SEED)
    return tr, va, te

class Prep:
    """Fitted on the training split only."""
    def __init__(self, log, min_freq=0.01):
        self.log, self.min_freq = log, min_freq
    def fit(self, X):
        self.keep = np.where((X > 0).mean(0) >= self.min_freq)[0]
        Z = X[:, self.keep]; Z = np.log1p(Z) if self.log else Z
        self.sc = StandardScaler().fit(Z); return self
    def transform(self, X):
        Z = X[:, self.keep]; Z = np.log1p(Z) if self.log else Z
        return self.sc.transform(Z).astype(np.float32)

# ---------------------------------------------------------------- model
class ViewTransformer(nn.Module):
    """Feature-token Transformer: every feature is a token; tokens of each view (feature group) pass
    through a view-specific residual feed-forward encoder; a [CLS] token and L pre-norm Transformer
    layers fuse all views with multi-head self-attention (cross-view attention)."""
    def __init__(self, n_feat, view_ids, n_views, n_cls, d=32, L=2, H=4, d_ff=64, drop=0.1):
        super().__init__()
        self.register_buffer('view_ids', torch.as_tensor(view_ids, dtype=torch.long))
        self.W = nn.Parameter(torch.randn(n_feat, d) * 0.02); self.b = nn.Parameter(torch.zeros(n_feat, d))
        self.view_emb = nn.Embedding(n_views, d)
        self.view_enc = nn.ModuleList([nn.Sequential(nn.LayerNorm(d), nn.Linear(d, d_ff), nn.GELU(),
                                                     nn.Dropout(drop), nn.Linear(d_ff, d)) for _ in range(n_views)])
        self.cls = nn.Parameter(torch.zeros(1, 1, d))
        self.layers = nn.ModuleList([nn.TransformerEncoderLayer(d, H, d_ff, drop, activation='gelu',
                                     batch_first=True, norm_first=True) for _ in range(L)])
        self.head = nn.Sequential(nn.LayerNorm(d), nn.Linear(d, n_cls))
        self.n_views = n_views
    def tokens(self, x):
        t = x.unsqueeze(-1) * self.W + self.b + self.view_emb(self.view_ids)
        out = t.clone()
        for v in range(self.n_views):
            m = self.view_ids == v
            if m.any(): out[:, m] = t[:, m] + self.view_enc[v](t[:, m])
        return out
    def forward(self, x, return_attn=False):
        h = torch.cat([self.cls.expand(x.size(0), -1, -1), self.tokens(x)], 1)
        attns = []
        for lyr in self.layers:
            if return_attn:
                y = lyr.norm1(h)
                a_out, a = lyr.self_attn(y, y, y, need_weights=True, average_attn_weights=True)
                attns.append(a); h = h + lyr.dropout1(a_out)
                h = h + lyr._ff_block(lyr.norm2(h))
            else:
                h = lyr(h)
        logits = self.head(h[:, 0])
        return (logits, attns) if return_attn else logits

def rollout(attns):
    """Attention rollout (Abnar & Zuidema 2020): returns [CLS]->token relevance (batch, n_tokens)."""
    B, T, _ = attns[0].shape; I = torch.eye(T).expand(B, T, T)
    R = I.clone()
    for a in attns:
        a = 0.5 * a + 0.5 * I; a = a / a.sum(-1, keepdim=True); R = a @ R
    return R[:, 0, 1:]

# ---------------------------------------------------------------- training
CFG = dict(d=32, L=2, H=4, d_ff=64, drop=0.1, lr=1e-3, wd=1e-4, batch=64, max_epochs=40,
           warmup=3, patience=6, clip=1.0)
CFG['max_epochs'] = int(os.environ.get('MAXEP', CFG['max_epochs']))

def train_model(Xtr, ytr, Xva, yva, view_ids, n_views, n_cls, seed, log=print):
    torch.manual_seed(seed); np.random.seed(seed)
    m = ViewTransformer(Xtr.shape[1], view_ids, n_views, n_cls, CFG['d'], CFG['L'], CFG['H'], CFG['d_ff'], CFG['drop'])
    w = torch.tensor(len(ytr) / (n_cls * np.bincount(ytr, minlength=n_cls)), dtype=torch.float32)
    opt = torch.optim.AdamW(m.parameters(), lr=CFG['lr'], weight_decay=CFG['wd'])
    steps_per = math.ceil(len(ytr) / CFG['batch']); total = steps_per * CFG['max_epochs']; wu = steps_per * CFG['warmup']
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: (s + 1) / wu if s < wu else 0.5 * (1 + math.cos(math.pi * (s - wu) / max(1, total - wu))))
    Xt, yt = torch.from_numpy(Xtr), torch.from_numpy(ytr).long(); Xv, yv = torch.from_numpy(Xva), torch.from_numpy(yva).long()
    best, best_state, bad, hist = 1e9, None, 0, []
    g = torch.Generator().manual_seed(seed)
    for ep in range(CFG['max_epochs']):
        m.train(); t0 = time.time(); perm = torch.randperm(len(yt), generator=g); tl = 0
        for i in range(0, len(yt), CFG['batch']):
            b = perm[i:i + CFG['batch']]
            loss = F.cross_entropy(m(Xt[b]), yt[b], weight=w)
            opt.zero_grad(); loss.backward(); nn.utils.clip_grad_norm_(m.parameters(), CFG['clip']); opt.step(); sched.step()
            tl += loss.item() * len(b)
        vl = evaluate_loss(m, Xv, yv, w)
        hist.append(dict(epoch=ep + 1, train_loss=tl / len(yt), val_loss=vl, sec=time.time() - t0))
        log(f'  epoch {ep+1:2d} train {tl/len(yt):.4f} val {vl:.4f} ({time.time()-t0:.0f}s)')
        if vl < best - 1e-4: best, bad, best_state = vl, 0, {k: v.clone() for k, v in m.state_dict().items()}
        else:
            bad += 1
            if bad >= CFG['patience']: break
    m.load_state_dict(best_state); m.eval()
    return m, hist

@torch.no_grad()
def evaluate_loss(m, X, y, w):
    m.eval(); return float(sum(F.cross_entropy(m(X[i:i+512]), y[i:i+512], weight=w, reduction='sum') for i in range(0, len(y), 512)) / len(y))

@torch.no_grad()
def predict_proba(m, X):
    m.eval(); X = torch.from_numpy(X)
    return torch.cat([F.softmax(m(X[i:i+512]), -1) for i in range(0, len(X), 512)]).numpy()

def metrics(y, P, classes):
    pred = P.argmax(1); n = len(classes)
    p, r, f, s = precision_recall_fscore_support(y, pred, labels=range(n), zero_division=0)
    out = dict(accuracy=accuracy_score(y, pred), macro_precision=p.mean(), macro_recall=r.mean(), macro_f1=f.mean(),
               per_class={c: dict(precision=p[i], recall=r[i], f1=f[i], support=int(s[i])) for i, c in enumerate(classes)},
               confusion=confusion_matrix(y, pred, labels=range(n)).tolist())
    if n == 2:
        out['auc'] = roc_auc_score(y, P[:, 1]); out['per_class_auc'] = {classes[1]: out['auc']}
    else:
        aucs = [roc_auc_score((y == i).astype(int), P[:, i]) for i in range(n)]
        out['per_class_auc'] = dict(zip(classes, aucs)); out['auc'] = float(np.mean(aucs))
    return out

# ---------------------------------------------------------------- explainability
@torch.no_grad()
def explain(m, X, y_pred, names, classes, k=10, n_rand=5, seed=0):
    Xt = torch.from_numpy(X); scores = []
    for i in range(0, len(Xt), 256):
        _, a = m(Xt[i:i+256], return_attn=True); scores.append(rollout(a))
    S = torch.cat(scores).numpy()
    top = {}
    for c, cname in enumerate(classes):
        sel = y_pred == c
        if sel.sum() == 0: continue
        mean = S[sel].mean(0); order = np.argsort(-mean)[:10]
        top[cname] = [(names[j], float(mean[j])) for j in order]
    # deletion test: mask (set to training mean, i.e. 0 after scaling) the top-k vs k random features per sample
    P0 = predict_proba(m, X); pc = P0[np.arange(len(X)), y_pred]
    Xa = X.copy(); topk = np.argsort(-S, 1)[:, :k]
    np.put_along_axis(Xa, topk, 0.0, 1)
    drop_top = pc - predict_proba(m, Xa)[np.arange(len(X)), y_pred]
    rng = np.random.default_rng(seed); drops = []
    for _ in range(n_rand):
        Xr = X.copy(); rk = np.stack([rng.choice(X.shape[1], k, replace=False) for _ in range(len(X))])
        np.put_along_axis(Xr, rk, 0.0, 1)
        drops.append(pc - predict_proba(m, Xr)[np.arange(len(X)), y_pred])
    drop_rand = np.mean(drops, 0)
    flip_top = float((predict_proba(m, Xa).argmax(1) != y_pred).mean())
    return dict(top_features=top, k=k, mean_drop_top=float(drop_top.mean()), mean_drop_random=float(drop_rand.mean()),
                flip_rate_top=flip_top, wilcoxon_p=wilcoxon_p(drop_top, drop_rand))

def wilcoxon_p(a, b):
    from scipy.stats import wilcoxon
    try: return float(wilcoxon(a, b, alternative='greater').pvalue)
    except Exception as e: return None

@torch.no_grad()
def latency_ms(m, X, n=200):
    x = torch.from_numpy(X[:1]); m.eval()
    for _ in range(10): m(x)
    t = time.perf_counter()
    for i in range(n): m(torch.from_numpy(X[i % len(X):i % len(X) + 1]))
    return (time.perf_counter() - t) / n * 1000

# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dataset', choices=['maldroid', 'drebin'], required=True)
    ap.add_argument('--views', default='all')       # 'all' or comma list of view names
    ap.add_argument('--seeds', default='0,1,2,3,4')
    ap.add_argument('--out', default='results')
    ap.add_argument('--explain', action='store_true')
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    if a.dataset == 'maldroid':
        X, y, names, groups, classes, log = load_maldroid('data/maldroid_dynamic.csv')
    else:
        X, y, names, groups, classes, log = load_drebin('data/drebin215.csv', 'data/drebin215_categories.csv')
    X, y, dinfo = dedup(X, y)
    tr, va, te = make_splits(X, y)
    all_views = sorted(set(groups))
    use = all_views if a.views == 'all' else a.views.split(',')
    cols = np.array([g in use for g in groups])
    Xs, ns, gs = X[:, cols], [n for n, c in zip(names, cols) if c], [g for g, c in zip(groups, cols) if c]
    prep = Prep(log).fit(Xs[tr])
    Xtr, Xva, Xte = prep.transform(Xs[tr]), prep.transform(Xs[va]), prep.transform(Xs[te])
    kept_names = [ns[j] for j in prep.keep]; kept_groups = [gs[j] for j in prep.keep]
    vlist = sorted(set(kept_groups)); view_ids = [vlist.index(g) for g in kept_groups]
    tag = f"{a.dataset}_{a.views.replace(',', '+')}"
    info = dict(dataset=a.dataset, views=use, classes=classes, dedup=dinfo,
                split=dict(train=len(tr), val=len(va), test=len(te)),
                class_counts={s: np.bincount(y[idx], minlength=len(classes)).tolist() for s, idx in [('all', np.arange(len(y))), ('train', tr), ('val', va), ('test', te)]},
                features_total=int(cols.sum()), features_kept=len(kept_names),
                features_per_view={v: kept_groups.count(v) for v in vlist}, config=CFG)
    runs = []
    for seed in map(int, a.seeds.split(',')):
        print(f'[{tag}] seed {seed}', flush=True); t0 = time.time()
        m, hist = train_model(Xtr, y[tr], Xva, y[va], view_ids, len(vlist), len(classes), seed, log=lambda s: print(s, flush=True))
        P = predict_proba(m, Xte); r = metrics(y[te], P, classes)
        r.update(seed=seed, epochs=len(hist), train_minutes=(time.time() - t0) / 60, history=hist,
                 n_params=sum(p.numel() for p in m.parameters()))
        if a.explain:
            r['latency_ms'] = latency_ms(m, Xte)
            r['explain'] = explain(m, Xte, P.argmax(1), kept_names, classes, seed=seed)
            np.save(f'{a.out}/{tag}_seed{seed}_test_proba.npy', P); np.save(f'{a.out}/{tag}_test_labels.npy', y[te])
        runs.append(r); print(f'[{tag}] seed {seed}: acc {r["accuracy"]:.4f} macroF1 {r["macro_f1"]:.4f} auc {r["auc"]:.4f}', flush=True)
        json.dump(dict(info=info, runs=runs), open(f'{a.out}/{tag}.json', 'w'), indent=1, default=float)

if __name__ == '__main__':
    main()
