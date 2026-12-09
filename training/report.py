"""Aggregate saved runs into the numbers and figures the paper needs. Everything is read from results/*.json."""
import json, glob, os, numpy as np
import matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt
from sklearn.metrics import roc_curve, auc

R = {os.path.basename(f)[:-5]: json.load(open(f)) for f in glob.glob('results/*.json') if 'baselines' not in f}
B = json.load(open('results/baselines.json')) if os.path.exists('results/baselines.json') else {}
ms = lambda xs: (100 * np.mean(xs), 100 * np.std(xs, ddof=1) if len(xs) > 1 else 0.0)
lines = []
def P(s=''): lines.append(s); print(s)

def summary(tag):
    runs = R[tag]['runs']; info = R[tag]['info']
    out = {k: ms([r[k] for r in runs]) for k in ['accuracy', 'macro_precision', 'macro_recall', 'macro_f1', 'auc']}
    out['n'] = len(runs); out['epochs'] = [r['epochs'] for r in runs]
    out['minutes'] = np.mean([r['train_minutes'] for r in runs])
    return out, info

for tag in sorted(R):
    s, info = summary(tag)
    P(f"== {tag}  (n={s['n']} seeds, epochs {s['epochs']}, {s['minutes']:.1f} min/run)")
    for k in ['accuracy', 'macro_precision', 'macro_recall', 'macro_f1', 'auc']:
        P(f"   {k:16s} {s[k][0]:6.2f} ± {s[k][1]:.2f}")

for ds in ['maldroid_all', 'drebin_all']:
    if ds not in R: continue
    info = R[ds]['info']; runs = R[ds]['runs']; cls = info['classes']
    P(f"\n#### {ds} details"); P(json.dumps({k: info[k] for k in ['dedup', 'split', 'class_counts', 'features_total', 'features_kept', 'features_per_view']}))
    P(f"params {runs[0]['n_params']}, latency ms/app " + ', '.join(f"{r.get('latency_ms', float('nan')):.2f}" for r in runs))
    for c in cls:
        pr = ms([r['per_class'][c]['precision'] for r in runs]); rc = ms([r['per_class'][c]['recall'] for r in runs])
        f1 = ms([r['per_class'][c]['f1'] for r in runs]); au = ms([r['per_class_auc'][c] for r in runs]) if c in runs[0]['per_class_auc'] else (np.nan, 0)
        P(f"   {c:8s} P {pr[0]:.2f}±{pr[1]:.2f}  R {rc[0]:.2f}±{rc[1]:.2f}  F1 {f1[0]:.2f}±{f1[1]:.2f}  AUC {au[0]/100:.4f}±{au[1]/100:.4f}")
    cm = np.array([r['confusion'] for r in runs]); P('   confusion (seed 0): ' + str(cm[0].tolist()) + '   mean over seeds: ' + str(np.round(cm.mean(0), 1).tolist()))
    ex = [r['explain'] for r in runs if 'explain' in r]
    if ex:
        P(f"   deletion test k={ex[0]['k']}: drop top {100*np.mean([e['mean_drop_top'] for e in ex]):.2f}±{100*np.std([e['mean_drop_top'] for e in ex],ddof=1):.2f} pp | "
          f"random {100*np.mean([e['mean_drop_random'] for e in ex]):.2f}±{100*np.std([e['mean_drop_random'] for e in ex],ddof=1):.2f} pp | "
          f"flip rate {100*np.mean([e['flip_rate_top'] for e in ex]):.1f}% | Wilcoxon p (per seed) {[e['wilcoxon_p'] for e in ex]}")
        for c in cls:
            agg = {}
            for e in ex:
                for rank, (f, sc) in enumerate(e['top_features'].get(c, [])): agg.setdefault(f, []).append(sc)
            top = sorted(agg.items(), key=lambda kv: (-len(kv[1]), -np.mean(kv[1])))[:8]
            P(f"   top {c}: " + '; '.join(f"{f} ({np.mean(v):.4f}, in {len(v)}/{len(ex)} seeds)" for f, v in top))

for ds, res in B.items():
    P(f"\n#### baselines {ds}")
    for name, runs in res.items():
        s = {k: ms([r[k] for r in runs]) for k in ['accuracy', 'macro_f1', 'auc']}
        P(f"   {name:16s} acc {s['accuracy'][0]:.2f}±{s['accuracy'][1]:.2f}  F1 {s['macro_f1'][0]:.2f}±{s['macro_f1'][1]:.2f}  AUC {s['auc'][0]/100:.4f}")
open('results/summary.txt', 'w').write('\n'.join(lines) + '\n')

# ---------------- figures
os.makedirs('figs', exist_ok=True)
plt.rcParams.update({'font.family': 'DejaVu Serif', 'font.size': 7.5})
BLUE, ORANGE, GREEN, RED = '#2F5597', '#E07B2A', '#3B8E4F', '#C0392B'
def style(ax):
    for s in ['top', 'right']: ax.spines[s].set_visible(False)
    ax.yaxis.grid(True, color='#DDDDDD', lw=0.6); ax.set_axisbelow(True)

if 'maldroid_all' in R:
    s, _ = summary('maldroid_all')
    fig, ax = plt.subplots(figsize=(3.35, 2.36))
    names = ['Accuracy', 'Precision', 'Recall', 'F1-score', 'AUC-ROC']
    keys = ['accuracy', 'macro_precision', 'macro_recall', 'macro_f1', 'auc']
    vals = [s[k][0] for k in keys]; errs = [s[k][1] for k in keys]
    b = ax.bar(names, vals, yerr=errs, capsize=2, color=[BLUE] * 4 + [ORANGE], width=0.6, error_kw=dict(lw=0.7))
    for r, v, k in zip(b, vals, keys):
        ax.text(r.get_x() + r.get_width() / 2, v + max(errs) + 0.4, f'{v/100:.3f}' if k == 'auc' else f'{v:.1f}', ha='center', va='bottom', fontsize=7)
    lo = 5 * np.floor((min(vals) - 6) / 5); ax.set_ylim(lo, 102.5); ax.set_yticks(np.arange(lo, 100.1, 5)); ax.set_ylabel('Score (%)'); style(ax)
    ax.spines['left'].set_bounds(lo, 100)
    fig.tight_layout(pad=0.3); fig.savefig('figs/image2.png', dpi=300); plt.close(fig)

    labels = np.load('results/maldroid_all_test_labels.npy')
    fig, ax = plt.subplots(figsize=(3.35, 2.6)); cols = [GREEN, ORANGE, RED]; cls = R['maldroid_all']['info']['classes']
    grid = np.linspace(0, 1, 501); macro = []
    for i, c in enumerate(cls):
        tprs = []; aucs = []
        for f in sorted(glob.glob('results/maldroid_all_seed*_test_proba.npy')):
            Pp = np.load(f); fpr, tpr, _ = roc_curve(labels == i, Pp[:, i]); tprs.append(np.interp(grid, fpr, tpr)); aucs.append(auc(fpr, tpr))
        t = np.mean(tprs, 0); t[0] = 0; macro.append(t)
        ax.plot(grid, t, color=cols[i], lw=1.2, label=f'{c} (AUC = {np.mean(aucs):.3f})')
    ax.plot(grid, np.mean(macro, 0), color='k', lw=1, ls=':', label=f'Macro-average (AUC = {s["auc"][0]/100:.3f})')
    ax.plot([0, 1], [0, 1], color='#999', lw=0.7, ls='--')
    ax.set_xlabel('False positive rate'); ax.set_ylabel('True positive rate'); ax.set_xlim(0, 1); ax.set_ylim(0, 1.01)
    ax.legend(loc='lower right', fontsize=6.3, frameon=False); style(ax); ax.xaxis.grid(True, color='#DDDDDD', lw=0.6)
    fig.tight_layout(pad=0.3); fig.savefig('figs/image3.png', dpi=300); plt.close(fig)

abl = [('composite', 'Composite\nonly'), ('syscall', 'System calls\nonly'), ('binder', 'Binder calls\nonly'), ('all', 'Fused\n(proposed)')]
if all(f'maldroid_{k}' in R for k, _ in abl):
    fig, ax = plt.subplots(figsize=(3.35, 2.36)); x = np.arange(len(abl)); w = 0.36
    A = [summary(f'maldroid_{k}')[0] for k, _ in abl]
    for off, key, col, lab in [(-w / 2, 'accuracy', BLUE, 'Accuracy'), (w / 2, 'macro_f1', ORANGE, 'Macro F1')]:
        v = [a[key][0] for a in A]; e = [a[key][1] for a in A]
        bars = ax.bar(x + off, v, w, yerr=e, capsize=2, color=col, label=lab, error_kw=dict(lw=0.7))
        for r, vv, ee in zip(bars, v, e): ax.text(r.get_x() + r.get_width() / 2, vv + ee + 0.3, f'{vv:.1f}', ha='center', va='bottom', fontsize=6.3)
    lo = 5 * np.floor((min(a['macro_f1'][0] for a in A) - 6) / 5)
    ax.set_xticks(x, [l for _, l in abl], fontsize=6.8); ax.set_ylim(lo, 100); ax.set_ylabel('Score (%)'); style(ax)
    ax.legend(loc='upper left', fontsize=6.6, frameon=False, ncol=2)
    fig.tight_layout(pad=0.3); fig.savefig('figs/image4.png', dpi=300); plt.close(fig)
print('figures:', sorted(os.listdir('figs')))
