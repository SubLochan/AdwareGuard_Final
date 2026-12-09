"""Baselines on exactly the same deduplicated splits and train-fitted preprocessing as the Transformer."""
import json, sys, time, numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.neural_network import MLPClassifier
import adwareguard_exp as E

out = {}
for ds in ['maldroid', 'drebin']:
    if ds == 'maldroid': X, y, names, groups, classes, log = E.load_maldroid('data/maldroid_dynamic.csv')
    else: X, y, names, groups, classes, log = E.load_drebin('data/drebin215.csv', 'data/drebin215_categories.csv')
    X, y, _ = E.dedup(X, y); tr, va, te = E.make_splits(X, y)
    p = E.Prep(log).fit(X[tr]); Xtr, Xte = p.transform(X[tr]), p.transform(X[te])
    res = {}
    models = {
        'LogReg': lambda s: LogisticRegression(max_iter=3000, class_weight='balanced', random_state=s),
        'RandomForest': lambda s: RandomForestClassifier(n_estimators=500, class_weight='balanced', n_jobs=2, random_state=s),
        'MLP-256-128-64': lambda s: MLPClassifier((256, 128, 64), early_stopping=True, validation_fraction=0.15, max_iter=300, random_state=s),
    }
    for name, mk in models.items():
        runs = []
        for s in range(5):
            t = time.time(); m = mk(s).fit(Xtr, y[tr]); P = m.predict_proba(Xte)
            r = E.metrics(y[te], P, classes); r['fit_sec'] = time.time() - t; runs.append(r)
            print(ds, name, s, f"acc {r['accuracy']:.4f} f1 {r['macro_f1']:.4f} auc {r['auc']:.4f}", flush=True)
            if name == 'LogReg': break          # deterministic
        res[name] = runs
    out[ds] = res
json.dump(out, open('results/baselines.json', 'w'), indent=1, default=float)
print('BASELINES_DONE')
