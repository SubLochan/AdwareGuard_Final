"""Train the deployable models with the paper's exact protocol and export weights + preprocessing.
maldroid: seed 2 (the median run reported in the paper); drebin: seed 0."""
import json, os, sys, numpy as np, torch
import adwareguard_exp as E

OUT = sys.argv[1] if len(sys.argv) > 1 else 'artifacts'
os.makedirs(OUT, exist_ok=True)
for ds, seed in [('maldroid', 2), ('drebin', 0)]:
    if ds == 'maldroid': X, y, names, groups, classes, log = E.load_maldroid('data/maldroid_dynamic.csv')
    else: X, y, names, groups, classes, log = E.load_drebin('data/drebin215.csv', 'data/drebin215_categories.csv')
    X, y, _ = E.dedup(X, y); tr, va, te = E.make_splits(X, y)
    prep = E.Prep(log).fit(X[tr]); Xtr, Xva, Xte = prep.transform(X[tr]), prep.transform(X[va]), prep.transform(X[te])
    kept = [names[j] for j in prep.keep]; kg = [groups[j] for j in prep.keep]; views = sorted(set(kg))
    m, hist = E.train_model(Xtr, y[tr], Xva, y[va], [views.index(g) for g in kg], len(views), len(classes), seed, log=lambda s: print(s, flush=True))
    P = E.predict_proba(m, Xte); r = E.metrics(y[te], P, classes)
    print(ds, 'test acc %.4f macroF1 %.4f auc %.4f' % (r['accuracy'], r['macro_f1'], r['auc']), flush=True)
    torch.save(m.state_dict(), f'{OUT}/{ds}_model.pt')
    json.dump(dict(dataset=ds, seed=seed, classes=classes, log_transform=log, all_feature_names=names, all_feature_groups=groups,
                   keep_idx=prep.keep.tolist(), mean=prep.sc.mean_.tolist(), scale=prep.sc.scale_.tolist(),
                   views=views, view_ids=[views.index(g) for g in kg], config=E.CFG,
                   test_metrics=dict(accuracy=r['accuracy'], macro_f1=r['macro_f1'], auc=r['auc'], per_class=r['per_class'], confusion=r['confusion'])),
              open(f'{OUT}/{ds}_prep.json', 'w'), default=float)
    # real held-out test samples for the demo (raw, unscaled features + true label)
    rng = np.random.default_rng(0); pick = []
    for c in range(len(classes)): pick += list(rng.choice(np.where(y[te] == c)[0], 8, replace=False))
    json.dump([dict(id=f'{ds}-test-{int(te[i])}', label=classes[int(y[te][i])], features=X[te][i].tolist()) for i in pick],
              open(f'{OUT}/{ds}_samples.json', 'w'))
print('EXPORT_DONE')
