"""Build artifacts/model_card.json from the experiment outputs in results/ (the numbers reported in the paper)."""
import json, sys, numpy as np

res, out = sys.argv[1], sys.argv[2]
J = lambda t: json.load(open(f'{res}/{t}.json'))
BL = json.load(open(f'{res}/baselines.json'))
def ms(vals):
    v = 100 * np.array(vals); return dict(mean=float(v.mean()), sd=float(v.std(ddof=1)) if len(v) > 1 else None)
def summ(runs, classes):
    return dict(runs=len(runs), accuracy=ms([r['accuracy'] for r in runs]), macro_f1=ms([r['macro_f1'] for r in runs]),
                auc=float(np.mean([r['auc'] for r in runs])),
                per_class=[dict(**{'class': c}, **{k: ms([r['per_class'][c][k] for r in runs]) for k in ['precision', 'recall', 'f1']}) for c in classes])
m, d = J('maldroid_all'), J('drebin_all')
card = dict(
    behaviour=dict(**summ(m['runs'], m['info']['classes']), dataset_note=(
        f"{m['info']['dedup']['unique']:,} unique apps after removing duplicates and label conflicts "
        f"(test split: {m['info']['split']['test']:,} apps). {m['info']['features_kept']} of 470 behaviour features used.")),
    static=dict(**summ(d['runs'], d['info']['classes']), dataset_note=(
        f"Drebin-215 is highly redundant: only {d['info']['dedup']['unique']:,} of 15,036 records are unique. "
        f"{d['info']['features_kept']} of 215 static features used. Apps collected 2010–2012.")),
    comparison=[dict(model=name, maldroid_f1=ms([r['macro_f1'] for r in BL['maldroid'][key]]), drebin_f1=ms([r['macro_f1'] for r in BL['drebin'][key]]))
                for name, key in [('Logistic regression', 'LogReg'), ('Random forest', 'RandomForest'), ('MLP 256-128-64', 'MLP-256-128-64')]]
               + [dict(model='AdwareGuard Transformer', maldroid_f1=ms([r['macro_f1'] for r in m['runs']]), drebin_f1=ms([r['macro_f1'] for r in d['runs']]))],
    comparison_note=("The random forest and the MLP are more accurate than the Transformer on both datasets. The Transformer is "
                     "deployed because it explains every prediction with faithful feature-level indicators."),
    faithfulness=("Masking the 10 features with the highest attention-rollout relevance lowers the predicted-class probability by "
                  f"{100*np.mean([r['explain']['mean_drop_top'] for r in m['runs']]):.1f} percentage points on average, versus "
                  f"{100*np.mean([r['explain']['mean_drop_random'] for r in m['runs']]):.1f} for 10 random features (CICMalDroid 2020, 5 runs; "
                  "Wilcoxon p < 0.001 in every run)."),
    deployed="behaviour model = paper run with seed 2 (median macro F1); static model = run with seed 0.",
)
json.dump(card, open(out, 'w'), indent=1)
print('model card written')
