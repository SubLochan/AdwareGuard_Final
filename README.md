# AdwareGuard

Multimodal Transformer for Android adware detection with attention-based explanations. This is the implementation
behind the paper *Hybrid Multimodal Transformer-Based Malware Detection System for Android Adware*. Every number
shown by the app comes from the paper's experiments (see `training/results/`).

## What the app does

| Tab | Model | Input | Output |
|---|---|---|---|
| **Scan APK** | Static model, trained on Drebin-215 | An `.apk` file | Benign / Malware + top risk indicators |
| **Behaviour profile** | Behaviour model (the paper's main model), trained on CICMalDroid 2020 | 470 dynamic-behaviour frequencies (CopperDroid format), as CSV or JSON, or a held-out test app | Benign / Adware / Malware + top risk indicators |
| **Model card** | – | – | Real test results, baseline comparison, explanation-faithfulness test |

Both models use the same architecture. Every feature is a token, each view (feature group) has its own residual
encoder, and two Transformer layers with a `[CLS]` token fuse all views. The risk indicators are attention-rollout
relevance scores for the features the app actually exhibits.

### Limits you should state when demoing
* **Adware needs behaviour data.** The three-class adware model needs a sandbox trace (system calls, Binder calls,
  composite behaviours). An APK upload alone cannot produce that, so APK uploads go to the static Benign/Malware model.
* **The static model is old.** Drebin-215 apps were collected in 2010–2012, so verdicts on modern apps are
  indicative only. The APK feature extraction re-implements the Drebin-215 feature definitions with androguard and
  may differ slightly from the original extraction.
* **Accuracy.** A random forest and an MLP are more accurate than this Transformer on both datasets (see the Model
  card tab). The Transformer is used because it explains each prediction, and those explanations pass a deletion test.
* This is a research prototype, not a replacement for antivirus or manual analysis.

## Run locally

```bash
python -m venv .venv && source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install --index-url https://download.pytorch.org/whl/cpu torch
pip install -r requirements.txt
flask --app app.main run --port 8000                     # development
# or: gunicorn app.main:app --bind 0.0.0.0:8000           # production (Linux/macOS)
```
Open http://localhost:8000. Python 3.10–3.13.

## Deploy

**Docker (any host)**
```bash
docker build -t adwareguard .
docker run -p 8000:8000 adwareguard
```

**Render:** push this folder to a GitHub repo, then choose *New → Blueprint* and select the repo (`render.yaml` is
included). Use at least the *Starter* plan; PyTorch needs more than the free plan's 512 MB.

**Fly.io:** set a unique `app` name in `fly.toml`, then run `fly launch --copy-config` and `fly deploy`.

The image needs about 1 GB of RAM. Environment variables: `PORT` (default 8000), `WEB_CONCURRENCY` (gunicorn
workers, default 2), `MAX_APK_MB` (default 100), `TORCH_THREADS` (default 1).

## API

```bash
curl -F apk=@app.apk http://localhost:8000/api/scan/apk
curl -H 'Content-Type: application/json' -d '{"features": {"getDeviceId": 3, "ACCESS_PERSONAL_INFO___": 2}}' \
     http://localhost:8000/api/scan/behaviour
curl -F csv=@profiles.csv http://localhost:8000/api/scan/behaviour      # CICMalDroid column names, up to 500 rows
curl http://localhost:8000/api/model-card
```

## Reproduce the models and the paper's results

The datasets are not redistributed. Download them into `training/data/`:
* `maldroid_dynamic.csv`: `feature_vectors_syscallsbinders_frequency_5_Cat.csv` from
  https://www.unb.ca/cic/datasets/maldroid-2020.html
  (SHA-256 `f345df28987fe6e3fb54cc711317dd1057a249b71ceb55f9a16cfadaee23f59d`)
* `drebin215.csv` and `drebin215_categories.csv`: `drebin-215-dataset-5560malware-9476-benign.csv` and
  `dataset-features-categories.csv` from https://figshare.com/articles/dataset/Android_malware_dataset_for_machine_learning_2/5854653
  (SHA-256 of the dataset file `710f2c11b0cad04c36f56dd16398127feb697fd99e8efa7f75890b792fba3ad5`)

```bash
pip install -r requirements-train.txt
cd training
python adwareguard_exp.py --dataset maldroid --views all --seeds 0,1,2,3,4 --out results --explain   # paper, main model
python adwareguard_exp.py --dataset maldroid --views binder --seeds 0,1,2 --out results              # ablations (composite/syscall/binder)
python adwareguard_exp.py --dataset drebin --views all --seeds 0,1,2 --out results --explain
python baselines.py && python report.py                                                             # baselines, figures
python export_models.py ../artifacts                                                                 # deployable checkpoints
python make_model_card.py results ../artifacts/model_card.json
```
The protocol removes duplicate and label-conflicting records before splitting, uses a stratified 70/15/15 split,
fits all preprocessing on the training split only, uses no oversampling, and touches the test set once per run.

## Layout
```
app/main.py           Flask routes        app/model.py         model + attention rollout
app/apk_features.py   APK -> Drebin-215   app/templates, app/static   web UI (no build step)
artifacts/            trained weights, preprocessing, model card, held-out samples
training/             experiment code and the raw results behind the paper
tests/                smoke tests (pytest)
```
