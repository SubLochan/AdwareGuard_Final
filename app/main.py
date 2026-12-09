"""AdwareGuard web service.

Endpoints
  GET  /                       web UI
  GET  /health                 liveness + model status
  GET  /api/model-card         real evaluation results of both models (from the paper's experiments)
  GET  /api/samples            held-out test samples (real dataset rows) for the behaviour model
  POST /api/scan/apk           multipart file 'apk'  -> static scan with the Drebin-215 model (Benign / Malware)
  POST /api/scan/behaviour     JSON {"features": {name: value}} or {"sample_id": "..."} or multipart CSV file 'csv'
                               -> CICMalDroid 2020 behaviour model (Benign / Adware / Malware)
"""
import csv
import io
import json
import os
import tempfile
import time

from flask import Flask, jsonify, render_template, request

from .apk_features import DrebinExtractor
from .model import Detector

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARTIFACTS = os.environ.get("ADWAREGUARD_ARTIFACTS", os.path.join(ROOT, "artifacts"))
MAX_APK_MB = int(os.environ.get("MAX_APK_MB", "100"))

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = MAX_APK_MB * 1024 * 1024

behaviour = Detector(ARTIFACTS, "maldroid")
static = Detector(ARTIFACTS, "drebin")
extractor = DrebinExtractor(static.all_names, static.all_groups)
SAMPLES = {s["id"]: s for s in json.load(open(os.path.join(ARTIFACTS, "maldroid_samples.json")))}
MODEL_CARD = json.load(open(os.path.join(ARTIFACTS, "model_card.json")))


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/health")
def health():
    return jsonify(status="ok", models={"behaviour": behaviour.name, "static": static.name})


@app.get("/api/model-card")
def model_card():
    return jsonify(MODEL_CARD)


@app.get("/api/samples")
def samples():
    return jsonify([dict(id=s["id"], label=s["label"]) for s in SAMPLES.values()])


@app.post("/api/scan/apk")
def scan_apk():
    f = request.files.get("apk")
    if f is None or not f.filename:
        return jsonify(error="Upload an APK file in the 'apk' field."), 400
    if not f.filename.lower().endswith((".apk", ".zip")):
        return jsonify(error="Only .apk files are accepted."), 400
    t0 = time.perf_counter()
    with tempfile.NamedTemporaryFile(suffix=".apk", delete=True) as tmp:
        f.save(tmp.name)
        try:
            x, evidence, meta = extractor.extract(tmp.name)
        except Exception as e:      # malformed or non-APK archive
            return jsonify(error=f"Could not parse this file as an Android APK ({type(e).__name__})."), 422
    res = static.predict([x])[0]
    res.update(model="static", filename=f.filename, meta=meta, elapsed_ms=round(1000 * (time.perf_counter() - t0), 1))
    return jsonify(res)


@app.post("/api/scan/behaviour")
def scan_behaviour():
    t0 = time.perf_counter()
    if "csv" in request.files:
        text = request.files["csv"].read().decode("utf-8", errors="replace")
        rows = list(csv.DictReader(io.StringIO(text)))
        if not rows:
            return jsonify(error="The CSV has no data rows."), 400
        results = []
        for i, row in enumerate(rows[:500]):
            label = row.pop("Class", None)
            try:
                x, unknown = behaviour.vector_from_mapping({k: float(v or 0) for k, v in row.items() if k})
            except ValueError:
                return jsonify(error=f"Row {i + 1} contains a non-numeric value."), 400
            r = behaviour.predict([x])[0]
            r.update(row=i + 1, unknown_columns=len(unknown), given_label=label)
            results.append(r)
        return jsonify(model="behaviour", results=results, elapsed_ms=round(1000 * (time.perf_counter() - t0), 1))
    body = request.get_json(silent=True) or {}
    if "sample_id" in body:
        s = SAMPLES.get(body["sample_id"])
        if s is None:
            return jsonify(error="Unknown sample id."), 404
        r = behaviour.predict([s["features"]])[0]
        r.update(true_label=s["label"], sample_id=s["id"])
    elif isinstance(body.get("features"), dict):
        x, unknown = behaviour.vector_from_mapping(body["features"])
        r = behaviour.predict([x])[0]
        r.update(unknown_features=unknown[:20])
    else:
        return jsonify(error="Send {'features': {...}}, {'sample_id': ...} or a CSV file."), 400
    r.update(model="behaviour", elapsed_ms=round(1000 * (time.perf_counter() - t0), 1))
    return jsonify(r)


@app.errorhandler(413)
def too_large(_):
    return jsonify(error=f"File too large (limit {MAX_APK_MB} MB)."), 413
