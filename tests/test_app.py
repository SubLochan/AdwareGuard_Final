"""Smoke tests: run with `pytest -q` from the project root. APK tests use any .apk files placed in tests/apks/."""
import glob
import io
import os

import pytest

from app.main import SAMPLES, app, behaviour


@pytest.fixture()
def client():
    return app.test_client()


def test_health(client):
    assert client.get("/health").json["status"] == "ok"


def test_index_and_card(client):
    assert client.get("/").status_code == 200
    card = client.get("/api/model-card").json
    assert 0 < card["behaviour"]["macro_f1"]["mean"] < 100


def test_held_out_samples_mostly_correct(client):
    ids = list(SAMPLES)
    correct = 0
    for sid in ids:
        r = client.post("/api/scan/behaviour", json={"sample_id": sid}).json
        assert r["verdict"] in ("Benign", "Adware", "Malware")
        assert abs(sum(r["probabilities"].values()) - 1) < 1e-4
        correct += r["verdict"] == r["true_label"]
    assert correct / len(ids) > 0.6


def test_json_and_csv_behaviour(client):
    r = client.post("/api/scan/behaviour", json={"features": {"getDeviceId": 3, "ACCESS_PERSONAL_INFO___": 2}}).json
    assert r["verdict"] in ("Benign", "Adware", "Malware")
    s = next(iter(SAMPLES.values()))
    header = ",".join(behaviour.all_names) + ",Class"
    row = ",".join(str(v) for v in s["features"]) + ",1"
    r = client.post("/api/scan/behaviour", data={"csv": (io.BytesIO(f"{header}\n{row}\n".encode()), "x.csv")},
                    content_type="multipart/form-data").json
    direct = client.post("/api/scan/behaviour", json={"sample_id": s["id"]}).json
    assert r["results"][0]["verdict"] == direct["verdict"]


def test_rejects_bad_input(client):
    assert client.post("/api/scan/apk").status_code == 400
    bad = client.post("/api/scan/apk", data={"apk": (io.BytesIO(b"not an apk"), "x.apk")}, content_type="multipart/form-data")
    assert bad.status_code == 422
    assert client.post("/api/scan/behaviour", json={}).status_code == 400


@pytest.mark.parametrize("path", glob.glob(os.path.join(os.path.dirname(__file__), "apks", "*.apk")))
def test_real_apks(client, path):
    with open(path, "rb") as f:
        r = client.post("/api/scan/apk", data={"apk": (f, os.path.basename(path))}, content_type="multipart/form-data").json
    assert r["verdict"] in ("Benign", "Malware") and r["meta"]["package"]
