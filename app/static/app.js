const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (x, d = 1) => (100 * x).toFixed(d) + "%";

// tabs
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach((x) => x.setAttribute("aria-selected", x === b));
  document.querySelectorAll(".panel").forEach((p) => (p.hidden = p.id !== "tab-" + b.dataset.tab));
  if (b.dataset.tab === "card") loadCard();
}));

function renderResult(r, extra = "") {
  const probs = Object.entries(r.probabilities).map(([k, v]) =>
    `<div class="prob"><span>${esc(k)}</span><div class="track"><div class="fill ${esc(k)}" style="width:${(100 * v).toFixed(1)}%"></div></div><span class="num">${pct(v)}</span></div>`).join("");
  const maxRel = Math.max(...r.indicators.map((i) => i.relevance), 1e-9);
  const rows = r.indicators.map((i, n) => `<tr><td>${n + 1}</td><td>${esc(i.view)}</td><td class="feat">${esc(i.feature)}</td>
      <td><div class="rel"><div class="track"><div class="fill" style="width:${(100 * i.relevance / maxRel).toFixed(0)}%"></div></div><span class="num">${i.relevance.toFixed(3)}</span></div></td></tr>`).join("");
  return `<div class="result">
    <div class="result-head"><span class="badge ${esc(r.verdict)}">${esc(r.verdict.toUpperCase())}</span>
      <span>Confidence <b>${pct(r.confidence)}</b></span>${extra}</div>
    <div class="grid2">
      <div><h2>Class probabilities</h2>${probs}</div>
      <div><h2>Top risk indicators</h2><p class="small">Features present in this app, ranked by attention-rollout relevance to the verdict.</p>
        ${rows ? `<div class="tbl-wrap"><table><thead><tr><th>#</th><th>Type</th><th>Feature</th><th>Relevance</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="small">No features present.</p>`}</div>
    </div></div>`;
}

async function post(url, body) {
  const res = await fetch(url, body instanceof FormData ? { method: "POST", body } : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({ error: "Unexpected server response." }));
  if (!res.ok || data.error) throw new Error(data.error || res.statusText);
  return data;
}

// APK scan
async function scanApk(file) {
  const out = $("#apk-result");
  out.innerHTML = `<p class="loading">Analysing ${esc(file.name)}…</p>`;
  const fd = new FormData(); fd.append("apk", file);
  try {
    const r = await post("/api/scan/apk", fd);
    const m = r.meta || {};
    out.innerHTML = renderResult(r, `<span class="meta">${esc(m.package || r.filename)} · ${m.features_matched} of 215 features present · ${r.elapsed_ms} ms</span>`);
  } catch (e) { out.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}
$("#apk-input").addEventListener("change", (e) => e.target.files[0] && scanApk(e.target.files[0]));
const drop = $("#drop");
["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
drop.addEventListener("drop", (e) => e.dataTransfer.files[0] && scanApk(e.dataTransfer.files[0]));

// behaviour model
fetch("/api/samples").then((r) => r.json()).then((list) => {
  $("#sample-select").innerHTML = list.map((s) => `<option value="${esc(s.id)}">${esc(s.id)} (true class: ${esc(s.label)})</option>`).join("");
});
$("#sample-btn").addEventListener("click", async () => {
  const out = $("#behaviour-result"); out.innerHTML = `<p class="loading">Classifying…</p>`;
  try {
    const r = await post("/api/scan/behaviour", { sample_id: $("#sample-select").value });
    const ok = r.verdict === r.true_label;
    out.innerHTML = renderResult(r, `<span class="meta">True class: <b>${esc(r.true_label)}</b> · ${ok ? "correct" : "misclassified"} · ${r.features_present} behaviours observed</span>`);
  } catch (e) { out.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
});
$("#csv-input").addEventListener("change", async (e) => {
  const f = e.target.files[0]; if (!f) return;
  const out = $("#behaviour-result"); out.innerHTML = `<p class="loading">Classifying ${esc(f.name)}…</p>`;
  const fd = new FormData(); fd.append("csv", f);
  try {
    const r = await post("/api/scan/behaviour", fd);
    out.innerHTML = r.results.map((x) => renderResult(x, `<span class="meta">Row ${x.row}${x.given_label ? " · label in file: " + esc(x.given_label) : ""}${x.unknown_columns ? ` · ${x.unknown_columns} unrecognised columns ignored` : ""}</span>`)).join("");
  } catch (err) { out.innerHTML = `<p class="error">${esc(err.message)}</p>`; }
  e.target.value = "";
});

// model card
let cardLoaded = false;
async function loadCard() {
  if (cardLoaded) return; cardLoaded = true;
  const c = await (await fetch("/api/model-card")).json();
  const ms = (m) => `${m.mean.toFixed(1)}${m.sd != null ? " ± " + m.sd.toFixed(1) : ""}`;
  const stats = (s) => `<div class="card-grid">${s.map(([k, v]) => `<div class="stat"><b>${v}</b><span>${k}</span></div>`).join("")}</div>`;
  const table = (head, rows) => `<div class="tbl-wrap"><table><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((x) => `<td>${x}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  const b = c.behaviour, s = c.static;
  $("#card").innerHTML = `
    <div class="box"><h2>Behaviour model · CICMalDroid 2020 · Benign / Adware / Malware</h2>
      <p class="small">${b.dataset_note}</p>
      ${stats([["Accuracy (%)", ms(b.accuracy)], ["Macro F1 (%)", ms(b.macro_f1)], ["Macro AUC", b.auc.toFixed(3)], ["Runs", b.runs]])}
      ${table(["Class", "Precision (%)", "Recall (%)", "F1 (%)"], b.per_class.map((r) => [r.class, ms(r.precision), ms(r.recall), ms(r.f1)]))}
      <h2 style="margin-top:16px">Comparison on identical splits (macro F1, %)</h2>
      ${table(["Model", "CICMalDroid 2020", "Drebin-215"], c.comparison.map((r) => [r.model, ms(r.maldroid_f1), ms(r.drebin_f1)]))}
      <p class="small" style="margin-top:10px">${c.comparison_note}</p></div>
    <div class="box" style="margin-top:14px"><h2>Static model · Drebin-215 · Benign / Malware</h2>
      <p class="small">${s.dataset_note}</p>
      ${stats([["Accuracy (%)", ms(s.accuracy)], ["Macro F1 (%)", ms(s.macro_f1)], ["AUC", s.auc.toFixed(3)], ["Runs", s.runs]])}</div>
    <div class="box" style="margin-top:14px"><h2>Explanation faithfulness</h2><p class="small">${c.faithfulness}</p></div>
    <p class="small" style="margin-top:14px">Deployed checkpoints: ${esc(c.deployed)}</p>`;
}
