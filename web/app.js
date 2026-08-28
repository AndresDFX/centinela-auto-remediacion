// deploy.sh reemplaza __API_URL__ por la URL real del HTTP API.
const API_URL = "__API_URL__";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

let ITEMS = [];

function status(msg, kind = "") {
  const el = $("status");
  el.textContent = msg || "";
  el.className = "status " + kind;
}

async function api(action, extra = {}) {
  const r = await fetch(API_URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ action, ...extra }),
  });
  const data = await r.json();
  if (!r.ok || data.error) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

function consoleUrl(sg) {
  const reg = sg.region || "us-east-1";
  return `https://${reg}.console.aws.amazon.com/ec2/home?region=${reg}#SecurityGroup:groupId=${sg.groupId}`;
}

function card(sg) {
  const abierto = sg.estado === "abierto";
  const reglas = sg.reglas.map((r) => `${r.proto}/${r.puerto} ← ${r.cidr}`).join(", ") || "(sin reglas abiertas)";
  return `
  <article class="card ${abierto ? "abierto" : "cerrado"} ${sg.peligroso ? "" : "safe"}" data-sg="${esc(sg.groupId)}">
    <div class="card-head">
      <span class="estado ${abierto ? "e-abierto" : "e-cerrado"}">${abierto ? "● ABIERTO" : "✓ CERRADO"}</span>
      <a class="consola" href="${consoleUrl(sg)}" target="_blank" rel="noopener" title="Ver este Security Group en la consola AWS">🔗 consola</a>
    </div>
    <h3>${sg.peligroso ? "🔴" : "🔵"} ${esc(sg.label)}</h3>
    <div class="meta"><code>${esc(sg.groupId)}</code> · <span class="rule">${esc(reglas)}</span></div>
    <div class="actions">
      <button class="btn-analizar">🧠 Analizar con IA</button>
      <button class="btn-remediar" ${abierto ? "" : "disabled"}>${abierto ? "Remediar" : "✓ Remediado"}</button>
    </div>
  </article>`;
}

async function cargar() {
  status("Cargando…");
  try {
    const { items } = await api("list");
    ITEMS = items;
    if (!items.length) {
      $("grid").innerHTML = `<p class="loading">No se encontraron Security Groups de demo (tag centinela-demo). ¿Se desplegó el stack con VpcId?</p>`;
    } else {
      $("grid").innerHTML = items.map(card).join("");
      wire();
    }
    const abiertos = items.filter((i) => i.estado === "abierto").length;
    status(`${items.length} recursos · ${abiertos} con problemas abiertos`, abiertos ? "warn" : "ok");
  } catch (e) {
    $("grid").innerHTML = `<p class="loading err">Error: ${esc(e.message)}</p>`;
    status("Error al cargar", "err");
  }
}

function wire() {
  document.querySelectorAll(".card").forEach((el) => {
    const sgId = el.dataset.sg;
    el.querySelector(".btn-analizar").addEventListener("click", () => analizar(sgId));
    el.querySelector(".btn-remediar").addEventListener("click", () => remediar(el, sgId));
  });
}

// ───────── Modal de análisis (ancho) ─────────
function alertaTradicional(sg) {
  const r = (sg.reglas && sg.reglas[0]) || { proto: "?", puerto: "?", cidr: "?" };
  return `
    <p class="old-line">⚠️ ALERTA: actividad en un Security Group.</p>
    <pre>Regla de ingreso en ${esc(sg.groupId)} (${esc(sg.region)}):
proto=${esc(r.proto)}  puerto=${esc(r.puerto)}  origen=${esc(r.cidr)}</pre>
    <p class="old-line">Acción requerida: revisar manualmente y abrir ticket.</p>
    <p class="old-line">Prioridad: (sin clasificar)</p>`;
}
function renderIA(a) {
  const sev = (a.severidad || "ALTA").toUpperCase();
  const dec = a.remediar_automaticamente ? "✅ Recomienda remediación automática" : "🔍 Recomienda revisión humana";
  return `
    <span class="badge sev-${sev}">${sev}</span>
    <div class="field"><div class="k">Hallazgo</div><div>${esc(a.titulo || "")}</div></div>
    <div class="field"><div class="k">Riesgo</div><div>${esc(a.riesgo || "")}</div></div>
    <div class="field"><div class="k">Decisión</div><div>${dec} — ${esc(a.justificacion || "")}</div></div>
    <div class="field"><div class="k">Fix — Terraform</div><pre>${esc(a.terraform || "(no provisto)")}</pre></div>
    <div class="field"><div class="k">Fix — AWS CLI</div><pre>${esc(a.cli_remediacion || "(no provisto)")}</pre></div>`;
}
function openModal(title, sgId) {
  $("modal-title").textContent = title;
  $("modal-sg").textContent = sgId;
  $("modal").hidden = false;
  document.body.classList.add("modal-open");
}
function closeModal() { $("modal").hidden = true; document.body.classList.remove("modal-open"); }

async function analizar(sgId) {
  const sg = ITEMS.find((i) => i.groupId === sgId);
  openModal((sg ? sg.label : "Análisis"), sgId);
  $("modal-body").innerHTML = `<div class="spinner">🧠 El Arquitecto de Seguridad IA está analizando…</div>`;
  try {
    const data = await api("analyze", { groupId: sgId });
    $("modal-body").innerHTML = `
      <div class="cols">
        <div class="col col-old"><h4>📟 Alerta tradicional</h4>${alertaTradicional(data.sg)}</div>
        <div class="col col-ai"><h4>🧠 Arquitecto de Seguridad IA</h4>${renderIA(data.analisis)}</div>
      </div>`;
  } catch (e) {
    $("modal-body").innerHTML = `<pre class="err">Error: ${esc(e.message)}</pre>`;
  }
}

async function remediar(el, sgId) {
  const btn = el.querySelector(".btn-remediar");
  btn.disabled = true; btn.textContent = "Remediando…";
  status(`Remediando ${sgId}…`);
  try {
    const data = await api("remediate", { groupId: sgId });
    if (data.remediado) {
      el.classList.remove("abierto"); el.classList.add("cerrado");
      const est = el.querySelector(".estado");
      est.className = "estado e-cerrado"; est.textContent = "✓ CERRADO";
      el.querySelector(".rule").textContent = "regla revocada ✅";
      btn.textContent = "✓ Remediado";
      const idx = ITEMS.findIndex((i) => i.groupId === sgId);
      if (idx >= 0) ITEMS[idx].estado = "cerrado";
      status(`✅ ${sgId}: ${data.revocadas} regla(s) revocada(s). Remediación real aplicada.`, "ok");
    } else {
      btn.disabled = false; btn.textContent = "Remediar";
      status(data.mensaje || "Nada que remediar", "warn");
    }
  } catch (e) {
    btn.disabled = false; btn.textContent = "Remediar";
    status(`Error: ${e.message}`, "err");
  }
}

async function rearmar() {
  if (!confirm("¿Re-abrir TODAS las reglas inseguras de demo para repetir la práctica?")) return;
  status("Re-armando problemas…");
  $("rearmar").disabled = true;
  try {
    await api("reset");
    await cargar();
    status("⟳ Problemas re-armados. Listo para otra ronda.", "ok");
  } catch (e) {
    status(`Error: ${e.message}`, "err");
  } finally {
    $("rearmar").disabled = false;
  }
}

$("refrescar").addEventListener("click", cargar);
$("rearmar").addEventListener("click", rearmar);
$("modal-close").addEventListener("click", closeModal);
$("modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });
cargar();
