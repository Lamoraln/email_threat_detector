const byId = (id) => document.getElementById(id);
const riskLabels = { high: "Alto riesgo", medium: "Riesgo medio", low: "Bajo riesgo" };
const riskColors = { high: "#fb8f93", medium: "#f1c774", low: "#6ce0b4" };
const sourceLabels = { smtp: "SMTP", upload: "Archivo EML", demo: "Demostración", legacy: "Historial anterior" };
const reviewLabels = { pending: "Pendiente", legitimate: "Legítimo", phishing: "Phishing" };
const componentLabels = { authentication_score: "Remitente", url_max_score: "Enlaces", nlp_content_score: "Contenido", attachment_max_score: "Adjuntos" };
const countFormat = new Intl.NumberFormat("es-CO");
const scoreFormat = new Intl.NumberFormat("es-CO", { style: "percent", maximumFractionDigits: 1 });
const dateFormat = new Intl.DateTimeFormat("es-CO", { dateStyle: "short", timeStyle: "short" });
const pageSize = 12;
let offset = 0;
let historyRequest = 0;
let detailRequest = 0;
let selectedScan = null;
let uploadBusy = false;
let maxBytes = 10 * 1024 * 1024;

function element(tag, className, content) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (content != null) node.textContent = content;
  return node;
}

async function request(url, options) {
  const response = await fetch(url, options);
  if (!response.ok) {
    const error = await response.json().catch(() => ({}));
    throw new Error(typeof error.detail === "string" ? error.detail : `La operación falló (${response.status}).`);
  }
  return response.status === 204 ? null : response.json();
}

function formatScore(score) {
  return score == null ? "—" : scoreFormat.format(score);
}

function formatDate(value) {
  const date = new Date((value || "").replace(" ", "T"));
  return Number.isFinite(date.getTime()) ? dateFormat.format(date) : "—";
}

function badge(level) {
  return element("span", `badge ${riskLabels[level] ? level : "neutral"}`, riskLabels[level] || "Sin nivel");
}

function updateNavigation() {
  const current = location.hash || "#resumen";
  for (const link of document.querySelectorAll(".nav-link")) {
    const active = link.getAttribute("href") === current;
    link.classList.toggle("active", active);
    if (active) link.setAttribute("aria-current", "location");
    else link.removeAttribute("aria-current");
  }
}

function filterParams() {
  const params = new URLSearchParams();
  for (const [id, key] of [["query", "q"], ["risk", "risk"], ["source", "source"], ["review", "review"]]) {
    const value = byId(id).value.trim();
    if (value) params.set(key, value);
  }
  return params;
}

function renderStats(stats) {
  for (const name of ["total", "high", "medium", "low"]) {
    byId(`count-${name}`).textContent = countFormat.format(stats[name]);
    byId(`chart-${name}`).textContent = countFormat.format(stats[name]);
  }
  byId("count-reviewed").textContent = `${countFormat.format(stats.reviewed)} con revisión`;

  const canvas = byId("risk-chart");
  const context = canvas.getContext("2d");
  const middle = canvas.width / 2;
  const radius = middle - 30;
  context.clearRect(0, 0, canvas.width, canvas.height);
  context.lineWidth = 18;
  context.strokeStyle = "#2c3a3d";
  context.beginPath();
  context.arc(middle, middle, radius, 0, Math.PI * 2);
  context.stroke();
  if (!stats.total) return;

  let start = -Math.PI / 2;
  for (const name of ["high", "medium", "low"]) {
    if (!stats[name]) continue;
    const angle = Math.PI * 2 * (stats[name] / stats.total);
    const gap = Math.min(angle * 0.10, 0.034);
    context.strokeStyle = riskColors[name];
    context.beginPath();
    context.arc(middle, middle, radius, start + gap, start + angle - gap);
    context.stroke();
    start += angle;
  }
}

async function updateStats() {
  try {
    renderStats(await request("/api/stats"));
    byId("service-status").textContent = "Panel conectado";
    byId("status-dot").className = "status-dot online";
  } catch {
    byId("service-status").textContent = "Sin conexión";
    byId("status-dot").className = "status-dot offline";
  }
}

async function updateModelStatus() {
  try {
    const status = await request("/api/status");
    maxBytes = status.max_message_bytes;
    const models = [];
    if (status.models.text) models.push("texto");
    if (status.models.url) models.push("URLs");
    byId("model-status").textContent = models.length ? `Modelos de ${models.join(" y ")} activos` : "Modo de reglas disponible";
  } catch {
    byId("model-status").textContent = "Estado de modelos sin datos";
  }
}

function renderHistory(page) {
  const rows = page.items.map((scan) => {
    const row = element("tr");
    const email = element("td");
    const subject = element("button", "subject", scan.subject || "(Sin asunto)");
    subject.type = "button";
    subject.addEventListener("click", () => openScan(scan.id));
    email.append(subject, element("span", "sender", scan.mail_from || "Remitente no disponible"));

    const risk = element("td");
    risk.append(badge(scan.risk_level), document.createTextNode(` ${formatScore(scan.global_risk_score)}`));
    row.append(email, risk, element("td", "", sourceLabels[scan.source] || "—"),
      element("td", "", reviewLabels[scan.review] || "—"), element("td", "", formatDate(scan.timestamp)));
    return row;
  });
  byId("history-rows").replaceChildren(...rows);
  byId("table-scroll").hidden = !rows.length;
  byId("history-empty").hidden = Boolean(rows.length);
  byId("history-empty").className = "empty";
  byId("history-empty").textContent = filterParams().size
    ? "Ningún correo coincide con estos filtros."
    : "Aún no hay correos analizados. Importa un EML o prueba una demostración.";
  byId("pagination").hidden = !rows.length;
  byId("history-range").textContent = `${offset + 1}–${offset + rows.length} de ${page.total}`;
  byId("previous").disabled = offset === 0;
  byId("next").disabled = offset + page.limit >= page.total;
}

async function updateHistory() {
  const attempt = ++historyRequest;
  const filters = filterParams();
  byId("export").href = `/api/export.csv?${filters}`;
  filters.set("limit", pageSize);
  filters.set("offset", offset);
  try {
    const page = await request(`/api/history?${filters}`);
    if (attempt !== historyRequest) return;
    if (!page.items.length && offset > 0) {
      offset = Math.max(0, Math.floor((page.total - 1) / pageSize) * pageSize);
      return updateHistory();
    }
    renderHistory(page);
  } catch (error) {
    if (attempt !== historyRequest) return;
    byId("table-scroll").hidden = true;
    byId("pagination").hidden = true;
    byId("history-empty").hidden = false;
    byId("history-empty").className = "empty error";
    byId("history-empty").textContent = `No se pudo cargar el historial. ${error.message}`;
  }
}

function refresh() {
  return Promise.all([updateHistory(), updateStats()]);
}

function showOperation(message, failed = false) {
  const status = byId("upload-status");
  status.hidden = false;
  status.textContent = message;
  status.classList.toggle("error", failed);
}

function setUploadBusy(busy) {
  uploadBusy = busy;
  for (const id of ["choose-files", "run-demo", "mode", "demo-case"]) byId(id).disabled = busy;
  byId("dropzone").setAttribute("aria-busy", String(busy));
}

async function scanFiles(list) {
  if (uploadBusy || !list.length) return;
  const files = [...list];
  const mode = byId("mode").value;
  const failures = [];
  let latest;
  let count = 0;
  setUploadBusy(true);
  try {
    for (const [index, file] of files.entries()) {
      showOperation(`Analizando ${index + 1} de ${files.length} · ${file.name}`);
      try {
        if (!file.name.toLowerCase().endsWith(".eml")) throw new Error("El archivo debe tener extensión .eml.");
        if (file.size > maxBytes) throw new Error("El archivo supera el tamaño permitido.");
        latest = await request(`/api/scans?mode=${mode}`, {
          method: "POST", headers: { "Content-Type": "message/rfc822" }, body: file,
        });
        count++;
      } catch (error) {
        failures.push(`${file.name}: ${error.message}`);
      }
    }
    const summary = count === 1 ? "1 correo analizado." : `${count} correos analizados.`;
    const errors = failures.length > 3 ? [...failures.slice(0, 3), `y ${failures.length - 3} más.`] : failures;
    showOperation([summary, ...errors].join(" "), Boolean(failures.length));
    if (latest) {
      offset = 0;
      await refresh();
      if (files.length === 1) showScan(latest);
    }
  } finally {
    setUploadBusy(false);
    byId("files").value = "";
  }
}

async function scanDemo() {
  if (uploadBusy) return;
  setUploadBusy(true);
  showOperation("Analizando el correo de demostración…");
  try {
    const scan = await request(`/api/demo/${byId("demo-case").value}?mode=${byId("mode").value}`, { method: "POST" });
    showOperation("Correo de demostración analizado.");
    offset = 0;
    await refresh();
    showScan(scan);
  } catch (error) {
    showOperation(error.message, true);
  } finally {
    setUploadBusy(false);
  }
}

function block(title) {
  const node = element("section", "detail-block");
  if (title) node.append(element("h3", "", title));
  return node;
}

function listItems(items) {
  const list = element("ul");
  list.append(...items.map((item) => element("li", "", item)));
  return list;
}

function displayUrl(raw) {
  return raw.replace(/^https?:\/\//i, (scheme) => scheme.replace("http", "hxxp")).replaceAll(".", "[.]");
}

function evidenceDetails(title, entries, describe) {
  const section = block(title);
  const list = element("div", "details-list");
  if (!entries.length) list.append(element("p", "", "Sin elementos encontrados."));
  for (const entry of entries) {
    const item = describe(entry);
    const detail = element("details");
    detail.append(element("summary", "", `${item.label} · ${formatScore(item.score)}`));
    if (item.description) detail.append(element("p", "", item.description));
    if (item.code) detail.append(element("code", "", item.code));
    if (item.reasons.length) detail.append(listItems(item.reasons));
    list.append(detail);
  }
  section.append(list);
  return section;
}

function showScan(scan) {
  detailRequest++;
  selectedScan = scan;
  const detail = scan.details || {};
  byId("detail-title").textContent = scan.subject || "(Sin asunto)";
  byId("detail-meta").textContent = `#${scan.id} · ${sourceLabels[scan.source] || "—"} · ${formatDate(scan.timestamp)}`;
  byId("detail-from").textContent = [scan.mail_from || "Remitente no disponible", scan.sender_ip].filter(Boolean).join(" · ");
  const body = byId("detail-body");

  const summary = block();
  const overview = element("div", "detail-summary");
  overview.append(badge(scan.risk_level), element("strong", "", formatScore(scan.global_risk_score)));
  if (detail.mode) overview.append(element("span", "", detail.mode === "hybrid" ? "Modo híbrido" : "Solo reglas"));
  if (detail.rules_only_score != null) overview.append(element("span", "", `Solo reglas: ${formatScore(detail.rules_only_score)}`));
  if (detail.analysis_ms != null) overview.append(element("span", "", `${countFormat.format(detail.analysis_ms)} ms de análisis`));
  summary.append(overview);

  const factors = block("Señales que explican el puntaje");
  const reasons = detail.contributing_factors || [];
  factors.append(reasons.length ? listItems(reasons) : element("p", "", "Sin evidencias registradas."));
  if (detail.correlation) {
    const { base_score, corroboration_bonus } = detail.correlation;
    factors.append(element("p", "", `Puntaje base ${formatScore(base_score)} · Correlación +${formatScore(corroboration_bonus)}`));
  }

  const components = block("Puntaje por componente");
  const grid = element("div", "component-grid");
  for (const [key, label] of Object.entries(componentLabels)) {
    const score = detail.component_scores?.[key];
    const row = element("label", "", label);
    const progress = element("progress");
    progress.max = 1;
    progress.value = score ?? 0;
    row.append(element("span", "", formatScore(score)), progress);
    grid.append(row);
  }
  components.append(grid);

  body.replaceChildren(summary, factors, components);
  if (detail.authentication) {
    const auth = block("Autenticación declarada");
    const entries = ["spf", "dkim", "dmarc"].map((protocol) => {
      const status = detail.authentication[`${protocol}_status`];
      return `${protocol.toUpperCase()} · ${status && status !== "unknown" ? status : "Sin resultado"}`;
    });
    const domains = [
      ["From", detail.authentication.from_domain],
      ["Reply-To", detail.authentication.reply_to_domain],
      ["Retorno", detail.authentication.return_domain],
    ].filter(([, domain]) => domain);
    auth.append(listItems(entries), element("p", "", "Resultados leídos de las cabeceras del mensaje, sin verificación independiente."));
    if (domains.length) {
      auth.append(element("p", "", domains.map(([field, domain]) => field + " · " + domain).join(" | ")));
    }
    body.append(auth);
  }
  if (detail.text_analysis?.model_score != null) {
    const text = block("Clasificador textual");
    text.append(element("p", "", `Puntaje del modelo ${formatScore(detail.text_analysis.model_score)} ·
      Puntaje de reglas ${formatScore(detail.text_analysis.rules_score)} · ${detail.text_analysis.model_version}`));
    body.append(text);
  }
  if (Array.isArray(detail.urls)) {
    body.append(evidenceDetails(`Enlaces (${detail.urls.length})`, detail.urls, (url) => ({
      label: displayUrl(url.url), score: url.url_risk_score, reasons: url.details || [],
      description: url.model_score == null ? "" : `Puntaje del clasificador de URLs ${formatScore(url.model_score)}`,
    })));
  }
  if (Array.isArray(detail.attachments)) {
    body.append(evidenceDetails(`Adjuntos (${detail.attachments.length})`, detail.attachments, (attachment) => ({
      label: attachment.filename, score: attachment.attachment_risk_score, reasons: attachment.details || [],
      description: [attachment.content_type, attachment.size_bytes == null ? null : `${countFormat.format(attachment.size_bytes)} bytes`,
        attachment.entropy == null ? null : `Entropía ${countFormat.format(attachment.entropy)} bits/byte`].filter(Boolean).join(" · "),
      code: attachment.sha256 ? `SHA-256 ${attachment.sha256}` : "",
    })));
  }
  if (detail.notes?.length) {
    const notes = block("Alcance del análisis");
    notes.append(listItems(detail.notes));
    body.append(notes);
  }
  body.append(reviewActions(scan));
  const dialog = byId("detail");
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}

function reviewActions(scan) {
  const container = element("div", "review-actions");
  const label = element("label", "", "Revisión manual");
  label.htmlFor = "detail-review";
  const input = element("select");
  input.id = "detail-review";
  for (const [value, text] of Object.entries(reviewLabels)) {
    const option = element("option", "", text);
    option.value = value;
    input.append(option);
  }
  input.value = scan.review || "pending";
  const save = element("button", "button subtle", "Guardar revisión");
  const remove = element("button", "button subtle remove", "Eliminar análisis");
  const status = element("p", "operation-status");
  status.setAttribute("role", "status");
  save.addEventListener("click", async () => {
    save.disabled = true;
    const review = input.value;
    try {
      await request(`/api/scans/${scan.id}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ review }),
      });
      scan.review = review;
      status.classList.remove("error");
      status.textContent = "Revisión guardada.";
      await refresh();
    } catch (error) {
      status.classList.add("error");
      status.textContent = error.message;
    } finally {
      save.disabled = false;
    }
  });
  remove.addEventListener("click", () => byId("confirm-delete").showModal());
  container.append(label, input, save, remove, status);
  return container;
}

async function openScan(scanId) {
  const attempt = ++detailRequest;
  try {
    const scan = await request(`/api/scans/${scanId}`);
    if (attempt === detailRequest) showScan(scan);
  } catch (error) {
    if (attempt !== detailRequest) return;
    byId("history-empty").hidden = false;
    byId("history-empty").className = "empty error";
    byId("history-empty").textContent = error.message;
  }
}

byId("choose-files").addEventListener("click", () => byId("files").click());
byId("files").addEventListener("change", (event) => scanFiles(event.target.files));
byId("run-demo").addEventListener("click", scanDemo);
const dropzone = byId("dropzone");
dropzone.addEventListener("dragover", (event) => {
  if (!Array.from(event.dataTransfer.types).includes("Files")) return;
  event.preventDefault();
  if (!uploadBusy) dropzone.classList.add("dragging");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragging"));
dropzone.addEventListener("drop", (event) => {
  event.preventDefault();
  dropzone.classList.remove("dragging");
  scanFiles(event.dataTransfer.files);
});
window.addEventListener("dragover", (event) => {
  if (Array.from(event.dataTransfer.types).includes("Files")) event.preventDefault();
});
window.addEventListener("drop", (event) => {
  if (event.dataTransfer.files.length) event.preventDefault();
});

let filterTimer;
function filterHistory() {
  clearTimeout(filterTimer);
  offset = 0;
  updateHistory();
}
byId("query").addEventListener("input", () => {
  clearTimeout(filterTimer);
  filterTimer = setTimeout(filterHistory, 250);
});
for (const id of ["risk", "source", "review"]) byId(id).addEventListener("change", filterHistory);
byId("previous").addEventListener("click", () => { offset = Math.max(0, offset - pageSize); updateHistory(); });
byId("next").addEventListener("click", () => { offset += pageSize; updateHistory(); });
byId("refresh").addEventListener("click", () => { refresh(); updateModelStatus(); });
byId("close-detail").addEventListener("click", () => byId("detail").close());
byId("detail").addEventListener("close", () => { detailRequest++; });
byId("cancel-delete").addEventListener("click", () => byId("confirm-delete").close());
byId("delete-confirmed").addEventListener("click", async (event) => {
  if (!selectedScan) return;
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await request(`/api/scans/${selectedScan.id}`, { method: "DELETE" });
    byId("confirm-delete").close();
    byId("detail").close();
    await refresh();
  } catch (error) {
    byId("confirm-delete").querySelector("p").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
window.addEventListener("hashchange", updateNavigation);
updateNavigation();
renderStats({ total: 0, high: 0, medium: 0, low: 0, reviewed: 0 });
refresh();
updateModelStatus();
setInterval(() => {
  if (!document.hidden && !uploadBusy && !byId("detail").open) refresh();
}, 15000);
