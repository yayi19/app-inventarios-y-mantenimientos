// Estado global en memoria del usuario autenticado y listas cargadas desde la API.
const state = { user: null, assets: [], maintenance: [] };

// aunque sean selectores, se deben colocar nombres indentificativos par apoder ser entendidos
// Atajos de consulta DOM (un elemento y lista de elementos).
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

// Escapa caracteres HTML especiales para prevenir inyección XSS al renderizar plantillas.
function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

// Ejecuta fetch con cookies de sesión; si recibe 401 intenta renovar el token con /api/refresh una vez.
async function authorizedFetch(path, options = {}, retry = true) {
  const response = await fetch(path, { credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) }, ...options });
  if (response.status === 401 && retry && path !== "/api/login" && path !== "/api/refresh") {
    const refreshed = await fetch("/api/refresh", { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: "{}" });
    if (refreshed.ok) return authorizedFetch(path, options, false);
  }
  return response;
}

// Wrapper de API JSON: parsea la respuesta y lanza Error con el mensaje del servidor si falla.
async function api(path, options = {}) {
  const response = await authorizedFetch(path, options);
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) throw new Error(payload?.error || `Error ${response.status}`);
  return payload;
}

// Muestra una notificación flotante temporal (éxito o error) en la esquina inferior derecha.
function showToast(message, isError = false) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.toggle("error", isError);
  toast.classList.add("visible");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove("visible"), 3200);
}

// Escribe o limpia un mensaje de error en el contenedor indicado.
function setError(selector, message = "") {
  $(selector).textContent = message;
}

// Convierte un formulario HTML en un objeto plano { campo: valor }.
function formObject(form) {
  return Object.fromEntries(new FormData(form).entries());
}

// Formatea fechas ISO (AAAA-MM-DD) al formato local DD/MM/AAAA para mostrarlas en tablas.
function formatDate(value) {
  if (!value) return "Sin fecha";
  const [year, month, day] = value.slice(0, 10).split("-");
  return year && month && day ? `${day}/${month}/${year}` : value;
}

// Devuelve la etiqueta visual (badge) correspondiente al estado del equipo.
function statusTag(status) {
  const css = status === "Activo" ? "active" : status === "En mantenimiento" ? "repair" : "retired";
  return `<span class="status ${css}">${escapeHTML(status || "Sin estado")}</span>`;
}

// Cambia la vista activa en pantalla, actualiza la navegación lateral y recarga sus datos.
function showView(name) {
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
  $$(".nav-item").forEach((button) => button.classList.toggle("selected", button.dataset.view === name));
  if (name === "inicio") refreshSummary().catch((error) => showToast(error.message, true));
  if (name === "registro-mantenimientos") refreshAssets().catch((error) => showToast(error.message, true));
  if (name === "mantenimientos") loadAssetOptions().catch((error) => showToast(error.message, true));
  if (name === "informes") refreshReport().catch((error) => showToast(error.message, true));
  if (name === "usuarios" && state.user?.role === "admin") refreshUsers().catch((error) => showToast(error.message, true));
}

// Convierte el periodo seleccionado en Resumen en parámetros ?from=...&to=... para la API.
function getSummaryParams() {
  const period = $("#summary-period")?.value || "all";
  const params = new URLSearchParams();
  const today = new Date();
  const toIso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  if (period === "month") {
    params.set("from", `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}-01`);
    params.set("to", toIso(today));
  } else if (period === "year") {
    params.set("from", `${today.getFullYear()}-01-01`);
    params.set("to", toIso(today));
  } else if (period === "30d") {
    const start = new Date(today);
    start.setDate(start.getDate() - 30);
    params.set("from", toIso(start));
    params.set("to", toIso(today));
  }
  return params;
}

// Formatea un número como porcentaje limpio (ej. 85.7% o 100%).
function formatPct(value) {
  const num = Number(value || 0);
  return `${num.toFixed(1).replace(/\.0$/, "")}%`;
}

// Las gráficas y barras se generan como SVG puro (sin atributos style=) para cumplir con la CSP `style-src 'self'`.
function renderProgressBarSvg(pct, tone = "blue") {
  const clamped = Math.max(0, Math.min(100, Number(pct || 0)));
  return `<svg class="bar-svg" viewBox="0 0 100 8" preserveAspectRatio="none" role="img" aria-label="${escapeHTML(formatPct(clamped))}">
    <rect class="bar-track" x="0" y="0" width="100" height="8"></rect>
    ${clamped > 0 ? `<rect class="bar-fill bar-${escapeHTML(tone)}" x="0" y="0" width="${clamped}" height="8"></rect>` : ""}
  </svg>`;
}

// Dibuja una barra horizontal segmentada (Preventivo en azul, Correctivo en ámbar) por técnico.
function renderSegmentedBarSvg(row, maxTotal) {
  const scale = maxTotal > 0 ? (row.total / maxTotal) * 100 : 0;
  const denom = row.total || 1;
  const wPrev = (row.preventivo / denom) * scale;
  const wCorr = (row.correctivo / denom) * scale;
  const xCorr = wPrev;
  return `<svg class="bar-svg segmented" viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label="${escapeHTML(formatPct(row.pct_total))}">
    <rect class="bar-track" x="0" y="0" width="100" height="10"></rect>
    ${wPrev > 0 ? `<rect class="bar-prev" x="0" y="0" width="${wPrev.toFixed(2)}" height="10"></rect>` : ""}
    ${wCorr > 0 ? `<rect class="bar-corr" x="${xCorr.toFixed(2)}" y="0" width="${wCorr.toFixed(2)}" height="10"></rect>` : ""}
  </svg>`;
}

// Dibuja la gráfica de dona SVG con la distribución porcentual por tipo de mantenimiento.
function renderDonutSvg(byType, total) {
  if (!total || !byType.length) {
    return `<p class="empty">Sin intervenciones en este periodo.</p>`;
  }
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const classForType = (type) => {
    if (type === "Preventivo") return "donut-prev";
    if (type === "Correctivo") return "donut-corr";
    return "donut-inv";
  };
  const swatchForType = (type) => {
    if (type === "Preventivo") return "swatch-prev";
    if (type === "Correctivo") return "swatch-corr";
    return "swatch-inv";
  };
  let offset = 0;
  const circles = byType.map((item) => {
    const length = (item.count / total) * circumference;
    const dashOffset = -offset;
    offset += length;
    return `<circle class="donut-seg ${classForType(item.type)}" cx="70" cy="70" r="${radius}" stroke-dasharray="${length.toFixed(2)} ${circumference.toFixed(2)}" stroke-dashoffset="${dashOffset.toFixed(2)}"></circle>`;
  }).join("");

  const legend = byType.map((item) => `
    <li class="donut-legend-row">
      <span class="legend-item"><i class="swatch ${swatchForType(item.type)}"></i>${escapeHTML(item.type)}</span>
      <span class="donut-legend-val"><strong>${item.count}</strong> <small>(${escapeHTML(formatPct(item.pct))})</small></span>
    </li>`).join("");

  return `
    <div class="donut-chart-box">
      <svg class="donut-svg" viewBox="0 0 140 140" role="img" aria-label="Distribución por tipo de intervención">
        <circle class="donut-track" cx="70" cy="70" r="${radius}"></circle>
        ${circles}
        <text class="donut-total-num" x="70" y="67" text-anchor="middle">${total}</text>
        <text class="donut-total-label" x="70" y="84" text-anchor="middle">Total</text>
      </svg>
    </div>
    <ul class="donut-legend">${legend}</ul>`;
}

// Carga las estadísticas del panel Resumen: KPIs reales, avance por técnico, distribución por tipo y mantenimientos por área.
async function refreshSummary() {
  const params = getSummaryParams();
  const qs = params.toString();
  const summary = await api(`/api/summary${qs ? `?${qs}` : ""}`);

  // Tarjetas KPI con cifras reales (sin porcentajes especulativos sobre un inventario incompleto).
  $("#stat-assets").textContent = summary.assets;
  $("#stat-assets-sub").textContent = `${summary.computing_assets ?? 0} de cómputo · ${summary.other_assets ?? 0} otros`;
  $("#stat-total-maint").textContent = summary.total_maintenance ?? 0;
  $("#stat-total-maint-sub").textContent = `${summary.total_preventivo ?? 0} preventivos · ${summary.total_correctivo ?? 0} correctivos`;
  $("#stat-month").textContent = summary.maintenance_this_month ?? 0;
  $("#stat-month-sub").textContent = "Preventivos y correctivos este mes";
  $("#stat-inv-hv").textContent = summary.inventario_hv_count ?? 0;
  $("#stat-inv-hv-sub").textContent = "Hojas de vida e inventarios aparte";

  // Tabla de participación por técnico (azul = Preventivo, naranja = Correctivo).
  const techs = summary.by_technician || [];
  const maxTechTotal = techs.reduce((max, item) => Math.max(max, item.total), 0);
  const foot = $("#tech-stats-foot");
  if (techs.length) {
    $("#tech-stats-table").innerHTML = techs.map((item) => `
      <tr>
        <td>
          <strong>${escapeHTML(item.technician)}</strong>
          <small>${item.last_date ? `Última: ${escapeHTML(formatDate(item.last_date))}` : "Sin fecha registrada"}</small>
        </td>
        <td class="num"><span class="pill pill-prev">${item.preventivo}</span></td>
        <td class="num"><span class="pill pill-corr">${item.correctivo}</span></td>
        <td class="num"><strong>${item.total}</strong></td>
        <td class="bar-cell">
          <div class="bar-row">
            ${renderSegmentedBarSvg(item, maxTechTotal)}
            <span class="bar-pct">${escapeHTML(formatPct(item.pct_total))}</span>
          </div>
        </td>
        <td class="num"><strong>${item.unique_assets} eq.</strong></td>
      </tr>`).join("");
    const sumPrev = techs.reduce((acc, t) => acc + t.preventivo, 0);
    const sumCorr = techs.reduce((acc, t) => acc + t.correctivo, 0);
    const sumUnique = techs.reduce((acc, t) => acc + t.unique_assets, 0);
    foot.hidden = false;
    foot.innerHTML = `
      <tr>
        <td><strong>Total (${techs.length} técnico${techs.length === 1 ? "" : "s"})</strong></td>
        <td class="num"><strong>${sumPrev}</strong></td>
        <td class="num"><strong>${sumCorr}</strong></td>
        <td class="num"><strong>${summary.total_maintenance}</strong></td>
        <td><strong>100%</strong></td>
        <td class="num"><strong>${sumUnique} eq.</strong></td>
      </tr>`;
  } else {
    $("#tech-stats-table").innerHTML = `<tr><td colspan="6" class="empty">No hay mantenimientos (Preventivo/Correctivo) en este periodo.</td></tr>`;
    foot.hidden = true;
    foot.innerHTML = "";
  }

  $("#type-chart-wrap").innerHTML = renderDonutSvg(summary.by_type || [], summary.total_maintenance || 0);

  // Gráfica de mantenimientos por área: usa la misma paleta (azul = Preventivo, naranja = Correctivo)
  // y muestra 100% ejecutado sobre los mantenimientos registrados en cada área.
  const areas = summary.by_area || [];
  const maxAreaTotal = areas.reduce((max, item) => Math.max(max, item.total), 0);
  $("#area-stats-list").innerHTML = areas.length ? areas.map((item) => `
    <div class="area-progress-item">
      <div class="area-progress-meta">
        <strong>${escapeHTML(item.area)}</strong>
        <span>${item.total} mant. (${escapeHTML(formatPct(item.pct_share))} del total) · <b>${escapeHTML(formatPct(item.pct))}</b></span>
      </div>
      ${renderSegmentedBarSvg(item, maxAreaTotal)}
    </div>`).join("") : `<p class="empty">Sin mantenimientos registrados por área.</p>`;

  const rows = await api(`/api/maintenance${qs ? `?${qs}` : ""}`);
  state.maintenance = rows.maintenance;
  const recent = state.maintenance.slice(0, 8);
  $("#recent-table").innerHTML = recent.length ? recent.map((event) => `
    <tr><td>${escapeHTML(formatDate(event.maintenance_date))}</td>
    <td><strong>${escapeHTML(event.hostname || event.asset_code || event.serial || "Equipo")}</strong><small>${escapeHTML(`${event.brand || ""} ${event.model || ""}`.trim())}</small></td>
    <td>${escapeHTML(event.maintenance_type)}</td><td>${escapeHTML(event.technician)}</td><td>${escapeHTML(event.entered_by_name || "")}</td></tr>`).join("") : `<tr><td colspan="5" class="empty">Aún no hay intervenciones.</td></tr>`;
}

// Carga la tabla de Registro de mantenimientos con Hostname, Placa y Técnico del último mantenimiento.
async function refreshAssets() {
  const q = encodeURIComponent($("#asset-search").value.trim());
  const status = encodeURIComponent($("#asset-status-filter").value);
  const result = await api(`/api/assets?q=${q}&status=${status}`);
  state.assets = result.assets;
  $("#assets-table").innerHTML = state.assets.length ? state.assets.map((asset) => {
    const techDetail = [asset.last_maintenance_type, asset.last_maintenance_date ? formatDate(asset.last_maintenance_date) : ""].filter(Boolean).join(" · ");
    return `
    <tr>
      <td><strong>${escapeHTML(asset.hostname || "Sin hostname")}</strong></td>
      <td>${escapeHTML(asset.asset_code || "—")}</td>
      <td>${escapeHTML([asset.asset_type, asset.brand, asset.model].filter(Boolean).join(" · "))}</td>
      <td>${escapeHTML(asset.serial || "—")}</td>
      <td>${escapeHTML([asset.tower, asset.floor, asset.area, asset.physical_location].filter(Boolean).join(" · ") || "Sin ubicación")}</td>
      <td><strong>${escapeHTML(asset.last_technician || "Sin mantenimiento")}</strong>${techDetail ? `<small>${escapeHTML(techDetail)}</small>` : ""}</td>
      <td>${statusTag(asset.status)}</td>
      <td><button class="row-button" type="button" data-edit-asset="${asset.id}">Editar</button></td>
    </tr>`;
  }).join("") : `<tr><td colspan="8" class="empty">No hay equipos que coincidan con la búsqueda.</td></tr>`;
  $("#assets-count").textContent = `${state.assets.length} equipo(s) en esta vista. La tabla muestra hasta 1.000 resultados.`;
  $$("[data-edit-asset]").forEach((button) => button.addEventListener("click", () => editAsset(Number(button.dataset.editAsset))));
  await loadAssetOptions();
}

// Rellena el selector de equipos en el formulario de Mantenimientos.
async function loadAssetOptions() {
  const result = await api("/api/assets");
  state.assets = result.assets;
  const select = $("#maintenance-asset");
  const current = select.value;
  select.innerHTML = `<option value="">Selecciona un equipo</option>` + state.assets.map((asset) => {
    const main = asset.hostname || asset.asset_code || asset.serial || `Equipo ${asset.id}`;
    const detail = [asset.asset_type, asset.brand, asset.model, asset.serial].filter(Boolean).join(" · ");
    return `<option value="${asset.id}">${escapeHTML(main)}${detail ? ` — ${escapeHTML(detail)}` : ""}</option>`;
  }).join("");
  if (current) select.value = current;
}

// Abre el panel del formulario de equipo en modo creación (asset=null) o edición.
function openAssetForm(asset = null) {
  const wrap = $("#asset-form-wrap");
  const form = $("#asset-form");
  form.reset();
  $("#asset-id").value = asset?.id || "";
  $("#asset-form-title").textContent = asset ? "Editar equipo" : "Registrar equipo";
  if (asset) {
    for (const [key, value] of Object.entries(asset)) {
      const field = form.elements.namedItem(key);
      if (field && typeof value === "string") field.value = value;
    }
  }
  setError("#asset-error");
  wrap.hidden = false;
  wrap.scrollIntoView({ behavior: "smooth", block: "start" });
}

// Consulta un equipo por ID en la API y abre el formulario cargado con sus datos.
async function editAsset(id) {
  try {
    const result = await api(`/api/assets/${id}`);
    openAssetForm(result.asset);
  } catch (error) {
    showToast(error.message, true);
  }
}

// Consulta el historial de mantenimientos con los filtros activos y llena la tabla de Informes.
async function refreshReport() {
  const params = new URLSearchParams();
  if ($("#report-from").value) params.set("from", $("#report-from").value);
  if ($("#report-to").value) params.set("to", $("#report-to").value);
  if ($("#report-type").value) params.set("type", $("#report-type").value);
  const result = await api(`/api/maintenance?${params.toString()}`);
  state.maintenance = result.maintenance;
  $("#report-table").innerHTML = state.maintenance.length ? state.maintenance.map((event) => `
    <tr><td>${escapeHTML(formatDate(event.maintenance_date))}</td>
    <td><strong>${escapeHTML(event.hostname || event.asset_code || event.serial || "Equipo")}</strong><small>${escapeHTML(`${event.asset_type || ""} ${event.brand || ""} ${event.model || ""}`.trim())}</small></td>
    <td>${escapeHTML(event.area || "—")}</td><td>${escapeHTML(event.maintenance_type)}</td>
    <td>${escapeHTML(event.technician)}</td><td><strong>${escapeHTML(event.work_performed)}</strong>
      <details class="detail-block"><summary>Ver diagnóstico y cierre</summary>
        <p><b>Diagnóstico:</b> ${escapeHTML(event.diagnosis || "Sin dato")}</p>
        <p><b>Verificación final:</b> ${escapeHTML(event.final_checks || "Sin dato")}</p>
        <p><b>Recomendaciones:</b> ${escapeHTML(event.recommendations || "Sin dato")}</p>
        <p><b>Observaciones:</b> ${escapeHTML(event.observations || "Sin dato")}</p>
        <p><b>Solicitante:</b> ${escapeHTML(event.requester || "Sin dato")}</p>
      </details></td><td>${escapeHTML(event.entered_by_name || "")}</td></tr>`).join("") : `<tr><td colspan="7" class="empty">No hay intervenciones para esos filtros.</td></tr>`;
  $("#report-count").textContent = `${state.maintenance.length} registro(s) encontrados.`;
}

// Carga la tabla de cuentas de usuario (solo disponible para rol admin).
async function refreshUsers() {
  const result = await api("/api/users");
  $("#users-table").innerHTML = result.users.map((user) => `<tr><td>${escapeHTML(user.username)}</td><td>${escapeHTML(user.display_name)}</td><td>${escapeHTML(user.role)}</td><td>${user.active ? "Activo" : "Inactivo"}</td></tr>`).join("");
}

// Inicializa la interfaz principal tras iniciar sesión y aplica restricciones visuales según el rol.
async function startApp(user) {
  state.user = user;
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  $("#current-user").textContent = `${user.display_name} · ${user.role}`;
  $("#users-nav").hidden = user.role !== "admin";
  if (user.role === "reader") {
    $$("[data-open-asset], [data-open-maintenance]").forEach((button) => { button.hidden = true; });
    $("#view-mantenimientos .always-visible").hidden = true;
  }
  await refreshSummary();
  await refreshAssets();
  showView("inicio");
}

// Descarga archivos CSV protegidos usando las cookies de sesión actuales.
async function download(path) {
  try {
    const response = await authorizedFetch(path);
    if (!response.ok) throw new Error("No se pudo descargar el informe.");
    const blob = await response.blob(), link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = path.includes("maintenance") ? "informe_mantenimientos.csv" : "registro_mantenimientos.csv";
    document.body.append(link); link.click(); link.remove(); URL.revokeObjectURL(link.href);
  } catch (error) { showToast(error.message, true); }
}

document.addEventListener("DOMContentLoaded", async () => {
  $("#maintenance-form").elements.namedItem("maintenance_date").value = new Date().toISOString().slice(0, 10);
  for (const button of $$("[data-view]")) {
    button.addEventListener("click", (event) => {
      if (button.tagName === "A") event.preventDefault();
      showView(button.dataset.view);
    });
  }
  for (const button of $$("[data-open-asset]")) {
    button.addEventListener("click", () => {
      showView("registro-mantenimientos");
      openAssetForm();
    });
  }
  for (const button of $$("[data-open-maintenance]")) {
    button.addEventListener("click", () => {
      showView("mantenimientos");
      $("#maintenance-asset")?.focus();
    });
  }
  $("#summary-period").addEventListener("change", () => refreshSummary().catch((error) => showToast(error.message, true)));
  $("#asset-search").addEventListener("input", () => refreshAssets().catch((error) => showToast(error.message, true)));
  $("#asset-status-filter").addEventListener("change", () => refreshAssets().catch((error) => showToast(error.message, true)));
  $("#cancel-asset").addEventListener("click", () => { $("#asset-form-wrap").hidden = true; });
  $("#cancel-asset-bottom").addEventListener("click", () => { $("#asset-form-wrap").hidden = true; });
  $("#run-report").addEventListener("click", () => refreshReport().catch((error) => showToast(error.message, true)));
  $("#report-type").addEventListener("change", () => refreshReport().catch((error) => showToast(error.message, true)));
  $("#export-assets").addEventListener("click", () => {
    const params = new URLSearchParams();
    if ($("#asset-search").value.trim()) params.set("q", $("#asset-search").value.trim());
    if ($("#asset-status-filter").value) params.set("status", $("#asset-status-filter").value);
    download(`/api/export/assets.csv?${params.toString()}`);
  });
  $("#export-maintenance").addEventListener("click", () => {
    const params = new URLSearchParams();
    if ($("#report-from").value) params.set("from", $("#report-from").value);
    if ($("#report-to").value) params.set("to", $("#report-to").value);
    if ($("#report-type").value) params.set("type", $("#report-type").value);
    download(`/api/export/maintenance.csv?${params.toString()}`);
  });
  $("#print-report").addEventListener("click", () => window.print());

  $("#login-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    setError("#login-error");
    try {
      const result = await api("/api/login", { method: "POST", body: JSON.stringify(formObject(event.currentTarget)) });
      await startApp(result.user);
    } catch (error) {
      setError("#login-error", error.message);
    }
  });

  $("#logout-button").addEventListener("click", async () => {
    try { await api("/api/logout", { method: "POST", body: "{}" }); } finally { location.reload(); }
  });

  $("#asset-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    const id = $("#asset-id").value;
    const data = formObject(form);
    setError("#asset-error");
    try {
      await api(id ? `/api/assets/${id}` : "/api/assets", { method: id ? "PUT" : "POST", body: JSON.stringify(data) });
      $("#asset-form-wrap").hidden = true;
      showToast(id ? "Equipo actualizado." : "Equipo registrado.");
      await refreshAssets();
      await refreshSummary();
    } catch (error) {
      setError("#asset-error", error.message);
    }
  });

  $("#maintenance-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    setError("#maintenance-error");
    try {
      await api("/api/maintenance", { method: "POST", body: JSON.stringify(formObject(event.currentTarget)) });
      event.currentTarget.reset();
      event.currentTarget.elements.namedItem("maintenance_date").value = new Date().toISOString().slice(0, 10);
      showToast("Intervención guardada en el historial.");
      await refreshSummary();
      await refreshReport();
      await loadAssetOptions();
    } catch (error) {
      setError("#maintenance-error", error.message);
    }
  });

  $("#user-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    setError("#user-error");
    try {
      await api("/api/users", { method: "POST", body: JSON.stringify(formObject(event.currentTarget)) });
      event.currentTarget.reset();
      showToast("Usuario creado.");
      await refreshUsers();
    } catch (error) {
      setError("#user-error", error.message);
    }
  });

  try {
    const result = await api("/api/session");
    await startApp(result.user);
  } catch {
    $("#login-view").hidden = false;
    $("#app-view").hidden = true;
  }
});
