const state = { user: null, assets: [], maintenance: [] };


// aunque sean selectores, se deben colocar nombres indentificativos par apoder ser entendidos
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const contentType = response.headers.get("content-type") || "";
  const payload = contentType.includes("application/json") ? await response.json() : null;
  if (!response.ok) throw new Error(payload?.error || `Error ${response.status}`);
  return payload;
}

function showToast(message, isError = false) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.toggle("error", isError);
  toast.classList.add("visible");
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove("visible"), 3200);
}

function setError(selector, message = "") {
  $(selector).textContent = message;
}

function formObject(form) {
  return Object.fromEntries(new FormData(form).entries());
}

function formatDate(value) {
  if (!value) return "Sin fecha";
  const [year, month, day] = value.slice(0, 10).split("-");
  return year && month && day ? `${day}/${month}/${year}` : value;
}

function statusTag(status) {
  const css = status === "Activo" ? "active" : status === "En mantenimiento" ? "repair" : "retired";
  return `<span class="status ${css}">${escapeHTML(status || "Sin estado")}</span>`;
}

function showView(name) {
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
  $$(".nav-item").forEach((button) => button.classList.toggle("selected", button.dataset.view === name));
  if (name === "inventario") refreshAssets();
  if (name === "mantenimientos") loadAssetOptions();
  if (name === "informes") refreshReport();
  if (name === "usuarios" && state.user?.role === "admin") refreshUsers();
}

async function refreshSummary() {
  const summary = await api("/api/summary");
  $("#stat-assets").textContent = summary.assets;
  $("#stat-active").textContent = summary.active;
  $("#stat-repair").textContent = summary.in_maintenance;
  $("#stat-month").textContent = summary.maintenance_this_month;
  const rows = await api("/api/maintenance");
  state.maintenance = rows.maintenance;
  const recent = state.maintenance.slice(0, 8);
  $("#recent-table").innerHTML = recent.length ? recent.map((event) => `
    <tr><td>${escapeHTML(formatDate(event.maintenance_date))}</td>
    <td><strong>${escapeHTML(event.hostname || event.asset_code || event.serial || "Equipo")}</strong><small>${escapeHTML(`${event.brand || ""} ${event.model || ""}`.trim())}</small></td>
    <td>${escapeHTML(event.maintenance_type)}</td><td>${escapeHTML(event.technician)}</td><td>${escapeHTML(event.entered_by_name || "")}</td></tr>`).join("") : `<tr><td colspan="5" class="empty">Aún no hay intervenciones.</td></tr>`;
}

async function refreshAssets() {
  const q = encodeURIComponent($("#asset-search").value.trim());
  const status = encodeURIComponent($("#asset-status-filter").value);
  const result = await api(`/api/assets?q=${q}&status=${status}`);
  state.assets = result.assets;
  $("#assets-table").innerHTML = state.assets.length ? state.assets.map((asset) => `
    <tr>
      <td><strong>${escapeHTML(asset.hostname || asset.asset_code || "Sin hostname")}</strong><small>${escapeHTML(asset.asset_code || "")}</small></td>
      <td>${escapeHTML([asset.asset_type, asset.brand, asset.model].filter(Boolean).join(" · "))}</td>
      <td>${escapeHTML(asset.serial || "—")}</td>
      <td>${escapeHTML([asset.tower, asset.floor, asset.area, asset.physical_location].filter(Boolean).join(" · ") || "Sin ubicación")}</td>
      <td>${statusTag(asset.status)}</td>
      <td><button class="row-button" type="button" data-edit-asset="${asset.id}">Editar</button></td>
    </tr>`).join("") : `<tr><td colspan="6" class="empty">No hay equipos que coincidan con la búsqueda.</td></tr>`;
  $("#assets-count").textContent = `${state.assets.length} equipo(s) en esta vista. La tabla muestra hasta 1.000 resultados.`;
  $$("[data-edit-asset]").forEach((button) => button.addEventListener("click", () => editAsset(Number(button.dataset.editAsset))));
  await loadAssetOptions();
}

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

async function editAsset(id) {
  try {
    const result = await api(`/api/assets/${id}`);
    openAssetForm(result.asset);
  } catch (error) {
    showToast(error.message, true);
  }
}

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

async function refreshUsers() {
  const result = await api("/api/users");
  $("#users-table").innerHTML = result.users.map((user) => `<tr><td>${escapeHTML(user.username)}</td><td>${escapeHTML(user.display_name)}</td><td>${escapeHTML(user.role)}</td><td>${user.active ? "Activo" : "Inactivo"}</td></tr>`).join("");
}

async function startApp(user) {
  state.user = user;
  $("#login-view").hidden = true;
  $("#app-view").hidden = false;
  $("#current-user").textContent = `${user.display_name} · ${user.role}`;
  $("#users-nav").hidden = user.role !== "admin";
  if (user.role === "reader") {
    $$("[data-open-asset]").forEach((button) => { button.hidden = true; });
    $("#view-mantenimientos .always-visible").hidden = true;
  }
  await refreshSummary();
  await refreshAssets();
  showView("inicio");
}

function download(path) {
  const link = document.createElement("a");
  link.href = path;
  link.download = "";
  document.body.append(link);
  link.click();
  link.remove();
}

document.addEventListener("DOMContentLoaded", async () => {
  $("#maintenance-form").elements.namedItem("maintenance_date").value = new Date().toISOString().slice(0, 10);
  for (const button of $$("[data-view]")) button.addEventListener("click", () => showView(button.dataset.view));
  for (const button of $$("[data-open-asset]")) button.addEventListener("click", () => openAssetForm());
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
