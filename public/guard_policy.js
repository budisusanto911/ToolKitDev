/* RuntimeGuard Policy Matrix + Perf Monitor UI */
(function () {
  const LABELS = {
    block_root: "Root (Magisk / KernelSU / APatch / su)",
    block_root_mount: "Root mount / overlay / systemless",
    block_hidden_root: "Hidden root app (Hide My Applist, dll)",
    block_bootloader_tee: "Bootloader unlocked & TEE attestation",
    block_hook_framework: "Hook framework (LSPosed / Xposed / Zygisk)",
    block_debugger: "Active debugger / TracerPid",
    block_emulator: "Emulator / virtual device",
    block_selinux: "SELinux permissive / tamper",
    block_memory_hook: "Inline memory hook (smaps)",
    block_frida: "Frida server (active probe)",
    block_usb_debugging: "USB Debugging (ADB)",
    block_dev_options: "Developer Options",
  };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  let cfg = null;

  function renderToggles(container, obj, prefix) {
    container.innerHTML = Object.keys(LABELS).map((k) =>
      `<label class="gp-row"><input type="checkbox" data-${prefix}="${k}" ${obj && obj[k] ? "checked" : ""}> ${esc(LABELS[k])}</label>`
    ).join("");
  }
  const readToggles = (container, prefix) => {
    const o = {};
    container.querySelectorAll(`input[data-${prefix}]`).forEach((i) => { o[i.dataset[prefix]] = i.checked; });
    return o;
  };
  const lines = (t) => t.split("\n").map((s) => s.trim()).filter(Boolean);

  async function loadConfig() {
    try {
      const r = await fetch("/api/guard/config");
      cfg = (await r.json()).config;
    } catch (e) { return; }
    renderToggles($("gpToggles"), cfg.toggles, "t");
    renderToggles($("gpAllowToggles"), cfg.whitelist_allow_toggles, "a");
    $("gpMode").value = cfg.mode || "enforce";
    $("gpDeploy").value = cfg.deployment_mode || "on_device";
    $("gpCooldown").value = cfg.scan_cooldown_ms || 60000;
    $("gpPerf").checked = cfg.perf_monitor_enabled !== false;
    $("gpRemoteUrl").value = cfg.remote_policy_url || "";
    $("gpTelemetryUrl").value = cfg.telemetry_url || "";
    $("gpWlDevices").value = (cfg.whitelist_device_hashes || []).join("\n");
    $("gpWlUsers").value = (cfg.whitelist_user_ids || []).join("\n");
  }

  async function saveConfig() {
    const body = {
      toggles: readToggles($("gpToggles"), "t"),
      whitelist_allow_toggles: readToggles($("gpAllowToggles"), "a"),
      mode: $("gpMode").value,
      deployment_mode: $("gpDeploy").value,
      scan_cooldown_ms: parseInt($("gpCooldown").value, 10) || 60000,
      perf_monitor_enabled: $("gpPerf").checked,
      remote_policy_url: $("gpRemoteUrl").value.trim(),
      telemetry_url: $("gpTelemetryUrl").value.trim(),
      whitelist_device_hashes: lines($("gpWlDevices").value),
      whitelist_user_ids: lines($("gpWlUsers").value),
    };
    const st = $("gpSaveStatus");
    try {
      const r = await fetch("/api/guard/config", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      const j = await r.json();
      st.textContent = j.success ? `Tersimpan (mask 0x${j.effective_payload.policy_mask.toString(16).toUpperCase().padStart(4, "0")})` : (j.error || "Gagal");
    } catch (e) { st.textContent = "Gagal: " + e.message; }
  }

  function renderPerf(s) {
    const k = (label, v, unit) => `<div class="gp-kpi"><div class="gp-kpi-v">${esc(v)}${unit || ""}</div><div class="gp-kpi-l">${label}</div></div>`;
    $("gpKpis").innerHTML =
      k("Sampel", s.total_samples) + k("Avg cold start", s.avg_cold_start_ms, " ms") + k("P95 cold start", s.p95_cold_start_ms, " ms") +
      k("Avg guard init (UI thread)", s.avg_guard_init_ms, " ms") + k("Avg guard scan (background)", s.avg_guard_scan_ms, " ms") +
      k("Avg RSS", s.avg_rss_mb, " MB") + k("Avg jank", s.avg_jank_rate_pct, " %");
    $("gpPerfBody").innerHTML = (s.records || []).map((r) =>
      `<tr><td>${esc(r.received_at)}</td><td>${esc(r.event)}</td><td>${esc(r.device_model)}</td><td>${esc(r.android_api)}</td>` +
      `<td>${esc(r.cold_start_ms)}</td><td>${esc(r.guard_init_ms)}</td><td>${esc(r.guard_scan_ms)}</td><td>${esc(r.rss_mb)}</td>` +
      `<td>${esc(r.ram_avail_mb)}</td><td>${esc(r.jank_rate_pct)}</td><td>${esc(r.thermal_status)}</td><td>${r.threat_detected ? "YA" : "-"}</td></tr>`
    ).join("") || `<tr><td colspan="12">Belum ada data telemetry.</td></tr>`;
  }

  async function perfCall(url, method) {
    try {
      const r = await fetch(url, { method: method || "GET" });
      const j = await r.json();
      renderPerf(j.summary || j);
    } catch (e) { /* ignore */ }
  }

  function init() {
    if (!$("gpSaveBtn")) return;
    $("gpSaveBtn").addEventListener("click", saveConfig);
    $("gpPerfRefresh").addEventListener("click", () => perfCall("/api/telemetry/perf"));
    $("gpPerfSim").addEventListener("click", () => perfCall("/api/telemetry/perf/simulate", "POST"));
    $("gpPerfClear").addEventListener("click", () => perfCall("/api/telemetry/perf/clear", "POST"));
    const nav = document.querySelector('.nav-item[data-tab="guard-policy"]');
    const refresh = () => { loadConfig(); perfCall("/api/telemetry/perf"); };
    if (nav) nav.addEventListener("click", refresh);
    refresh();
  }
  document.addEventListener("DOMContentLoaded", init);
  if (document.readyState !== "loading") init();
})();
