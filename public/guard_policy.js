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
    if ($("gpAppSealing")) $("gpAppSealing").checked = cfg.app_sealing !== false;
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
      app_sealing: $("gpAppSealing") ? $("gpAppSealing").checked : true,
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

  /* ---------------- Emulator Live Test Lab ---------------- */
  let emuState = { device: null, lastPkg: "", lastAct: "" };

  function setEmuStatus(msg, busy) {
    const el = $("emuActionStatus");
    if (el) el.textContent = msg || "";
    ["emuBootBtn", "emuRunBtn", "emuPatchRunBtn", "emuRelaunchBtn", "emuWhitelistBtn"].forEach((id) => {
      const btn = $(id);
      if (!btn) return;
      if (busy) {
        btn.disabled = true;
      } else {
        btn.disabled = (id === "emuWhitelistBtn" || id === "emuRelaunchBtn") ? !emuState.device : false;
      }
    });
  }

  function refreshScreenshot() {
    if (!emuState.device) return;
    const img = $("emuScreenImg");
    const ph = $("emuScreenPlaceholder");
    if (!img) return;
    const url = `/api/emulator/screenshot?serial=${encodeURIComponent(emuState.device.serial)}&t=${Date.now()}`;
    img.onload = () => { img.style.display = "block"; if (ph) ph.style.display = "none"; };
    img.onerror = () => { img.style.display = "none"; if (ph) { ph.style.display = "block"; ph.textContent = "Gagal mengambil screenshot emulator."; } };
    img.src = url;
  }

  function renderEmuLogs(data) {
    const chips = $("emuDiagChips");
    const logBox = $("emuLogBox");
    const focusEl = $("emuFocusLabel");
    if (!data || !data.success) {
      if (logBox) logBox.textContent = (data && data.error) || "Gagal membaca logcat.";
      return;
    }
    if (focusEl) {
      focusEl.textContent = (data.focused_window && data.focused_window[0]) ? data.focused_window[0] : "";
    }
    if (chips) {
      const items = [];
      if (data.threat_triggered) {
        items.push(`<span class="emu-chip">BLOCKED / THREAT TRIGGERED</span>`);
      } else {
        items.push(`<span class="emu-chip safe">ALLOWED / NO BLOCK</span>`);
      }
      (data.native_diagnostics || []).forEach((d) => {
        items.push(`<span class="emu-chip">${esc(d)}</span>`);
      });
      chips.innerHTML = items.join("");
    }
    if (logBox) {
      logBox.textContent = (data.logs && data.logs.length)
        ? data.logs.join("\n")
        : "(Belum ada log ToolKitDevGuard / ToolKitDevPerf — coba klik Install & Run atau Relaunch App.)";
      logBox.scrollTop = logBox.scrollHeight;
    }
  }

  async function loadEmuStatus(alsoShot) {
    const badge = $("emuStatusBadge");
    const devBox = $("emuDeviceBox");
    const avdSel = $("emuAvdSelect");
    const apkSel = $("emuApkSelect");
    const wlBtn = $("emuWhitelistBtn");
    const relBtn = $("emuRelaunchBtn");
    if (!badge) return;
    try {
      const r = await fetch("/api/emulator/status");
      const st = await r.json();

      if (avdSel) {
        const prev = avdSel.value;
        avdSel.innerHTML = (st.avds || []).map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("")
          || `<option value="">(Tidak ada AVD)</option>`;
        if (prev && (st.avds || []).includes(prev)) avdSel.value = prev;
      }

      if (apkSel) {
        const prevApk = apkSel.value;
        apkSel.innerHTML = (st.apks || []).map((a) =>
          `<option value="${esc(a.id)}">[${esc(a.badge)}] ${esc(a.name)} (${a.size_mb} MB)</option>`
        ).join("") || `<option value="">(Tidak ada APK di build/uploads/samples)</option>`;
        if (prevApk && (st.apks || []).some((a) => a.id === prevApk)) apkSel.value = prevApk;
      }

      const activeDev = (st.devices || []).find((d) => d.state === "device") || null;
      emuState.device = activeDev;
      if (activeDev) {
        badge.className = "emu-badge ok";
        badge.textContent = `ONLINE: ${activeDev.serial}`;
        const wlTag = activeDev.whitelisted
          ? `<span class="emu-badge ok">WHITELISTED (QA ALLOW)</span>`
          : `<span class="emu-badge danger">ENFORCED (${esc(st.guard_mode || "enforce")})</span>`;
        devBox.innerHTML =
          `<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">` +
          `<strong>${esc(activeDev.model)} (Android ${esc(activeDev.android_version || "?")} / API ${esc(activeDev.android_api || "?")})</strong>${wlTag}</div>` +
          `<div style="margin-top:4px;opacity:.85">Device Hash (SHA-256): <code>${esc(activeDev.device_hash || "-")}</code></div>`;
        if (wlBtn) {
          wlBtn.disabled = false;
          wlBtn.textContent = activeDev.whitelisted
            ? "Cabut Whitelist (Test Blokir)"
            : "Whitelist Emulator Ini (QA Allow)";
        }
        if (relBtn) relBtn.disabled = false;
        if (alsoShot) refreshScreenshot();
      } else {
        badge.className = "emu-badge warn";
        badge.textContent = "EMULATOR OFFLINE";
        devBox.textContent = st.emulator_available
          ? "Belum ada emulator aktif. Pilih AVD di atas lalu klik 'Boot Emulator'."
          : "Android Emulator / ADB belum terdeteksi di ANDROID_HOME / ~/Android/Sdk.";
        if (wlBtn) wlBtn.disabled = true;
        if (relBtn) relBtn.disabled = true;
      }
    } catch (e) {
      badge.className = "emu-badge danger";
      badge.textContent = "ERROR";
      if (devBox) devBox.textContent = "Gagal cek status emulator: " + e.message;
    }
  }

  async function bootEmulator() {
    const avd = $("emuAvdSelect") ? $("emuAvdSelect").value : "";
    setEmuStatus(`Menyalakan AVD ${avd || "default"}...`, true);
    try {
      const r = await fetch("/api/emulator/boot", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ avd }),
      });
      const j = await r.json();
      setEmuStatus(j.message || j.error || "Selesai", false);
      setTimeout(() => loadEmuStatus(true), 4000);
    } catch (e) {
      setEmuStatus("Gagal boot emulator: " + e.message, false);
    }
  }

  async function runOnEmulator(autoPatch) {
    const apkId = $("emuApkSelect") ? $("emuApkSelect").value : "";
    if (!apkId) { setEmuStatus("Pilih APK terlebih dahulu.", false); return; }
    setEmuStatus(autoPatch ? `Auto-patching ${apkId} + install & run di emulator (tunggu ~15-20 detik)...` : `Menginstall & menjalankan ${apkId} di emulator...`, true);
    try {
      const r = await fetch("/api/emulator/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          apk_id: apkId,
          serial: emuState.device ? emuState.device.serial : "",
          auto_patch: !!autoPatch,
        }),
      });
      const j = await r.json();
      if (!j.success) {
        setEmuStatus("Gagal: " + (j.error || "Unknown error"), false);
        return;
      }
      emuState.lastPkg = j.package_name || emuState.lastPkg;
      emuState.lastAct = j.activity || emuState.lastAct;
      const pTxt = j.patch_info ? ` [Patched: ${j.patch_info.patched_file}]` : "";
      setEmuStatus(`Selesai: ${j.package_name || j.apk_file} berjalan di ${j.serial}${pTxt}.`, false);
      renderEmuLogs(j);
      refreshScreenshot();
      await loadEmuStatus(false);
      await loadConfig();
      await perfCall("/api/telemetry/perf");
    } catch (e) {
      setEmuStatus("Error: " + e.message, false);
    }
  }

  async function relaunchOnEmulator() {
    const apkId = $("emuApkSelect") ? $("emuApkSelect").value : "";
    setEmuStatus("Force-stop & relaunch aplikasi untuk menarik Remote Policy terbaru...", true);
    try {
      const r = await fetch("/api/emulator/relaunch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          package_name: emuState.lastPkg,
          activity: emuState.lastAct,
          apk_id: apkId,
          serial: emuState.device ? emuState.device.serial : "",
        }),
      });
      const j = await r.json();
      if (!j.success) {
        setEmuStatus("Gagal relaunch: " + (j.error || "Unknown error"), false);
        return;
      }
      emuState.lastPkg = j.package_name || emuState.lastPkg;
      emuState.lastAct = j.activity || emuState.lastAct;
      setEmuStatus(`Relaunch selesai (${j.package_name}): ${j.threat_triggered ? "DIBLOKIR" : "LOLOS / ALLOWED"}.`, false);
      renderEmuLogs(j);
      refreshScreenshot();
      await perfCall("/api/telemetry/perf");
    } catch (e) {
      setEmuStatus("Error relaunch: " + e.message, false);
    }
  }

  async function toggleEmulatorWhitelist() {
    if (!emuState.device || !emuState.device.device_hash) return;
    const nextEnable = !emuState.device.whitelisted;
    setEmuStatus(nextEnable ? "Menambahkan emulator ke Whitelist QA..." : "Mencabut emulator dari Whitelist QA...", true);
    try {
      const r = await fetch("/api/emulator/whitelist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          device_hash: emuState.device.device_hash,
          serial: emuState.device.serial,
          enable: nextEnable,
        }),
      });
      const j = await r.json();
      if (!j.success) {
        setEmuStatus("Gagal update whitelist: " + (j.error || ""), false);
        return;
      }
      await loadConfig();
      await loadEmuStatus(false);
      setEmuStatus(
        nextEnable
          ? "Emulator masuk Whitelist QA (Hybrid Remote Policy aktif). Klik 'Relaunch App' untuk test lolos blokir!"
          : "Whitelist emulator dicabut. Klik 'Relaunch App' untuk test blokir lagi!",
        false
      );
    } catch (e) {
      setEmuStatus("Error whitelist: " + e.message, false);
    }
  }

  async function fetchEmuLogs() {
    if (!emuState.device) return;
    try {
      const r = await fetch(`/api/emulator/logs?serial=${encodeURIComponent(emuState.device.serial)}`);
      renderEmuLogs(await r.json());
    } catch (e) { /* ignore */ }
  }

  function init() {
    if (!$("gpSaveBtn")) return;
    $("gpSaveBtn").addEventListener("click", saveConfig);
    $("gpPerfRefresh").addEventListener("click", () => perfCall("/api/telemetry/perf"));
    $("gpPerfSim").addEventListener("click", () => perfCall("/api/telemetry/perf/simulate", "POST"));
    $("gpPerfClear").addEventListener("click", () => perfCall("/api/telemetry/perf/clear", "POST"));

    if ($("emuRefreshBtn")) $("emuRefreshBtn").addEventListener("click", () => { loadEmuStatus(true); fetchEmuLogs(); });
    if ($("emuBootBtn")) $("emuBootBtn").addEventListener("click", bootEmulator);
    if ($("emuRunBtn")) $("emuRunBtn").addEventListener("click", () => runOnEmulator(false));
    if ($("emuPatchRunBtn")) $("emuPatchRunBtn").addEventListener("click", () => runOnEmulator(true));
    if ($("emuRelaunchBtn")) $("emuRelaunchBtn").addEventListener("click", relaunchOnEmulator);
    if ($("emuWhitelistBtn")) $("emuWhitelistBtn").addEventListener("click", toggleEmulatorWhitelist);
    if ($("emuShotBtn")) $("emuShotBtn").addEventListener("click", refreshScreenshot);
    if ($("emuLogBtn")) $("emuLogBtn").addEventListener("click", fetchEmuLogs);

    const nav = document.querySelector('.nav-item[data-tab="guard-policy"]');
    const refresh = () => { loadConfig(); perfCall("/api/telemetry/perf"); loadEmuStatus(true); fetchEmuLogs(); };
    if (nav) nav.addEventListener("click", refresh);
    refresh();
  }
  document.addEventListener("DOMContentLoaded", init);
  if (document.readyState !== "loading") init();
})();
