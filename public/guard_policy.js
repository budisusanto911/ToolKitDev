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
  let lastPerfSummary = null;
  let lastPerfRecords = [];
  let modalRec = null;
  let modalMatchedAdb = null;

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
      if (j.success && j.config) cfg = j.config;
      st.textContent = j.success ? `Tersimpan (mask 0x${j.effective_payload.policy_mask.toString(16).toUpperCase().padStart(4, "0")})` : (j.error || "Gagal");
      await perfCall("/api/telemetry/perf");
      await loadEmuStatus(false);
    } catch (e) { st.textContent = "Gagal: " + e.message; }
  }

  function renderPerf(s) {
    lastPerfSummary = s || {};
    lastPerfRecords = (s && s.records) || [];
    const k = (label, v, unit) => `<div class="gp-kpi"><div class="gp-kpi-v">${esc(v)}${unit || ""}</div><div class="gp-kpi-l">${label}</div></div>`;
    $("gpKpis").innerHTML =
      k("Sampel", s.total_samples) + k("Avg cold start", s.avg_cold_start_ms, " ms") + k("P95 cold start", s.p95_cold_start_ms, " ms") +
      k("Avg guard init (UI thread)", s.avg_guard_init_ms, " ms") + k("Avg guard scan (background)", s.avg_guard_scan_ms, " ms") +
      k("Avg RSS", s.avg_rss_mb, " MB") + k("Avg jank", s.avg_jank_rate_pct, " %");
    $("gpPerfBody").innerHTML = lastPerfRecords.map((r, idx) => {
      const hasHash = !!(r.device_hash && String(r.device_hash).trim());
      const shortHash = hasHash ? String(r.device_hash).slice(0, 10) + "…" : "";
      const labelTag = r.whitelist_label && r.whitelist_label !== r.device_model ? ` · ${r.whitelist_label}` : "";
      const wlCell = hasHash
        ? (r.whitelisted
            ? `<button type="button" class="gp-wl-btn active" data-wl-idx="${idx}" title="Device sudah di-whitelist. Klik untuk ubah atau cabut.">✓ Whitelisted · Atur</button>`
            : `<button type="button" class="gp-wl-btn" data-wl-idx="${idx}" title="Klik untuk set whitelist device ini secara live tanpa install ulang APK.">+ Set Whitelist</button>`)
        : `<span style="opacity:.5">-</span>`;
      const devCell = `<div class="gp-dev-cell"><span>${esc(r.device_model)}</span>` +
        (shortHash ? `<span class="gp-dev-sub" title="${esc(r.device_hash)}">${esc(shortHash)}${esc(labelTag)}</span>` : "") +
        `</div>`;
      return `<tr class="gp-perf-row ${hasHash ? "clickable" : ""}" data-row-idx="${idx}">` +
        `<td>${esc(r.received_at)}</td><td>${esc(r.event)}</td><td>${devCell}</td><td>${esc(r.os_version || r.android_api)}</td>` +
        `<td>${esc(r.cold_start_ms)}</td><td>${esc(r.guard_init_ms)}</td><td>${esc(r.guard_scan_ms)}</td><td>${esc(r.rss_mb)}</td>` +
        `<td>${esc(r.ram_avail_mb)}</td><td>${esc(r.jank_rate_pct)}</td><td>${esc(r.thermal_status)}</td>` +
        `<td>${r.threat_detected ? "YA" : "-"}</td><td>${wlCell}</td></tr>`;
    }).join("") || `<tr><td colspan="13">Belum ada data telemetry.</td></tr>`;
  }

  async function perfCall(url, method) {
    try {
      const r = await fetch(url, { method: method || "GET" });
      const j = await r.json();
      renderPerf(j.summary || j);
    } catch (e) { /* ignore */ }
  }

  /* ---------------- Per-Device Live Whitelist Modal ---------------- */
  function findMatchingAdbDevice(rec) {
    const online = (emuState.devices || []).filter((d) => d.state === "device");
    if (!online.length || !rec) return null;
    const h = String(rec.device_hash || "").trim().toLowerCase();
    const m = String(rec.device_model || "").trim().toLowerCase();
    if (h) {
      const byHash = online.find((d) =>
        (d.device_hash || "").toLowerCase() === h ||
        (d.all_device_hashes || []).some((x) => String(x).toLowerCase() === h)
      );
      if (byHash) return byHash;
    }
    if (m) {
      const byModel = online.find((d) => {
        const dm = String(d.model || "").toLowerCase();
        return dm && (m.includes(dm) || dm.includes(m));
      });
      if (byModel) return byModel;
    }
    return null;
  }

  function syncWlModalScopeUi() {
    const enabled = $("gpWlEnable") && $("gpWlEnable").checked;
    const scopeSec = $("gpWlScopeSection");
    if (scopeSec) scopeSec.style.opacity = enabled ? "1" : "0.45";
    const sel = document.querySelector('input[name="gpWlScope"]:checked');
    const isCustom = sel && sel.value === "custom";
    const cw = $("gpWlCustomWrap");
    if (cw) cw.style.display = isCustom ? "grid" : "none";
  }

  function openWlModal(rec) {
    if (!rec || !rec.device_hash) return;
    modalRec = rec;
    const hash = String(rec.device_hash).trim().toLowerCase();
    const rules = (cfg && cfg.whitelist_device_rules) || (lastPerfSummary && lastPerfSummary.whitelist_device_rules) || {};
    const savedRule = rules[hash] || null;
    const isCurrentlyWl = !!rec.whitelisted;

    $("gpWlDevTitle").textContent = `${rec.device_model || "Unknown Device"} (API ${rec.android_api || "?"})`;
    $("gpWlDevPkg").textContent = rec.package_name ? `Package: ${rec.package_name}` : "";
    $("gpWlDevHash").textContent = hash;
    const badge = $("gpWlDevBadge");
    badge.className = isCurrentlyWl ? "emu-badge ok" : "emu-badge warn";
    badge.textContent = isCurrentlyWl ? "WHITELISTED" : "BELUM WHITELIST";

    const uid = String(rec.user_id || "").trim();
    if (uid) {
      $("gpWlDevUidRow").style.display = "flex";
      $("gpWlDevUid").textContent = uid;
      $("gpWlAlsoUserWrap").style.display = "flex";
      $("gpWlAlsoUserLabel").textContent = `Sekalian whitelist User ID (${uid})`;
      const wlUsers = (cfg && cfg.whitelist_user_ids) || [];
      $("gpWlAlsoUser").checked = wlUsers.includes(uid);
    } else {
      $("gpWlDevUidRow").style.display = "none";
      $("gpWlAlsoUserWrap").style.display = "none";
      $("gpWlAlsoUser").checked = false;
    }

    // Default checked so setting whitelist takes 1 click
    $("gpWlEnable").checked = true;
    $("gpWlLabel").value = (savedRule && savedRule.label) || rec.device_model || "";

    const scopeVal = (savedRule && savedRule.scope) || (isCurrentlyWl ? "global" : "all");
    document.querySelectorAll('input[name="gpWlScope"]').forEach((r) => {
      r.checked = (r.value === scopeVal);
    });

    const baseToggles = (savedRule && savedRule.allow_toggles && Object.keys(savedRule.allow_toggles).length)
      ? savedRule.allow_toggles
      : ((cfg && cfg.whitelist_allow_toggles) || {});
    renderToggles($("gpWlCustomWrap"), baseToggles, "dw");

    $("gpWlModeOverride").value = (savedRule && savedRule.mode) || "";
    $("gpWlModalStatus").textContent = "";

    const updateAdbButtons = () => {
      modalMatchedAdb = findMatchingAdbDevice(rec);
      const relaunchBtn = $("gpWlSaveRelaunchBtn");
      const revokeBtn = $("gpWlRevokeBtn");
      const canRelaunch = !!(modalMatchedAdb && rec.package_name);
      if (relaunchBtn) {
        if (canRelaunch) {
          relaunchBtn.style.display = "inline-flex";
          relaunchBtn.textContent = "Simpan & Relaunch";
          relaunchBtn.title = `Simpan whitelist & relaunch ${rec.package_name} di ADB ${modalMatchedAdb.serial}`;
        } else {
          relaunchBtn.style.display = "none";
        }
      }
      if (revokeBtn) {
        revokeBtn.style.display = isCurrentlyWl ? "inline-flex" : "none";
        revokeBtn.textContent = canRelaunch ? "Cabut & Relaunch" : "Cabut Whitelist";
        revokeBtn.title = canRelaunch
          ? `Cabut whitelist & force-stop/relaunch di ADB ${modalMatchedAdb.serial}`
          : "Cabut whitelist untuk device ini";
      }
    };
    updateAdbButtons();
    if (!emuState.devices || !emuState.devices.length) {
      loadEmuStatus(false).then(() => { if (modalRec === rec) updateAdbButtons(); });
    }

    syncWlModalScopeUi();
    $("gpWlModal").style.display = "flex";
  }

  function closeWlModal() {
    const m = $("gpWlModal");
    if (m) m.style.display = "none";
    modalRec = null;
  }

  async function saveDeviceWhitelist(opts) {
    if (!modalRec) return;
    const o = opts || {};
    const enable = o.revoke ? false : !!$("gpWlEnable").checked;
    const scopeEl = document.querySelector('input[name="gpWlScope"]:checked');
    const scope = scopeEl ? scopeEl.value : "all";
    const statusEl = $("gpWlModalStatus");
    const btns = ["gpWlSaveBtn", "gpWlSaveRelaunchBtn", "gpWlRevokeBtn"];
    btns.forEach((id) => { if ($(id)) $(id).disabled = true; });
    statusEl.textContent = enable ? "Menyimpan whitelist live..." : "Mencabut whitelist device...";

    try {
      const payload = {
        device_hash: modalRec.device_hash,
        device_model: modalRec.device_model || "",
        user_id: modalRec.user_id || "",
        also_whitelist_user: !!$("gpWlAlsoUser").checked,
        enable,
        scope,
        allow_toggles: readToggles($("gpWlCustomWrap"), "dw"),
        mode: $("gpWlModeOverride").value || "",
        label: $("gpWlLabel").value.trim(),
      };
      const r = await fetch("/api/guard/whitelist-device", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const j = await r.json();
      if (!j.success) {
        statusEl.textContent = "Gagal: " + (j.error || "Unknown error");
        return;
      }

      if (j.config) cfg = j.config;
      await Promise.all([loadConfig(), perfCall("/api/telemetry/perf"), loadEmuStatus(false)]);

      const maskHex = "0x" + Number(j.effective_mask_for_device || 0).toString(16).toUpperCase().padStart(4, "0");
      if (o.relaunch && modalMatchedAdb && modalRec.package_name) {
        statusEl.textContent = enable
          ? `Whitelist tersimpan (mask ${maskHex}). Force-stop & relaunch ${modalRec.package_name} di ${modalMatchedAdb.serial}...`
          : `Whitelist dicabut (mask ${maskHex}). Force-stop & relaunch ${modalRec.package_name} di ${modalMatchedAdb.serial}...`;
        const rr = await fetch("/api/emulator/relaunch", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            package_name: modalRec.package_name,
            serial: modalMatchedAdb.serial,
          }),
        });
        const rj = await rr.json();
        if (rj.success) {
          renderEmuLogs(rj);
          refreshScreenshot();
          await perfCall("/api/telemetry/perf");
          statusEl.textContent = `Berhasil! ${modalRec.package_name} di-relaunch: ${rj.threat_triggered ? "DIBLOKIR" : "LOLOS / ALLOWED"}.`;
          setTimeout(closeWlModal, 1100);
        } else {
          statusEl.textContent = `Whitelist tersimpan (mask ${maskHex}), tapi relaunch ADB gagal: ${rj.error || ""}`;
        }
      } else {
        statusEl.textContent = enable
          ? `Tersimpan! Device sekarang WHITELISTED (mask ${maskHex}). Force-stop / tutup dari Recent Apps lalu buka ulang app di HP.`
          : `Whitelist dicabut (mask ${maskHex}). Wajib Force-Stop / tutup dari Recent Apps lalu buka ulang app di HP agar policy baru ditarik.`;
        setTimeout(closeWlModal, 1200);
      }
    } catch (e) {
      statusEl.textContent = "Error: " + e.message;
    } finally {
      btns.forEach((id) => { if ($(id)) $(id).disabled = false; });
    }
  }

  /* ---------------- Emulator Live Test Lab ---------------- */
  let emuState = { device: null, devices: [], lastPkg: "", lastAct: "" };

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
      emuState.devices = st.devices || [];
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
      await perfCall("/api/telemetry/perf");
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

    if ($("gpPerfBody")) {
      $("gpPerfBody").addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-wl-idx]");
        const row = ev.target.closest("tr[data-row-idx]");
        const idxStr = btn ? btn.dataset.wlIdx : (row ? row.dataset.rowIdx : null);
        if (idxStr == null) return;
        const rec = lastPerfRecords[parseInt(idxStr, 10)];
        if (rec && rec.device_hash) openWlModal(rec);
      });
    }
    if ($("gpWlCloseBtn")) $("gpWlCloseBtn").addEventListener("click", closeWlModal);
    if ($("gpWlCancelBtn")) $("gpWlCancelBtn").addEventListener("click", closeWlModal);
    if ($("gpWlModal")) {
      $("gpWlModal").addEventListener("click", (ev) => {
        if (ev.target === $("gpWlModal")) closeWlModal();
      });
    }
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && $("gpWlModal") && $("gpWlModal").style.display !== "none") {
        closeWlModal();
      }
    });
    if ($("gpWlEnable")) $("gpWlEnable").addEventListener("change", syncWlModalScopeUi);
    document.querySelectorAll('input[name="gpWlScope"]').forEach((r) => {
      r.addEventListener("change", syncWlModalScopeUi);
    });
    if ($("gpWlCopyHashBtn")) {
      $("gpWlCopyHashBtn").addEventListener("click", () => {
        const txt = $("gpWlDevHash").textContent || "";
        if (!txt) return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(txt).then(() => {
            $("gpWlCopyHashBtn").textContent = "Copied!";
            setTimeout(() => { $("gpWlCopyHashBtn").textContent = "Copy"; }, 1200);
          }).catch(() => {});
        }
      });
    }
    if ($("gpWlSaveBtn")) $("gpWlSaveBtn").addEventListener("click", () => saveDeviceWhitelist({ revoke: false, relaunch: false }));
    if ($("gpWlSaveRelaunchBtn")) $("gpWlSaveRelaunchBtn").addEventListener("click", () => saveDeviceWhitelist({ revoke: false, relaunch: true }));
    if ($("gpWlRevokeBtn")) $("gpWlRevokeBtn").addEventListener("click", () => saveDeviceWhitelist({ revoke: true, relaunch: !!(modalMatchedAdb && modalRec && modalRec.package_name) }));

    const nav = document.querySelector('.nav-item[data-tab="guard-policy"]');
    const refresh = () => { loadConfig(); perfCall("/api/telemetry/perf"); loadEmuStatus(true); fetchEmuLogs(); };
    if (nav) nav.addEventListener("click", refresh);
    refresh();
  }
  document.addEventListener("DOMContentLoaded", init);
  if (document.readyState !== "loading") init();
})();
