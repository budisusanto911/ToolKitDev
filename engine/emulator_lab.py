#!/usr/bin/env python3
"""
ToolKitDev - Android Emulator Live Test Lab (ADB + QEMU/AVD Runner)
Provides one-click emulator status inspection, AVD booting, APK installation/launch,
live PNG screencap, RuntimeGuard/Perf logcat capture, and QA device-hash whitelisting.
"""

import os
import re
import glob
import json
import time
import shutil
import hashlib
import subprocess
from typing import Dict, Any, List, Optional, Tuple


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
BUILD_DIR = os.path.join(BASE_DIR, "build")
SAMPLES_DIR = os.path.join(BASE_DIR, "samples")
PERF_TELEMETRY_PATH = os.path.join(BUILD_DIR, "perf_telemetry.json")

_OBSERVED_APP_HASHES: List[str] = []


def record_observed_device_hash(device_hash: str):
    h = (device_hash or "").strip().lower()
    if len(h) >= 16:
        if h in _OBSERVED_APP_HASHES:
            _OBSERVED_APP_HASHES.remove(h)
        _OBSERVED_APP_HASHES.insert(0, h)
        del _OBSERVED_APP_HASHES[20:]


def _collect_app_scoped_hashes(model_hint: str = "") -> List[str]:
    """Return app-scoped SHA-256 SSAID hashes observed via remote-policy or perf telemetry."""
    found: List[str] = []
    for h in _OBSERVED_APP_HASHES:
        if h not in found:
            found.append(h)
    if os.path.isfile(PERF_TELEMETRY_PATH):
        try:
            with open(PERF_TELEMETRY_PATH, "r", encoding="utf-8") as fp:
                rows = json.load(fp)
            if isinstance(rows, list):
                m_low = (model_hint or "").strip().lower()
                for row in reversed(rows):
                    if not isinstance(row, dict):
                        continue
                    h = str(row.get("device_hash") or "").strip().lower()
                    if len(h) < 16:
                        continue
                    rm = str(row.get("device_model") or "").strip().lower()
                    if not m_low or m_low in rm or rm in m_low:
                        if h not in found:
                            found.append(h)
        except Exception:
            pass
    return found


def _sdk_candidates() -> List[str]:
    out = []
    for c in (
        os.environ.get("ANDROID_HOME") or "",
        os.environ.get("ANDROID_SDK_ROOT") or "",
        os.path.expanduser("~/Android/Sdk"),
        os.path.expanduser("~/Android/SDK"),
        "/usr/lib/android-sdk",
    ):
        if c and os.path.isdir(c) and c not in out:
            out.append(c)
    return out


def find_adb() -> Optional[str]:
    for sdk in _sdk_candidates():
        cand = os.path.join(sdk, "platform-tools", "adb")
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return shutil.which("adb")


def find_emulator() -> Optional[str]:
    # Prefer Android Studio's QEMU10 emulator binary when present (compatible with API 36/37 AVDs)
    for sdk in _sdk_candidates():
        for rel in (
            os.path.join("emulators", "latest", "emulator"),
            os.path.join("emulator", "emulator"),
        ):
            cand = os.path.join(sdk, rel)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
    return shutil.which("emulator")


def find_aapt2() -> Optional[str]:
    for sdk in _sdk_candidates():
        bins = sorted(glob.glob(os.path.join(sdk, "build-tools", "*", "aapt2")), reverse=True)
        for b in bins:
            if os.path.isfile(b) and os.access(b, os.X_OK):
                return b
    return shutil.which("aapt2")


def _adb_cmd(adb: str, serial: Optional[str], *args: str) -> List[str]:
    cmd = [adb]
    if serial:
        cmd += ["-s", serial]
    cmd.extend(args)
    return cmd


def _run_text(cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s"
    except Exception as e:
        return 1, "", str(e)


def list_avds() -> List[str]:
    emu = find_emulator()
    if not emu:
        return []
    rc, out, _ = _run_text([emu, "-list-avds"], timeout=10)
    if rc != 0:
        return []
    return [line.strip() for line in out.splitlines() if line.strip() and not line.startswith("INFO")]


def list_devices(whitelisted_hashes: Optional[List[str]] = None) -> List[Dict[str, Any]]:
    adb = find_adb()
    if not adb:
        return []
    rc, out, _ = _run_text([adb, "devices", "-l"], timeout=10)
    if rc != 0:
        return []
    wl_set = {str(h).strip().lower() for h in (whitelisted_hashes or []) if str(h).strip()}
    devices: List[Dict[str, Any]] = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if not line or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        meta = {}
        for tok in parts[2:]:
            if ":" in tok:
                k, v = tok.split(":", 1)
                meta[k] = v
        dev: Dict[str, Any] = {
            "serial": serial,
            "state": state,
            "model": meta.get("model", serial),
            "product": meta.get("product", ""),
            "device": meta.get("device", ""),
            "is_emulator": serial.startswith("emulator-"),
            "android_api": "",
            "android_version": "",
            "android_id": "",
            "device_hash": "",
            "whitelisted": False,
        }
        if state == "device":
            _, api_out, _ = _run_text(_adb_cmd(adb, serial, "shell", "getprop", "ro.build.version.sdk"), timeout=5)
            _, rel_out, _ = _run_text(_adb_cmd(adb, serial, "shell", "getprop", "ro.build.version.release"), timeout=5)
            _, aid_out, _ = _run_text(_adb_cmd(adb, serial, "shell", "settings", "get", "secure", "android_id"), timeout=5)
            dev["android_api"] = api_out.strip()
            dev["android_version"] = rel_out.strip()
            aid = aid_out.strip()
            if aid and aid.lower() != "null":
                dev["android_id"] = aid
                shell_hash = hashlib.sha256(aid.encode("utf-8")).hexdigest().lower()
                dev["shell_device_hash"] = shell_hash
                app_hashes = _collect_app_scoped_hashes(dev.get("model", ""))
                dev["app_device_hashes"] = app_hashes
                primary_hash = app_hashes[0] if app_hashes else shell_hash
                dev["device_hash"] = primary_hash
                all_dev_hashes = list(dict.fromkeys(app_hashes + [shell_hash]))
                dev["all_device_hashes"] = all_dev_hashes
                dev["whitelisted"] = (
                    (primary_hash in wl_set)
                    or (any(h in wl_set for h in app_hashes))
                    or (not app_hashes and (shell_hash in wl_set or aid.lower() in wl_set))
                )
        devices.append(dev)
    return devices


def list_testable_apks() -> List[Dict[str, Any]]:
    apks: List[Dict[str, Any]] = []
    seen = set()
    sources = [
        ("build", BUILD_DIR, "Patched / Build"),
        ("uploads", UPLOADS_DIR, "Uploaded"),
        ("samples", SAMPLES_DIR, "Sample"),
    ]
    for folder_key, folder_path, badge in sources:
        if not os.path.isdir(folder_path):
            continue
        entries = []
        for fname in os.listdir(folder_path):
            if not fname.lower().endswith(".apk"):
                continue
            fpath = os.path.join(folder_path, fname)
            if not os.path.isfile(fpath):
                continue
            entries.append((os.path.getmtime(fpath), fname, fpath))
        entries.sort(reverse=True)
        for mtime, fname, fpath in entries:
            rel_id = f"{folder_key}/{fname}"
            if rel_id in seen:
                continue
            seen.add(rel_id)
            size_mb = round(os.path.getsize(fpath) / (1024 * 1024), 2)
            apks.append({
                "id": rel_id,
                "name": fname,
                "folder": folder_key,
                "badge": badge,
                "is_patched": "_patched" in fname.lower(),
                "size_mb": size_mb,
                "mtime": int(mtime),
            })
    return apks


def resolve_apk_id(apk_id: str) -> Optional[str]:
    if not apk_id or "/" not in apk_id:
        return None
    folder, fname = apk_id.split("/", 1)
    fname = os.path.basename(fname)
    folder_map = {
        "build": BUILD_DIR,
        "uploads": UPLOADS_DIR,
        "samples": SAMPLES_DIR,
    }
    base = folder_map.get(folder)
    if not base:
        return None
    cand = os.path.join(base, fname)
    return cand if os.path.isfile(cand) else None


def inspect_apk_launch_info(apk_path: str) -> Tuple[str, str]:
    """Return (package_name, launchable_activity) using aapt2 dump badging."""
    aapt2 = find_aapt2()
    if not aapt2:
        return "", ""
    rc, out, _ = _run_text([aapt2, "dump", "badging", apk_path], timeout=20)
    if rc != 0:
        return "", ""
    pkg = ""
    act = ""
    m_pkg = re.search(r"package:\s+name='([^']+)'", out)
    if m_pkg:
        pkg = m_pkg.group(1)
    m_act = re.search(r"launchable-activity:\s+name='([^']+)'", out)
    if m_act:
        act = m_act.group(1)
    return pkg, act


def get_status(whitelisted_hashes: Optional[List[str]] = None) -> Dict[str, Any]:
    adb = find_adb()
    emu = find_emulator()
    avds = list_avds()
    devices = list_devices(whitelisted_hashes=whitelisted_hashes)
    apks = list_testable_apks()
    return {
        "adb_available": bool(adb),
        "emulator_available": bool(emu),
        "emulator_binary": emu or "",
        "avds": avds,
        "devices": devices,
        "apks": apks,
    }


def boot_avd(avd_name: str) -> Dict[str, Any]:
    emu = find_emulator()
    if not emu:
        return {"success": False, "error": "Android Emulator binary tidak ditemukan di Android SDK."}
    avds = list_avds()
    if not avd_name:
        if not avds:
            return {"success": False, "error": "Tidak ada AVD yang tersedia. Buat AVD terlebih dahulu di Android Studio."}
        avd_name = avds[0]
    elif avd_name not in avds:
        return {"success": False, "error": f"AVD '{avd_name}' tidak ditemukan. Tersedia: {', '.join(avds)}"}

    # Check if an emulator is already running
    existing = [d for d in list_devices() if d.get("is_emulator") and d.get("state") == "device"]
    if existing:
        return {
            "success": True,
            "already_running": True,
            "avd": avd_name,
            "device": existing[0],
            "message": f"Emulator sudah aktif ({existing[0]['serial']}).",
        }

    try:
        subprocess.Popen(
            [emu, "-avd", avd_name, "-no-boot-anim"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        return {
            "success": True,
            "already_running": False,
            "avd": avd_name,
            "message": f"AVD '{avd_name}' sedang boot... Tunggu ~10-20 detik lalu klik Refresh Status.",
        }
    except Exception as e:
        return {"success": False, "error": f"Gagal menjalankan emulator: {e}"}


def _pick_serial(serial: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
    devices = [d for d in list_devices() if d.get("state") == "device"]
    if not devices:
        return None, "Tidak ada emulator / device Android yang aktif via ADB. Klik 'Boot Emulator' terlebih dahulu."
    if serial:
        for d in devices:
            if d["serial"] == serial:
                return serial, None
        return None, f"Device '{serial}' tidak terhubung."
    return devices[0]["serial"], None


def get_logs(serial: Optional[str] = None) -> Dict[str, Any]:
    adb = find_adb()
    if not adb:
        return {"success": False, "error": "ADB tidak ditemukan."}
    sel_serial, err = _pick_serial(serial)
    if err:
        return {"success": False, "error": err}

    _, focus_out, _ = _run_text(_adb_cmd(adb, sel_serial, "shell", "dumpsys", "window"), timeout=8)
    focused_lines = [
        ln.strip() for ln in focus_out.splitlines()
        if "mCurrentFocus=" in ln or "mFocusedApp=" in ln
    ]

    _, log_out, _ = _run_text(
        _adb_cmd(adb, sel_serial, "logcat", "-d", "-t", "120", "-s", "ToolKitDevGuard:*", "ToolKitDevPerf:*", "AndroidRuntime:E"),
        timeout=10,
    )
    lines = [ln for ln in log_out.splitlines() if ln.strip() and not ln.startswith("--------- beginning")]
    native_diag: List[str] = []
    threat_triggered = False
    threat_summary: List[str] = []
    for ln in lines:
        if "Native diagnostics:" in ln:
            part = ln.split("Native diagnostics:", 1)[1].strip()
            native_diag = [tok.strip() for tok in part.split("|") if tok.strip()]
        if "SECURITY TRIGGERED" in ln:
            threat_triggered = True
            threat_summary.append(ln.split("ToolKitDevGuard:", 1)[-1].strip())
        elif "ToolKitDevGuard:" in ln and ("•" in ln or "terdeteksi" in ln.lower()):
            threat_summary.append(ln.split("ToolKitDevGuard:", 1)[-1].strip())

    return {
        "success": True,
        "serial": sel_serial,
        "focused_window": focused_lines[:2],
        "threat_triggered": threat_triggered,
        "threat_summary": threat_summary[-6:],
        "native_diagnostics": native_diag,
        "logs": lines[-60:],
    }


def capture_screenshot(serial: Optional[str] = None) -> Tuple[Optional[bytes], Optional[str]]:
    adb = find_adb()
    if not adb:
        return None, "ADB tidak ditemukan."
    sel_serial, err = _pick_serial(serial)
    if err:
        return None, err
    try:
        proc = subprocess.run(
            _adb_cmd(adb, sel_serial, "exec-out", "screencap", "-p"),
            capture_output=True,
            timeout=12,
        )
        if proc.returncode != 0 or not proc.stdout or not proc.stdout.startswith(b"\x89PNG"):
            return None, (proc.stderr.decode("utf-8", errors="ignore") or "Gagal menangkap layar emulator.")
        return proc.stdout, None
    except Exception as e:
        return None, str(e)


def launch_package(package_name: str, activity: str = "", serial: Optional[str] = None, wait_sec: float = 4.5) -> Dict[str, Any]:
    adb = find_adb()
    if not adb:
        return {"success": False, "error": "ADB tidak ditemukan."}
    sel_serial, err = _pick_serial(serial)
    if err:
        return {"success": False, "error": err}
    if not package_name:
        return {"success": False, "error": "Package name tidak boleh kosong."}

    # Ensure USB reverse port forwarding so both physical phones & emulators reach localhost:PORT
    srv_port = str(os.environ.get("PORT", "8080"))
    _run_text(_adb_cmd(adb, sel_serial, "reverse", f"tcp:{srv_port}", f"tcp:{srv_port}"), timeout=5)
    _run_text(_adb_cmd(adb, sel_serial, "shell", "am", "force-stop", package_name), timeout=10)
    _run_text(_adb_cmd(adb, sel_serial, "logcat", "-c"), timeout=8)

    if not activity:
        rc_res, out_res, _ = _run_text(
            _adb_cmd(adb, sel_serial, "shell", "cmd", "package", "resolve-activity", "--brief", package_name),
            timeout=8,
        )
        if rc_res == 0 and out_res:
            for ln in reversed(out_res.splitlines()):
                ln = ln.strip()
                if "/" in ln and ln.startswith(package_name + "/"):
                    activity = ln.split("/", 1)[1].strip()
                    break

    if activity:
        comp = f"{package_name}/{activity}"
        rc, out, err_s = _run_text(_adb_cmd(adb, sel_serial, "shell", "am", "start", "-n", comp), timeout=15)
    else:
        rc, out, err_s = _run_text(
            _adb_cmd(adb, sel_serial, "shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"),
            timeout=15,
        )
    if rc != 0:
        return {"success": False, "error": f"Gagal menjalankan {package_name}: {(err_s or out).strip()}"}

    time.sleep(wait_sec)
    log_res = get_logs(sel_serial)
    log_res["package_name"] = package_name
    log_res["activity"] = activity
    log_res["launch_output"] = (out or "").strip()
    return log_res


def install_and_run_apk(
    apk_path: str,
    serial: Optional[str] = None,
    wait_sec: float = 5.0,
) -> Dict[str, Any]:
    adb = find_adb()
    if not adb:
        return {"success": False, "error": "ADB tidak ditemukan."}
    sel_serial, err = _pick_serial(serial)
    if err:
        return {"success": False, "error": err}
    if not apk_path or not os.path.isfile(apk_path):
        return {"success": False, "error": f"File APK tidak ditemukan: {apk_path}"}

    pkg, act = inspect_apk_launch_info(apk_path)
    if pkg:
        _run_text(_adb_cmd(adb, sel_serial, "shell", "am", "force-stop", pkg), timeout=10)

    rc, out, err_s = _run_text(_adb_cmd(adb, sel_serial, "install", "-r", "-g", apk_path), timeout=90)
    if rc != 0 and ("securityexception" in (out + err_s).lower() or "grant" in (out + err_s).lower() or "permission" in (out + err_s).lower() or "binder.java" in (out + err_s).lower()):
        # MIUI / Xiaomi blocks `-g` unless USB Debugging (Security settings) is enabled; retry without `-g`
        rc, out, err_s = _run_text(_adb_cmd(adb, sel_serial, "install", "-r", apk_path), timeout=90)
    if rc != 0 and ("INSTALL_FAILED_UPDATE_INCOMPATIBLE" in (out + err_s) or "signatures do not match" in (out + err_s).lower()):
        if pkg:
            _run_text(_adb_cmd(adb, sel_serial, "uninstall", pkg), timeout=20)
            rc, out, err_s = _run_text(_adb_cmd(adb, sel_serial, "install", "-r", apk_path), timeout=90)

    if rc != 0:
        return {
            "success": False,
            "error": f"ADB install gagal: {(err_s or out).strip()[-400:]}",
            "package_name": pkg,
        }

    if not pkg:
        return {
            "success": True,
            "serial": sel_serial,
            "installed_only": True,
            "apk_file": os.path.basename(apk_path),
            "message": "APK berhasil di-install, tetapi launchable-activity tidak terdeteksi oleh aapt2.",
        }

    res = launch_package(pkg, act, serial=sel_serial, wait_sec=wait_sec)
    res["apk_file"] = os.path.basename(apk_path)
    res["install_ok"] = True
    return res
