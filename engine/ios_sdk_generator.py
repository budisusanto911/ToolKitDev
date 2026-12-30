#!/usr/bin/env python3
"""
ToolKitDev - App Store-Safe iOS RuntimeGuard SDK Bundle Generator
Builds a ready-to-integrate ZIP containing:
1. ToolKitDevGuard Swift Package (Package.swift + ToolKitDevGuard.swift, 100% public Apple APIs)
2. Pre-configured tkd_guard_config.json synced with Policy Matrix & Live Remote Policy
3. Hardened Info.plist ATS & FileSharing XML snippet
4. Step-by-step Xcode / SwiftUI / UIKit integration guide
"""

import os
import io
import json
import zipfile
from typing import Dict, Any, Optional


IOS_SDK_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "runtime_guard", "ios")


def build_ios_sdk_bundle(
    guard_payload: Dict[str, Any],
    ipa_analysis: Optional[Dict[str, Any]] = None,
    server_origin: str = "http://localhost:8080",
) -> bytes:
    """Create an in-memory ZIP bundle of the pre-configured iOS RuntimeGuard SDK."""
    meta = (ipa_analysis or {}).get("metadata") or {}
    bundle_id = str(meta.get("bundle_id") or "com.example.iosapp").strip()
    app_name = str(meta.get("app_name") or "iOS App").strip()
    findings = (ipa_analysis or {}).get("findings") or []

    remote_url = str(guard_payload.get("remote_policy_url") or "").strip()
    telemetry_url = str(guard_payload.get("telemetry_url") or "").strip()
    if not remote_url:
        remote_url = f"{server_origin.rstrip('/')}/api/guard/remote-policy"
    if not telemetry_url:
        telemetry_url = f"{server_origin.rstrip('/')}/api/telemetry/perf"

    ios_config = {
        "version": "3.1-ios",
        "platform": "ios",
        "expected_bundle_id": bundle_id,
        "policy_mask": int(guard_payload.get("policy_mask", 1023)),
        "whitelist_allow_mask": int(guard_payload.get("whitelist_allow_mask", 4095)),
        "mode": str(guard_payload.get("mode", "enforce")),
        "deployment_mode": "hybrid_service",
        "scan_cooldown_ms": int(guard_payload.get("scan_cooldown_ms", 60000)),
        "perf_monitor_enabled": bool(guard_payload.get("perf_monitor_enabled", True)),
        "whitelist_device_hashes": list(guard_payload.get("whitelist_device_hashes") or []),
        "whitelist_user_ids": list(guard_payload.get("whitelist_user_ids") or []),
        "remote_policy_url": remote_url,
        "telemetry_url": telemetry_url,
    }

    hardened_plist = """<!-- Tambahkan / perbarui key berikut di Info.plist proyek Xcode Anda -->
<key>NSAppTransportSecurity</key>
<dict>
    <!-- Wajib false untuk App Store & pencegahan serangan MITM -->
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <!-- Opsional: izinkan HTTP lokal HANYA saat development ke server ToolKitDev -->
    <key>NSAllowsLocalNetworking</key>
    <true/>
</dict>

<!-- Matikan iTunes/Files sharing jika aplikasi menyimpan data sensitif -->
<key>UIFileSharingEnabled</key>
<false/>
<key>LSSupportsOpeningDocumentsInPlace</key>
<false/>
"""

    findings_md = "\n".join(
        f"- **[{f.get('severity', 'INFO')}] {f.get('title', '')}** — {f.get('remediation', '')}"
        for f in findings[:12]
    ) or "- Tidak ada temuan kritis pada arsip target."

    readme_md = f"""# ToolKitDev RuntimeGuard SDK for iOS (App Store-Safe)

Bundle ini dirancang khusus untuk aplikasi **{app_name}** (`{bundle_id}`) menggunakan **jalur paling aman untuk produksi & App Store Review** (Native Swift Package dengan 100% public Apple APIs — tanpa binary re-wrapping yang berisiko ditolak Apple).

## Fitur Utama
- **Deteksi Jailbreak** (rootful & rootless `/var/jb`, Cydia, Sileo, Dopamine, Palera1n, sandbox write probe)
- **Anti-Hooking & Anti-Frida** (inspeksi `dyld` images: Frida, Substrate, Substitute, ElleKit, SSLKillSwitch)
- **Anti-Debugger** (`sysctl` `P_TRACED`) & **Anti-Simulator**
- **Anti-Tamper Bundle ID** (verifikasi `{bundle_id}`)
- **Live Remote Policy & Per-Device Whitelist** — terhubung ke dashboard ToolKitDev yang sama dengan Android (`/api/guard/remote-policy`). Ubah policy atau whitelist iPhone langsung dari tabel **App Start & Device Performance** tanpa rebuild Xcode!
- **Performance Telemetry Ringan** — kirim cold start, guard scan, RSS memory, dan thermal state ke `/api/telemetry/perf`.

---

## Cara Pasang di Xcode (2 Menit)

### 1. Tambahkan Swift Package Lokal
1. Ekstrak ZIP ini, lalu drag folder `ToolKitDevGuard/` ke dalam proyek Xcode (atau lewat **File → Add Package Dependencies → Add Local...**).
2. Pastikan library `ToolKitDevGuard` tertaut ke target aplikasi utama Anda.

### 2. Salin `tkd_guard_config.json` ke App Bundle
1. Drag file `tkd_guard_config.json` ke dalam proyek Xcode.
2. Centang **Copy items if needed** dan pastikan tercentang pada **Target Membership** aplikasi Anda.
3. (Untuk produksi) Ganti `remote_policy_url` dan `telemetry_url` ke domain HTTPS backend Anda.

### 3. Panggil 1 Baris Saat App Launch

**SwiftUI (`App.swift`):**
```swift
import SwiftUI
import ToolKitDevGuard

@main
struct MyApp: App {{
    init() {{
        ToolKitDevGuard.install()
    }}

    var body: some Scene {{
        WindowGroup {{ ContentView() }}
    }}
}}
```

**UIKit (`AppDelegate.swift`):**
```swift
import UIKit
import ToolKitDevGuard

func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
) -> Bool {{
    ToolKitDevGuard.install()
    return true
}}
```

### 4. Tes Live Whitelist Tanpa Rebuild
1. Jalankan aplikasi di iPhone / Simulator yang terhubung ke server ToolKitDev.
2. Device otomatis muncul di tab **Guard Policy → App Start & Device Performance** dengan label `Apple ...` dan `iOS ...`.
3. Klik baris device tersebut → atur **Whitelist Live** di dialog → tutup & buka ulang app. Policy baru langsung aktif!

---

## Ringkasan Audit Target (`{bundle_id}`)
{findings_md}
"""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        pkg_swift = os.path.join(IOS_SDK_DIR, "Package.swift")
        guard_swift = os.path.join(IOS_SDK_DIR, "Sources", "ToolKitDevGuard", "ToolKitDevGuard.swift")
        if os.path.isfile(pkg_swift):
            zf.write(pkg_swift, "ToolKitDevGuard/Package.swift")
        if os.path.isfile(guard_swift):
            zf.write(guard_swift, "ToolKitDevGuard/Sources/ToolKitDevGuard/ToolKitDevGuard.swift")
        zf.writestr("tkd_guard_config.json", json.dumps(ios_config, indent=2))
        zf.writestr("Info.plist.hardened.xml", hardened_plist)
        zf.writestr("README_IOS_GUARD.md", readme_md)

    return buf.getvalue()
