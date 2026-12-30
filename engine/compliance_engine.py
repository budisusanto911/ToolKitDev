#!/usr/bin/env python3
"""
ToolKitDev - Live Security & Regulatory Compliance Engine
Evaluates real Android (.apk/.aab) and iOS (.ipa/.zip) artifacts + live RuntimeGuard
policy & telemetry against 4 practical enterprise standards:
- OWASP Mobile Top 10 (MASVS)
- UU PDP / GDPR (Data Privacy)
- ISO 27001 (Supply Chain & Vulnerability Management)
- OJK / SOC 2 (Runtime Controls & Audit Trail)

Written with plain-language Indonesian explanations so management, auditors, PMs,
and developers can immediately understand every status and next action.
"""

import os
import json
import zipfile
from typing import Dict, Any, List, Optional

from engine.apk_analyzer import ApkAnalyzer
from engine.ipa_analyzer import IpaAnalyzer


def _inspect_apk_guard_artifacts(file_path: str) -> Dict[str, Any]:
    info = {
        "has_guard_config": False,
        "has_app_sealing": False,
        "guard_mode": "",
        "guard_hybrid": False,
        "guard_policy_mask": 0,
    }
    if not file_path or not os.path.isfile(file_path) or not zipfile.is_zipfile(file_path):
        return info
    try:
        with zipfile.ZipFile(file_path, "r") as zf:
            names = set(zf.namelist())
            info["has_app_sealing"] = "assets/tkd_seal.dat" in names
            if "assets/tkd_guard_config.json" in names:
                info["has_guard_config"] = True
                raw = json.loads(zf.read("assets/tkd_guard_config.json").decode("utf-8", errors="ignore"))
                info["guard_mode"] = str(raw.get("mode") or "")
                info["guard_hybrid"] = str(raw.get("deployment_mode") or "") == "hybrid_service"
                info["guard_policy_mask"] = int(raw.get("policy_mask") or 0)
    except Exception:
        pass
    return info


def _status_from_pct(pct: int, has_fail: bool = False) -> Dict[str, str]:
    if pct >= 85 and not has_fail:
        return {"code": "passed", "label": "SIAP AUDIT (COMPLIANT)"}
    if pct >= 60:
        return {"code": "in-review", "label": "PERLU PERBAIKAN RINGAN"}
    return {"code": "failed", "label": "BELUM LOLOS (ACTION NEEDED)"}


def _evaluate_android(
    file_path: str,
    guard_cfg: Dict[str, Any],
    telemetry_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    analysis = ApkAnalyzer(file_path).analyze()
    meta = analysis.get("metadata") or {}
    manifest = analysis.get("manifest_security") or {}
    anti_tamper = analysis.get("anti_tamper_audit") or {}
    net = analysis.get("network_security_audit") or {}
    crypto = analysis.get("crypto_audit") or {}
    sca = analysis.get("sca_analysis") or {}
    secrets = analysis.get("secrets_found") or []
    findings = analysis.get("findings") or []
    perms = analysis.get("permissions") or {}
    guard_art = _inspect_apk_guard_artifacts(file_path)

    pkg_name = str(meta.get("package_name") or os.path.basename(file_path))
    app_name = str(meta.get("app_name") or pkg_name)
    sec_score = int(analysis.get("security_score") or 0)

    crit_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL")
    high_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH")

    # Telemetry matching this package (or any live telemetry)
    pkg_telemetry = [r for r in telemetry_records if str(r.get("package_name") or "") == pkg_name]
    total_tel = len(pkg_telemetry) if pkg_telemetry else len(telemetry_records)

    # Individual controls (10 clear, non-jargon enterprise controls)
    controls: List[Dict[str, Any]] = []

    # 1. Debuggable check (OWASP, SOC2)
    is_debug = bool(manifest.get("debuggable", False))
    controls.append({
        "id": "ctrl_debuggable",
        "title": "Mode Debug Dimatikan (Production Build)",
        "standards": ["OWASP", "OJK_SOC2"],
        "status": "fail" if is_debug else "pass",
        "plain_meaning": "Memastikan orang luar tidak bisa menyambungkan debugger untuk mengintip memori & alur kode aplikasi.",
        "evidence": "android:debuggable=true terdeteksi di AndroidManifest.xml (berisiko tinggi untuk rilis)." if is_debug else "android:debuggable=false — aplikasi sudah terkunci dari debugger eksternal.",
        "action_label": "Auto-Patch di APK Inspector" if is_debug else "Sudah Aman",
        "action_tab": "apk-inspector" if is_debug else "",
    })

    # 2. Network Encryption / Cleartext TLS (OWASP, UU PDP, OJK)
    cleartext = bool(manifest.get("uses_cleartext_traffic", False))
    cleartext_domains = net.get("cleartext_domains") or []
    trusts_user = bool(net.get("trusts_user_certs", False))
    net_fail = cleartext or trusts_user
    net_warn = (not net_fail) and (len(cleartext_domains) > 0 or not net.get("has_config"))
    controls.append({
        "id": "ctrl_tls",
        "title": "Enkripsi Lalu Lintas Data (HTTPS / TLS)",
        "standards": ["OWASP", "UUPDP", "OJK_SOC2"],
        "status": "fail" if net_fail else ("warn" if net_warn else "pass"),
        "plain_meaning": "Melindungi data login & transaksi agar tidak bisa disadap saat pengguna memakai Wi-Fi publik (serangan MITM).",
        "evidence": (
            f"Cleartext HTTP aktif ({'usesCleartextTraffic=true' if cleartext else 'user CA dipercaya'}) — data rentan disadap."
            if net_fail else
            ("Belum ada network_security_config.xml khusus atau ada domain pengecualian HTTP." if net_warn
             else "Konfigurasi network_security_config.xml aktif dengan enkripsi HTTPS ketat.")
        ),
        "action_label": "Perbaiki di APK Inspector" if (net_fail or net_warn) else "Sudah Aman",
        "action_tab": "apk-inspector" if (net_fail or net_warn) else "",
    })

    # 3. Hardcoded Secrets & Credentials (OWASP, UU PDP, OJK_SOC2)
    sec_cnt = len(secrets)
    controls.append({
        "id": "ctrl_secrets",
        "title": "Tidak Ada Kunci API / Password Tertanam di Kode",
        "standards": ["OWASP", "UUPDP", "OJK_SOC2"],
        "status": "fail" if sec_cnt > 0 else "pass",
        "plain_meaning": "Mencegah kebocoran API key, token backend, atau kredensial rahasia jika file APK dibongkar penyerang.",
        "evidence": f"Ditemukan {sec_cnt} indikasi secret/token tertanam di dalam biner APK." if sec_cnt > 0 else "0 hardcoded secret/API key terdeteksi pada pemindaian statis.",
        "action_label": "Cek Temuan di APK Inspector" if sec_cnt > 0 else "Sudah Aman",
        "action_tab": "apk-inspector" if sec_cnt > 0 else "",
    })

    # 4. Data Backup & Local Data Exposure (UU PDP)
    allow_backup = bool(manifest.get("allow_backup", False))
    controls.append({
        "id": "ctrl_backup",
        "title": "Perlindungan Data Lokal & Backup (UU PDP)",
        "standards": ["UUPDP", "OWASP"],
        "status": "warn" if allow_backup else "pass",
        "plain_meaning": "Mencegah data pribadi & sesi pengguna di HP disalin keluar secara mudah lewat fitur ADB backup.",
        "evidence": "android:allowBackup=true aktif — data internal berpotensi disalin lewat backup ADB." if allow_backup else "android:allowBackup=false — data internal terlindungi dari ekstraksi backup bebas.",
        "action_label": "Auto-Patch Backup Flag" if allow_backup else "Sudah Aman",
        "action_tab": "apk-inspector" if allow_backup else "",
    })

    # 5. Dangerous Permissions Minimization (UU PDP)
    dang_perms = perms.get("dangerous") or []
    dang_cnt = len(dang_perms)
    controls.append({
        "id": "ctrl_permissions",
        "title": "Prinsip Minimasi Izin Privasi Pengguna",
        "standards": ["UUPDP"],
        "status": "warn" if dang_cnt > 6 else "pass",
        "plain_meaning": "Aplikasi hanya meminta izin sensitif (kamera, lokasi, kontak, penyimpanan) yang benar-benar dibutuhkan.",
        "evidence": f"Terdapat {dang_cnt} izin sensitif (dangerous permissions). Pastikan seluruhnya sesuai tujuan fitur & persetujuan user." if dang_cnt > 0 else "Tidak meminta izin sensitif berlebih.",
        "action_label": "Tinjau Izin di APK Inspector" if dang_cnt > 6 else "Terkendali",
        "action_tab": "apk-inspector" if dang_cnt > 6 else "",
    })

    # 6. Weak Cryptography (OWASP, ISO27001)
    weak_crypto = bool(crypto.get("has_weak_crypto", False) or crypto.get("has_static_keys", False))
    controls.append({
        "id": "ctrl_crypto",
        "title": "Standar Enkripsi Modern (Tanpa MD5/DES/ECB)",
        "standards": ["OWASP", "ISO27001"],
        "status": "fail" if weak_crypto else "pass",
        "plain_meaning": "Memastikan data sensitif dienkripsi dengan algoritma modern (AES-GCM / SHA-256), bukan algoritma usang yang mudah dijebol.",
        "evidence": "Terdeteksi penggunaan algoritma kriptografi lemah atau static key pada kode." if weak_crypto else "Tidak ditemukan algoritma enkripsi lemah (MD5/DES/ECB/static key).",
        "action_label": "Lihat Saran Crypto Fix" if weak_crypto else "Sudah Aman",
        "action_tab": "apk-inspector" if weak_crypto else "",
    })

    # 7. Supply Chain / Third-Party SDK CVEs (ISO 27001, OWASP)
    vuln_sdks = int(sca.get("vulnerable_count") or 0)
    outdated_sdks = int(sca.get("outdated_count") or 0)
    total_sdks = int(sca.get("total_detected") or 0)
    controls.append({
        "id": "ctrl_sca",
        "title": "Keamanan Library Pihak Ketiga (Supply Chain & CVE)",
        "standards": ["ISO27001", "OWASP"],
        "status": "fail" if vuln_sdks > 0 else ("warn" if outdated_sdks > 0 else "pass"),
        "plain_meaning": "Memastikan SDK/library luar yang dipakai aplikasi tidak punya lubang keamanan (CVE) yang sudah diketahui hacker.",
        "evidence": (
            f"{vuln_sdks} dari {total_sdks} SDK memiliki kerentanan CVE aktif ({outdated_sdks} versi usang)."
            if vuln_sdks > 0 else
            (f"0 CVE kritis ditemukan pada {total_sdks} SDK, namun {outdated_sdks} SDK disarankan update versi terbaru."
             if outdated_sdks > 0 else f"Seluruh {total_sdks} SDK terdeteksi bersih dari CVE aktif.")
        ),
        "action_label": "Buka Dependency SCA" if (vuln_sdks > 0 or outdated_sdks > 0) else "Sudah Aman",
        "action_tab": "sca-scanner" if (vuln_sdks > 0 or outdated_sdks > 0) else "",
    })

    # 8. Critical/High Unresolved Vulnerabilities (ISO 27001)
    controls.append({
        "id": "ctrl_vuln_gate",
        "title": "Bebas Celah Keamanan Kritis (Quality Gate)",
        "standards": ["ISO27001"],
        "status": "fail" if crit_count > 0 else ("warn" if high_count > 0 else "pass"),
        "plain_meaning": "Standar ISO 27001 mewajibkan celah risiko Kritis ditambal sebelum aplikasi dirilis ke publik.",
        "evidence": f"Terdeteksi {crit_count} temuan Critical dan {high_count} High (Skor Keamanan: {sec_score}/100)." if (crit_count or high_count) else f"0 temuan Critical & 0 High — lolos quality gate (Skor: {sec_score}/100).",
        "action_label": "Tinjau & Auto-Fix" if (crit_count or high_count) else "Lolos Gate",
        "action_tab": "apk-inspector" if (crit_count or high_count) else "",
    })

    # 9. Runtime Protection: Anti-Root, Anti-Frida & App Sealing (OJK / SOC2, OWASP)
    has_runtime = bool(anti_tamper.get("overall_protected") or guard_art["has_guard_config"])
    has_sealing = bool(guard_art["has_app_sealing"])
    rt_status = "pass" if (has_runtime and has_sealing) else ("warn" if has_runtime else "fail")
    controls.append({
        "id": "ctrl_runtime_guard",
        "title": "Proteksi Runtime (Anti-Root, Anti-Frida & App Sealing)",
        "standards": ["OJK_SOC2", "OWASP"],
        "status": rt_status,
        "plain_meaning": "Melindungi aplikasi secara aktif saat berjalan di HP user agar tidak bisa dimodifikasi, di-hook Frida, atau dibongkar di JADX.",
        "evidence": (
            f"RuntimeGuard aktif (mode={guard_art['guard_mode'] or 'enforce'}) + App Sealing DEX Vault (tkd_seal.dat) terpasang."
            if (has_runtime and has_sealing) else
            ("RuntimeGuard terpasang, namun App Sealing (enkripsi DEX) belum diaktifkan."
             if has_runtime else "Belum ada proteksi RuntimeGuard / Anti-Root / Anti-Frida terpasang di APK ini.")
        ),
        "action_label": "Bungkus via Guard Policy" if rt_status != "pass" else "Proteksi Penuh",
        "action_tab": "guard-policy" if rt_status != "pass" else "",
    })

    # 10. Live Audit Trail & Remote Policy Control (OJK / SOC 2)
    is_hybrid = (str(guard_cfg.get("deployment_mode") or "") == "hybrid_service") or guard_art["guard_hybrid"]
    has_telemetry = total_tel > 0
    audit_status = "pass" if (is_hybrid and has_telemetry) else ("warn" if (is_hybrid or has_telemetry) else "fail")
    controls.append({
        "id": "ctrl_audit_trail",
        "title": "Jejak Audit Live & Kontrol Policy Terpusat (SOC 2 / OJK)",
        "standards": ["OJK_SOC2", "ISO27001"],
        "status": audit_status,
        "plain_meaning": "Memastikan tim keamanan punya log pemantauan perangkat real-time dan bisa mengatur policy/whitelist tanpa merilis ulang APK.",
        "evidence": (
            f"Mode Hybrid Remote Policy aktif + {total_tel} sampel telemetri/audit perangkat tercatat live."
            if (is_hybrid and has_telemetry) else
            (f"Remote Policy {'aktif' if is_hybrid else 'belum aktif'}, telemetri tercatat {total_tel} sampel."
             if (is_hybrid or has_telemetry) else "Mode Hybrid Remote Policy & telemetri audit belum aktif.")
        ),
        "action_label": "Atur di Guard Policy" if audit_status != "pass" else "Aktif & Tercatat",
        "action_tab": "guard-policy" if audit_status != "pass" else "",
    })

    return _assemble_report(
        platform="android",
        app_name=app_name,
        identifier=pkg_name,
        version=f"{meta.get('version_name') or '?'} ({meta.get('version_code') or '?'})",
        file_name=os.path.basename(file_path),
        security_score=sec_score,
        controls=controls,
        raw_stats={
            "critical_findings": crit_count,
            "high_findings": high_count,
            "total_findings": len(findings),
            "vulnerable_sdks": vuln_sdks,
            "total_sdks": total_sdks,
            "secrets_count": sec_cnt,
            "telemetry_samples": total_tel,
            "guard_embedded": guard_art["has_guard_config"],
            "app_sealing_embedded": has_sealing,
        },
    )


def _evaluate_ios(
    file_path: str,
    guard_cfg: Dict[str, Any],
    telemetry_records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    analysis = IpaAnalyzer(file_path).analyze()
    meta = analysis.get("metadata") or {}
    ats = analysis.get("app_transport_security") or {}
    ents = analysis.get("entitlements") or {}
    macho = analysis.get("macho_protections") or {}
    diag = analysis.get("bundle_diagnostics") or {}
    secrets = analysis.get("secrets") or []
    findings = analysis.get("findings") or []
    perms = analysis.get("privacy_permissions") or []
    prov = analysis.get("provisioning") or {}

    bundle_id = str(meta.get("bundle_id") or os.path.basename(file_path))
    app_name = str(meta.get("app_name") or bundle_id)
    sec_score = int(analysis.get("security_score") or 0)

    crit_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL")
    high_count = sum(1 for f in findings if str(f.get("severity", "")).upper() == "HIGH")
    expired_certs = [c for c in (diag.get("bundled_certificates") or []) if c.get("is_expired")]
    weak_crypto = diag.get("weak_crypto_apis") or []
    jb_checks = diag.get("jailbreak_checks_detected") or []

    pkg_telemetry = [r for r in telemetry_records if str(r.get("package_name") or "") == bundle_id]
    total_tel = len(pkg_telemetry)

    controls: List[Dict[str, Any]] = []

    # 1. ATS / HTTPS
    ats_vuln = bool(ats.get("allows_arbitrary_loads", False))
    controls.append({
        "id": "ios_ats",
        "title": "Enkripsi Lalu Lintas Data iOS (App Transport Security)",
        "standards": ["OWASP", "UUPDP", "OJK_SOC2"],
        "status": "fail" if ats_vuln else "pass",
        "plain_meaning": "Memaksa seluruh koneksi jaringan iPhone memakai HTTPS terenkripsi agar data tidak disadap di jaringan publik.",
        "evidence": "NSAllowsArbitraryLoads=true terdeteksi di Info.plist — koneksi HTTP tanpa enkripsi masih diizinkan." if ats_vuln else "ATS aktif penuh (NSAllowsArbitraryLoads=false) — wajib HTTPS/TLS.",
        "action_label": "Unduh iOS Guard SDK & Plist Fix" if ats_vuln else "Sudah Aman",
        "action_tab": "ios-inspector" if ats_vuln else "",
    })

    # 2. Runtime Debuggable Entitlement
    debuggable = bool(ents.get("get-task-allow", False))
    controls.append({
        "id": "ios_debug",
        "title": "Entitlement Debug Dimatikan (get-task-allow)",
        "standards": ["OWASP", "OJK_SOC2"],
        "status": "fail" if debuggable else "pass",
        "plain_meaning": "Memastikan aplikasi produksi tidak bisa ditempel debugger untuk membaca memori dan membypass validasi.",
        "evidence": "get-task-allow=true (profil development) — aplikasi bisa di-debug di perangkat." if debuggable else "get-task-allow=false — siap untuk distribusi produksi.",
        "action_label": "Cek Entitlements iOS" if debuggable else "Sudah Aman",
        "action_tab": "ios-inspector" if debuggable else "",
    })

    # 3. Hardcoded Secrets
    sec_cnt = len(secrets)
    controls.append({
        "id": "ios_secrets",
        "title": "Tidak Ada Kunci API / Secret Bocor di Bundle",
        "standards": ["OWASP", "UUPDP", "OJK_SOC2"],
        "status": "fail" if sec_cnt > 0 else "pass",
        "plain_meaning": "Mencegah kebocoran API key, token Firebase, atau kredensial rahasia di dalam arsip .ipa.",
        "evidence": f"Ditemukan {sec_cnt} indikasi API key / secret terekspos di bundle iOS." if sec_cnt > 0 else "0 secret / API key bocor terdeteksi pada arsip iOS.",
        "action_label": "Cek Tab Privacy & Secrets" if sec_cnt > 0 else "Sudah Aman",
        "action_tab": "ios-inspector" if sec_cnt > 0 else "",
    })

    # 4. File Sharing & Privacy Descriptions (UU PDP)
    fs_on = bool(diag.get("file_sharing_enabled", False))
    controls.append({
        "id": "ios_privacy",
        "title": "Perlindungan File Lokal & Izin Privasi (UU PDP)",
        "standards": ["UUPDP"],
        "status": "fail" if fs_on else "pass",
        "plain_meaning": "Memastikan dokumen sensitif tidak terbuka bebas lewat iTunes/Files dan penggunaan izin privasi transparan.",
        "evidence": "UIFileSharingEnabled=true — folder dokumen aplikasi bisa diakses bebas lewat iTunes/Files." if fs_on else f"UIFileSharingEnabled=false, tercatat {len(perms)} deskripsi izin privasi di Info.plist.",
        "action_label": "Perbaiki di iOS Inspector" if fs_on else "Sudah Aman",
        "action_tab": "ios-inspector" if fs_on else "",
    })

    # 5. Mach-O Binary Hardening
    hardened_ok = bool(macho.get("has_pie") and macho.get("has_stack_canaries") and macho.get("has_arc"))
    controls.append({
        "id": "ios_macho",
        "title": "Proteksi Biner Mach-O (PIE, Stack Canaries, ARC)",
        "standards": ["OWASP", "ISO27001"],
        "status": "pass" if hardened_ok else "warn",
        "plain_meaning": "Mengaktifkan pertahanan memori bawaan Apple agar aplikasi tahan terhadap eksploitasi korupsi memori.",
        "evidence": f"PIE={'ON' if macho.get('has_pie') else 'OFF'}, Stack Canaries={'ON' if macho.get('has_stack_canaries') else 'OFF'}, ARC={'ON' if macho.get('has_arc') else 'OFF'}.",
        "action_label": "Cek Mach-O Inspector" if not hardened_ok else "Sudah Aman",
        "action_tab": "ios-inspector" if not hardened_ok else "",
    })

    # 6. SSL Pinning Certs & Weak Crypto (ISO 27001)
    cert_issue = len(expired_certs) > 0 or bool(prov.get("is_expired"))
    crypto_issue = len(weak_crypto) > 0
    controls.append({
        "id": "ios_certs_crypto",
        "title": "Sertifikat SSL Pinning & Standar Kriptografi",
        "standards": ["ISO27001", "OWASP"],
        "status": "fail" if cert_issue else ("warn" if crypto_issue else "pass"),
        "plain_meaning": "Sertifikat yang kedaluwarsa bisa memutus koneksi aplikasi, sementara enkripsi lemah memudahkan pembobolan data.",
        "evidence": (
            f"Terdeteksi {len(expired_certs)} sertifikat SSL pinning kedaluwarsa!"
            if cert_issue else
            (f"Terdeteksi API kriptografi lemah: {', '.join(weak_crypto)}."
             if crypto_issue else "Tidak ada sertifikat kedaluwarsa maupun API kriptografi lemah.")
        ),
        "action_label": "Perbarui Sertifikat / Crypto" if (cert_issue or crypto_issue) else "Sudah Aman",
        "action_tab": "ios-inspector" if (cert_issue or crypto_issue) else "",
    })

    # 7. Anti-Jailbreak & Anti-Frida Runtime Guard (OJK / SOC2)
    has_jb = len(jb_checks) > 0
    controls.append({
        "id": "ios_runtime",
        "title": "Proteksi Runtime iOS (Anti-Jailbreak & Anti-Frida)",
        "standards": ["OJK_SOC2", "OWASP"],
        "status": "pass" if has_jb else "fail",
        "plain_meaning": "Mendeteksi HP Jailbreak (Dopamine/Palera1n) & injeksi Frida agar transaksi tidak bisa dimanipulasi saat berjalan.",
        "evidence": f"Deteksi runtime terdeteksi: {', '.join(jb_checks)}." if has_jb else "Belum ada deteksi Jailbreak/Frida terpasang — disarankan pasang Native iOS Guard SDK (App Store-safe).",
        "action_label": "Unduh iOS Guard SDK" if not has_jb else "Sudah Aman",
        "action_tab": "ios-inspector" if not has_jb else "",
    })

    # 8. Critical/High Findings & Audit Trail (ISO 27001, OJK_SOC2)
    controls.append({
        "id": "ios_gate",
        "title": "Quality Gate Temuan Kritis & Audit Telemetri",
        "standards": ["ISO27001", "OJK_SOC2"],
        "status": "fail" if crit_count > 0 else ("warn" if high_count > 0 else "pass"),
        "plain_meaning": "Memastikan seluruh temuan risiko Kritis sudah ditutup sebelum rilis ke App Store / produksi.",
        "evidence": f"{crit_count} Critical, {high_count} High dari {len(findings)} temuan (Skor iOS: {sec_score}/100, Telemetri live: {total_tel}).",
        "action_label": "Lihat Daftar Perbaikan" if (crit_count or high_count) else "Lolos Gate",
        "action_tab": "ios-inspector" if (crit_count or high_count) else "",
    })

    return _assemble_report(
        platform="ios",
        app_name=app_name,
        identifier=bundle_id,
        version=f"{meta.get('version') or '?'} ({meta.get('build_number') or '?'})",
        file_name=os.path.basename(file_path),
        security_score=sec_score,
        controls=controls,
        raw_stats={
            "critical_findings": crit_count,
            "high_findings": high_count,
            "total_findings": len(findings),
            "vulnerable_sdks": len(expired_certs),
            "total_sdks": len(diag.get("embedded_frameworks") or []),
            "secrets_count": sec_cnt,
            "telemetry_samples": total_tel,
            "guard_embedded": has_jb,
            "app_sealing_embedded": hardened_ok,
        },
    )


def _assemble_report(
    platform: str,
    app_name: str,
    identifier: str,
    version: str,
    file_name: str,
    security_score: int,
    controls: List[Dict[str, Any]],
    raw_stats: Dict[str, Any],
) -> Dict[str, Any]:
    std_defs = [
        {
            "key": "OWASP",
            "name": "OWASP Mobile Top 10 (MASVS)",
            "subtitle": "Standar keamanan khusus aplikasi mobile Android & iOS",
            "plain_desc": "Mengukur apakah aplikasi aman dari celah paling umum di HP: penyadapan jaringan, debugger, secret bocor, dan modifikasi kode.",
        },
        {
            "key": "UUPDP",
            "name": "UU PDP / GDPR (Privasi Data)",
            "subtitle": "Perlindungan data pribadi & kerahasiaan pengguna",
            "plain_desc": "Memastikan data pelanggan tidak bocor lewat log, backup bebas, file sharing, atau izin perangkat yang berlebihan.",
        },
        {
            "key": "ISO27001",
            "name": "ISO 27001 (Supply Chain & Patch)",
            "subtitle": "Manajemen kerentanan & keamanan library pihak ketiga",
            "plain_desc": "Memastikan tidak ada celah kritis terbuka atau SDK pihak ketiga ber-CVE yang tertinggal tanpa patch sebelum rilis.",
        },
        {
            "key": "OJK_SOC2",
            "name": "OJK / SOC 2 (Kontrol Runtime & Audit)",
            "subtitle": "Pertahanan aktif saat app berjalan & jejak audit terpusat",
            "plain_desc": "Memastikan aplikasi punya pertahanan aktif (anti-root/jailbreak, anti-Frida, anti-tamper) serta log pemantauan perangkat live.",
        },
    ]

    standards_out = []
    for sd in std_defs:
        rel = [c for c in controls if sd["key"] in c["standards"]]
        total = len(rel)
        passed = sum(1 for c in rel if c["status"] == "pass")
        warned = sum(1 for c in rel if c["status"] == "warn")
        failed = sum(1 for c in rel if c["status"] == "fail")
        score_pts = passed + (0.5 * warned)
        pct = int(round((score_pts / total) * 100)) if total else 100
        st = _status_from_pct(pct, has_fail=(failed > 0))
        standards_out.append({
            "key": sd["key"],
            "name": sd["name"],
            "subtitle": sd["subtitle"],
            "plain_desc": sd["plain_desc"],
            "score_pct": pct,
            "status_code": st["code"],
            "status_label": st["label"],
            "passed": passed,
            "warned": warned,
            "failed": failed,
            "total": total,
        })

    overall_passed = sum(1 for c in controls if c["status"] == "pass")
    overall_warned = sum(1 for c in controls if c["status"] == "warn")
    overall_failed = sum(1 for c in controls if c["status"] == "fail")
    overall_total = len(controls)
    overall_pct = int(round(((overall_passed + 0.5 * overall_warned) / overall_total) * 100)) if overall_total else 100
    overall_st = _status_from_pct(overall_pct, has_fail=(overall_failed > 0))

    if overall_failed == 0 and overall_warned == 0:
        exec_summary = f"Aplikasi {app_name} lolos seluruh {overall_total} kontrol kepatuhan utama dan siap untuk audit regulasi maupun rilis produksi."
    elif overall_failed == 0:
        exec_summary = f"Tidak ada temuan kritis. {overall_passed} dari {overall_total} kontrol sudah lolos, dengan {overall_warned} item yang disarankan untuk disempurnakan."
    else:
        exec_summary = f"Ada {overall_failed} kontrol yang belum lolos standar keamanan (wajib dibereskan sebelum rilis/audit) dan {overall_warned} item perlu penyempurnaan ringan. Lihat tabel di bawah untuk langkah perbaikan 1-klik."

    return {
        "target": {
            "platform": platform,
            "app_name": app_name,
            "identifier": identifier,
            "version": version,
            "file_name": file_name,
            "security_score": security_score,
        },
        "overall": {
            "readiness_pct": overall_pct,
            "status_code": overall_st["code"],
            "status_label": overall_st["label"],
            "passed": overall_passed,
            "warned": overall_warned,
            "failed": overall_failed,
            "total": overall_total,
            "executive_summary": exec_summary,
        },
        "standards": standards_out,
        "controls": controls,
        "stats": raw_stats,
    }


def evaluate_compliance(
    file_path: str,
    guard_cfg: Optional[Dict[str, Any]] = None,
    telemetry_records: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    if not file_path or not os.path.isfile(file_path):
        raise FileNotFoundError(f"Target binary tidak ditemukan: {file_path}")
    cfg = guard_cfg if isinstance(guard_cfg, dict) else {}
    tel = telemetry_records if isinstance(telemetry_records, list) else []
    low = file_path.lower()
    if low.endswith(".ipa") or low.endswith(".zip"):
        return _evaluate_ios(file_path, cfg, tel)
    return _evaluate_android(file_path, cfg, tel)
