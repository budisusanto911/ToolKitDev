#!/usr/bin/env python3
"""
ToolKitDev - Cross-Source Data Leak & Logic Drift Auditor (MCP Hub Engine)
Cross-checks multiple connected project sources simultaneously:
- Mobile Binary (Android APK/AAB or iOS IPA/ZIP)
- Source Code Workspace & Git Commit History
- Product Requirements (PRD), Architecture Decisions (ADR), & OpenAPI Specs

Detects issues single-source scanners miss:
1. Data Leaks (hardcoded secrets, git history leaks, PII in logs, staging URLs)
2. Shadow APIs & Spec Drift (undocumented / non-production endpoints vs OpenAPI/PRD)
3. Business Logic & Requirement Mismatches (PRD rules vs actual binary/code)
4. Architecture & Privacy Drift (unjustified permissions vs PRD, insecure storage, missing FLAG_SECURE)
"""

import os
import re
import json
import zipfile
import subprocess
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional, Tuple

from engine.apk_analyzer import ApkAnalyzer
from engine.ipa_analyzer import IpaAnalyzer


_SKIP_DIRS = {
    ".git", "node_modules", "build", "dist", "uploads", "__pycache__",
    ".gradle", ".idea", "Pods", "DerivedData", "venv", ".venv", "samples",
}

_SOURCE_EXTS = {
    ".kt", ".java", ".swift", ".dart", ".js", ".ts", ".tsx", ".jsx",
    ".py", ".xml", ".plist", ".properties", ".env", ".gradle", ".kts",
}

_SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google / Firebase API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("GitHub Personal Access Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("Private Key PEM Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Hardcoded Secret / Password Assignment", re.compile(
        r"""(?i)\b(?:api_?key|secret_?key|client_?secret|access_?token|db_?password|private_?token)\b\s*[:=]\s*["']([A-Za-z0-9_\-\./+=]{12,})["']"""
    )),
]

_PII_LOG_RE = re.compile(
    r"""(?i)(?:Log\.[divew]|System\.out\.print|println|NSLog|console\.log|logger\.(?:info|debug|warn|error))\s*\([^;\n]{0,160}(?:password|passwd|token|jwt|bearer|otp|pin\b|nik\b|ktp|credit_?card|cvv|authorization|secret)""",
)

_INSECURE_STORAGE_RE = re.compile(
    r"""(?i)(?:getSharedPreferences|SharedPreferences|UserDefaults\.standard)[^\n]{0,120}(?:token|password|secret|pin\b|jwt|session|auth)""",
)

_STAGING_URL_RE = re.compile(
    r"""https?://[A-Za-z0-9._\-]*(?:staging|stg|dev|uat|sandbox|qa|test|localhost|127\.0\.0\.1|10\.0\.2\.2|192\.168\.)[A-Za-z0-9._\-:/?=&%]*""",
    re.IGNORECASE,
)

_URL_RE = re.compile(r"""https?://[A-Za-z0-9._\-]+(?::\d+)?(?:/[A-Za-z0-9._\-/]+)?""")

_PERM_PRD_MAP = {
    "CAMERA": ("kamera", "camera", "scan", "qr", "foto", "kyc", "selfie", "barcode"),
    "ACCESS_FINE_LOCATION": ("lokasi", "location", "gps", "peta", "map", "store", "toko", "alamat", "geofenc"),
    "ACCESS_COARSE_LOCATION": ("lokasi", "location", "gps", "peta", "map", "store", "toko", "alamat"),
    "READ_CONTACTS": ("kontak", "contact", "phonebook", "teman"),
    "RECORD_AUDIO": ("suara", "audio", "mikrofon", "mic", "voice", "rekam", "call"),
    "READ_SMS": ("sms", "otp otomatis", "auto-read otp"),
    "READ_EXTERNAL_STORAGE": ("galeri", "gallery", "upload", "dokumen", "file", "foto", "storage"),
    "READ_CALL_LOG": ("riwayat panggilan", "call log", "telepon"),
}


def _mask_secret(val: str) -> str:
    s = (val or "").strip()
    if len(s) <= 8:
        return "***"
    return s[:4] + "…" + s[-4:]


def _scan_source_workspace(workspace_path: str, max_files: int = 250) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "scanned": False,
        "workspace_path": workspace_path,
        "files_scanned": 0,
        "secrets": [],
        "pii_logs": [],
        "insecure_storage": [],
        "staging_urls": [],
        "endpoints": [],
        "has_biometric_code": False,
        "has_flag_secure": False,
        "has_encrypted_storage": False,
        "has_ssl_pinning_code": False,
        "sensitive_screens_without_flag_secure": [],
        "git_history_leaks": [],
    }
    if not workspace_path or not os.path.isdir(workspace_path):
        return out

    out["scanned"] = True
    seen_endpoints = set()
    seen_staging = set()

    for root, dirs, files in os.walk(workspace_path):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith(".")]
        for fname in files:
            if out["files_scanned"] >= max_files:
                break
            _, ext = os.path.splitext(fname)
            if ext.lower() not in _SOURCE_EXTS and not fname.startswith(".env"):
                continue
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, workspace_path).replace("\\", "/")
            # Avoid scanning ToolKitDev's own signature/test fixtures when scanning self
            if any(skip in rel for skip in ("sdk_signatures.json", "test_suite.py", "cross_source_auditor.py", "compliance_engine.py", "ipa_analyzer.py", "apk_analyzer.py", "apk_patcher.py", "fix_pack_generator.py")):
                continue
            try:
                if os.path.getsize(fpath) > 400_000:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fp:
                    text = fp.read()
            except Exception:
                continue

            out["files_scanned"] += 1
            low = text.lower()

            if "biometricprompt" in low or "lacontext" in low or "biometricmanager" in low:
                out["has_biometric_code"] = True
            if "flag_secure" in low:
                out["has_flag_secure"] = True
            if "encryptedsharedpreferences" in low or "secitemadd" in low or "keystore" in low:
                out["has_encrypted_storage"] = True
            if "certificatepinner" in low or "servertrustmanager" in low or "pin-set" in low:
                out["has_ssl_pinning_code"] = True

            # Sensitive UI screen missing FLAG_SECURE check
            if ext.lower() in (".kt", ".java") and any(k in fname.lower() for k in ("pin", "otp", "payment", "pay", "transfer", "kyc", "login", "checkout")):
                if ("activity" in low or "fragment" in low) and "flag_secure" not in low:
                    out["sensitive_screens_without_flag_secure"].append(rel)

            lines = text.splitlines()
            for lineno, ln in enumerate(lines, start=1):
                if len(ln) > 500:
                    continue
                for label, pat in _SECRET_PATTERNS:
                    m = pat.search(ln)
                    if m:
                        tok = m.group(1) if m.lastindex else m.group(0)
                        if any(ph in tok.lower() for ph in ("example", "placeholder", "your_", "xxxx", "dummy", "changeme", "sample")):
                            continue
                        if len(out["secrets"]) < 20:
                            out["secrets"].append({
                                "type": label,
                                "file": f"{rel}:{lineno}",
                                "masked": _mask_secret(tok),
                            })
                if _PII_LOG_RE.search(ln) and len(out["pii_logs"]) < 15:
                    out["pii_logs"].append({"file": f"{rel}:{lineno}", "snippet": ln.strip()[:120]})
                if _INSECURE_STORAGE_RE.search(ln) and "encrypted" not in ln.lower() and len(out["insecure_storage"]) < 15:
                    out["insecure_storage"].append({"file": f"{rel}:{lineno}", "snippet": ln.strip()[:120]})
                for sm in _STAGING_URL_RE.findall(ln):
                    if sm not in seen_staging and len(out["staging_urls"]) < 20:
                        seen_staging.add(sm)
                        out["staging_urls"].append({"url": sm, "file": f"{rel}:{lineno}"})
                for um in _URL_RE.findall(ln):
                    if not any(ig in um.lower() for ig in ("schemas.android.com", "www.w3.org", "github.com", "apache.org", "googleapis.com/oauth2", "example.com", "fonts.googleapis")):
                        if um not in seen_endpoints and len(out["endpoints"]) < 40:
                            seen_endpoints.add(um)
                            out["endpoints"].append({"url": um, "file": f"{rel}:{lineno}"})
        if out["files_scanned"] >= max_files:
            break

    # Check recent git commit diffs for leaked secrets (fast & bounded)
    if os.path.isdir(os.path.join(workspace_path, ".git")):
        try:
            proc = subprocess.run(
                ["git", "-C", workspace_path, "log", "-n", "12", "-p", "--no-color", "--", "*.kt", "*.java", "*.swift", "*.env", "*.properties", "*.json", "*.xml", "*.plist"],
                capture_output=True, text=True, timeout=6,
            )
            if proc.returncode == 0 and proc.stdout:
                cur_commit = ""
                for ln in proc.stdout.splitlines()[:4000]:
                    if ln.startswith("commit "):
                        cur_commit = ln.split()[1][:8]
                    elif ln.startswith("+") and not ln.startswith("+++"):
                        for label, pat in _SECRET_PATTERNS[:4]:
                            m = pat.search(ln)
                            if m and len(out["git_history_leaks"]) < 10:
                                tok = m.group(0)
                                if not any(ph in tok.lower() for ph in ("example", "xxxx", "dummy", "sample")):
                                    out["git_history_leaks"].append({
                                        "commit": cur_commit,
                                        "type": label,
                                        "masked": _mask_secret(tok),
                                    })
        except Exception:
            pass

    return out


def _parse_spec_document(spec_text: str) -> Dict[str, Any]:
    raw = (spec_text or "").strip()
    low = raw.lower()
    spec_urls = set(_URL_RE.findall(raw))
    spec_domains = set()
    spec_paths = set()

    for u in spec_urls:
        try:
            pu = urlparse(u)
            if pu.hostname:
                spec_domains.add(pu.hostname.lower())
            if pu.path and pu.path != "/":
                spec_paths.add(pu.path.rstrip("/").lower())
        except Exception:
            pass

    # Extract OpenAPI JSON paths/servers if JSON
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
            for srv in (obj.get("servers") or []):
                u = str(srv.get("url") or "")
                pu = urlparse(u)
                if pu.hostname:
                    spec_domains.add(pu.hostname.lower())
            for pth in (obj.get("paths") or {}).keys():
                spec_paths.add(str(pth).rstrip("/").lower())
        except Exception:
            pass
    else:
        # Extract /api/... or /v1/... path patterns from YAML/Markdown PRD
        for pm in re.findall(r"""(?:/api|/v[0-9]+)[A-Za-z0-9._\-/{}]+""", raw):
            spec_paths.add(pm.rstrip("/").lower())

    return {
        "present": len(raw) >= 15,
        "char_count": len(raw),
        "raw_lower": low,
        "domains": sorted(spec_domains),
        "paths": sorted(spec_paths),
        "requires_https": any(k in low for k in ("https", "tls", "ssl", "no cleartext", "ats", "enkripsi lalu lintas")),
        "requires_biometric": any(k in low for k in ("biometrik", "biometric", "fingerprint", "face id", "faceid", "wajib pin")),
        "requires_anti_tamper": any(k in low for k in ("anti-root", "anti root", "anti-jailbreak", "anti-frida", "anti-tamper", "sealing", "deteksi root", "deteksi jailbreak")),
        "requires_no_debug": any(k in low for k in ("production", "produksi", "non-debuggable", "no debug", "debuggable", "get-task-allow")),
        "requires_no_staging": any(k in low for k in ("staging", "non-prod", "production only", "tidak boleh dev", "larang staging", "prod only")),
        "requires_flag_secure": any(k in low for k in ("flag_secure", "anti-screenshot", "anti screenshot", "larang screenshot", "layar sensitif")),
        "requires_encrypted_storage": any(k in low for k in ("encryptedsharedpreferences", "keychain", "enkripsi lokal", "penyimpanan terenkripsi", "encrypted storage")),
        "requires_privacy_minimal": any(k in low for k in ("uu pdp", "gdpr", "privasi", "privacy", "minimasi izin", "minimal permission")),
    }


def _inspect_binary(binary_path: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "scanned": False,
        "platform": "",
        "file_name": "",
        "app_name": "",
        "identifier": "",
        "endpoints": [],
        "secrets": [],
        "dangerous_permissions": [],
        "debuggable": False,
        "cleartext": False,
        "allow_backup": False,
        "file_sharing": False,
        "anti_tamper_ok": False,
        "app_sealing_ok": False,
        "biometric_ok": False,
        "expired_certs": [],
        "raw_findings_count": 0,
    }
    if not binary_path or not os.path.isfile(binary_path):
        return out

    out["scanned"] = True
    out["file_name"] = os.path.basename(binary_path)
    low = binary_path.lower()

    if low.endswith((".ipa", ".zip")):
        res = IpaAnalyzer(binary_path).analyze()
        meta = res.get("metadata") or {}
        diag = res.get("bundle_diagnostics") or {}
        out["platform"] = "ios"
        out["app_name"] = meta.get("app_name") or out["file_name"]
        out["identifier"] = meta.get("bundle_id") or ""
        out["endpoints"] = list(dict.fromkeys((res.get("endpoints") or []) + (diag.get("staging_endpoints") or [])))
        out["secrets"] = res.get("secrets") or []
        out["dangerous_permissions"] = [p.get("permission", "") for p in (res.get("privacy_permissions") or [])]
        out["debuggable"] = bool((res.get("entitlements") or {}).get("get-task-allow", False))
        out["cleartext"] = bool((res.get("app_transport_security") or {}).get("allows_arbitrary_loads", False))
        out["file_sharing"] = bool(diag.get("file_sharing_enabled", False))
        out["anti_tamper_ok"] = len(diag.get("jailbreak_checks_detected") or []) > 0
        out["expired_certs"] = [c for c in (diag.get("bundled_certificates") or []) if c.get("is_expired")]
        out["raw_findings_count"] = len(res.get("findings") or [])
    else:
        res = ApkAnalyzer(binary_path).analyze()
        meta = res.get("metadata") or {}
        manifest = res.get("manifest_security") or {}
        ep_audit = res.get("endpoint_audit") or {}
        bio_audit = res.get("biometric_audit") or {}
        out["platform"] = "android"
        out["app_name"] = meta.get("app_name") or out["file_name"]
        out["identifier"] = meta.get("package_name") or ""
        ep_list = []
        for item in (ep_audit.get("endpoints") or ep_audit.get("urls") or []):
            if isinstance(item, dict) and item.get("url"):
                ep_list.append(str(item["url"]))
            elif isinstance(item, str):
                ep_list.append(item)
        out["endpoints"] = list(dict.fromkeys(ep_list))
        out["secrets"] = res.get("secrets_found") or []
        perms = res.get("permissions") or {}
        out["dangerous_permissions"] = [
            (p.get("name") if isinstance(p, dict) else str(p))
            for p in (perms.get("dangerous") or [])
        ]
        out["debuggable"] = bool(manifest.get("debuggable", False))
        out["cleartext"] = bool(manifest.get("uses_cleartext_traffic", False))
        out["allow_backup"] = bool(manifest.get("allow_backup", False))
        out["biometric_ok"] = bool(bio_audit.get("has_biometric") or bio_audit.get("biometric_detected"))
        out["anti_tamper_ok"] = bool((res.get("anti_tamper_audit") or {}).get("overall_protected"))
        out["raw_findings_count"] = len(res.get("findings") or [])

        if zipfile.is_zipfile(binary_path):
            try:
                with zipfile.ZipFile(binary_path, "r") as zf:
                    names = set(zf.namelist())
                    if "assets/tkd_guard_config.json" in names:
                        out["anti_tamper_ok"] = True
                    if "assets/tkd_seal.dat" in names:
                        out["app_sealing_ok"] = True
            except Exception:
                pass

    return out


def run_cross_source_audit(
    binary_path: str = "",
    workspace_path: str = "",
    spec_text: str = "",
    mcp_status: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute multi-source audit correlating Binary + Source/Git + PRD/ADR/OpenAPI."""
    bin_info = _inspect_binary(binary_path) if binary_path else _inspect_binary("")
    src_info = _scan_source_workspace(workspace_path) if workspace_path else _scan_source_workspace("")
    spec_info = _parse_spec_document(spec_text)

    issues: List[Dict[str, Any]] = []

    def add_issue(category: str, severity: str, sources: List[str], title: str, plain: str, evidence: str, suggestion: str):
        issues.append({
            "id": f"XSRC-{len(issues) + 1:02d}",
            "category": category,
            "severity": severity,
            "sources_compared": sources,
            "title": title,
            "plain_explanation": plain,
            "evidence": evidence,
            "suggestion": suggestion,
        })

    # ---------- 1. DATA LEAK & SECRET DRIFT ----------
    if bin_info["secrets"]:
        add_issue(
            "data_leak",
            "CRITICAL",
            ["Target Binary", "PRD / Security Policy"],
            f"Kebocoran {len(bin_info['secrets'])} Secret / API Key Tertanam di {bin_info['file_name']}",
            "Kunci API atau kredensial yang tertanam di dalam file APK/IPA bisa langsung diambil penyerang dan dipakai untuk mengakses backend kamu.",
            f"Terdeteksi {len(bin_info['secrets'])} secret/token pada biner {bin_info['file_name']}.",
            "Pindahkan seluruh secret ke backend proxy / remote config aman, lalu rotasi (ganti) semua kunci yang sudah sempat masuk build.",
        )

    if src_info["secrets"]:
        sample_files = ", ".join(s["file"] for s in src_info["secrets"][:3])
        add_issue(
            "data_leak",
            "CRITICAL",
            ["Source Repo (GitHub / Lokal)", "Security Baseline"],
            f"Ditemukan {len(src_info['secrets'])} Indikasi Secret / Kunci di Source Code",
            "Kredensial yang ditulis langsung di kode sumber akan ikut tersebar ke semua developer dan berisiko bocor ke repositori publik.",
            f"Lokasi: {sample_files}",
            "Gunakan environment variable / Secret Manager / local.properties (yang masuk .gitignore) dan segera rotasi kunci tersebut.",
        )

    if src_info["git_history_leaks"]:
        commits = ", ".join(f"#{g['commit']} ({g['type']})" for g in src_info["git_history_leaks"][:3])
        add_issue(
            "data_leak",
            "CRITICAL",
            ["Git Commit History", "Security Baseline"],
            f"Jejak Kebocoran Kunci di Riwayat Commit Git ({len(src_info['git_history_leaks'])} temuan)",
            "Meskipun file sudah dihapus di commit terbaru, siapa pun yang punya akses repo tetap bisa mengambil kunci lama dari `git log`.",
            f"Commit terdeteksi: {commits}",
            "Segera revoke/rotasi kredensial yang pernah ter-commit dan bersihkan history dengan `git filter-repo` / BFG Repo-Cleaner.",
        )

    if src_info["pii_logs"]:
        sample_logs = ", ".join(p["file"] for p in src_info["pii_logs"][:3])
        add_issue(
            "data_leak",
            "HIGH",
            ["Source Code", "UU PDP / Privacy Spec"],
            f"Potensi Kebocoran Data Sensitif / PII ke Log ({len(src_info['pii_logs'])} titik)",
            "Mencetak password, token, OTP, atau NIK ke logcat/console membuat data pribadi pelanggan bisa dibaca aplikasi lain atau bocor lewat crash log.",
            f"Contoh lokasi: {sample_logs}",
            "Hapus logging variabel sensitif, aktifkan ProGuard/R8 strip `Log.d/v`, atau terapkan masking (`****`) sebelum mencatat log.",
        )

    # Staging URLs across binary + source
    bin_staging = [u for u in bin_info["endpoints"] if _STAGING_URL_RE.search(u)]
    all_staging = list(dict.fromkeys(bin_staging + [s["url"] for s in src_info["staging_urls"]]))
    if all_staging:
        sources = []
        if bin_staging:
            sources.append(f"Binary ({bin_info['file_name']})")
        if src_info["staging_urls"]:
            sources.append("Source Code")
        if spec_info["present"]:
            sources.append("PRD / Release Spec")
        add_issue(
            "data_leak",
            "HIGH" if spec_info["requires_no_staging"] else "MEDIUM",
            sources or ["Binary / Source"],
            f"URL Staging / Development Terbawa ({len(all_staging)} endpoint)",
            "Endpoint staging/UAT yang tertinggal di build rilis bisa menjadi pintu masuk termudah bagi hacker karena server testing biasanya keamanannya lebih longgar.",
            "Contoh: " + ", ".join(all_staging[:3]),
            "Pisahkan URL via BuildConfig / Xcode `.xcconfig` per environment agar build release hanya memuat domain produksi.",
        )

    # ---------- 2. SHADOW API & OPENAPI / PRD SPEC DRIFT ----------
    all_observed_eps = list(dict.fromkeys(bin_info["endpoints"] + [e["url"] for e in src_info["endpoints"]]))
    if spec_info["present"] and spec_info["domains"] and all_observed_eps:
        undocumented = []
        for ep in all_observed_eps:
            try:
                host = (urlparse(ep).hostname or "").lower()
            except Exception:
                host = ""
            if host and not any(host == sd or host.endswith("." + sd) for sd in spec_info["domains"]):
                undocumented.append(ep)
        if undocumented:
            add_issue(
                "shadow_api",
                "HIGH",
                ["PRD / OpenAPI Spec", f"Binary / Code ({bin_info['file_name'] or 'Workspace'})"],
                f"Shadow API: {len(undocumented)} Endpoint Tidak Terdaftar di Spek PRD/OpenAPI",
                "Aplikasi menghubungi server/domain luar yang tidak tercantum di dokumen spesifikasi API — bisa jadi endpoint liar, SDK pihak ketiga tak tercatat, atau kebocoran data ke pihak ketiga.",
                "Endpoint tidak tercatat: " + ", ".join(undocumented[:4]),
                "Verifikasi apakah domain tersebut sah; jika sah daftarkan ke dokumen OpenAPI/ADR, jika tidak segera hapus atau blokir di network config.",
            )

    plaintext_eps = [ep for ep in all_observed_eps if ep.lower().startswith("http://") and "127.0.0.1" not in ep and "localhost" not in ep]
    if plaintext_eps or (bin_info["scanned"] and bin_info["cleartext"]):
        add_issue(
            "shadow_api",
            "CRITICAL" if (spec_info["requires_https"] or bin_info["cleartext"]) else "HIGH",
            ["PRD / Security Spec", bin_info["file_name"] or "Source Code"],
            "Ketidaksesuaian Protokol: Koneksi HTTP Tanpa Enkripsi (Cleartext)",
            "Spek keamanan mewajibkan HTTPS/TLS, tetapi biner atau kode masih mengizinkan lalu lintas HTTP polos yang rentan disadap di Wi-Fi publik.",
            (f"Flag cleartext/ATS aktif di {bin_info['file_name']}" if bin_info["cleartext"] else "") +
            (f" • Endpoint HTTP: {', '.join(plaintext_eps[:3])}" if plaintext_eps else ""),
            "Ubah seluruh endpoint ke HTTPS, set `cleartextTrafficPermitted=false` (Android) / `NSAllowsArbitraryLoads=false` (iOS).",
        )

    # ---------- 3. BUSINESS LOGIC & PRD REQUIREMENT MISMATCH ----------
    if spec_info["present"] and bin_info["scanned"]:
        if spec_info["requires_no_debug"] and bin_info["debuggable"]:
            add_issue(
                "logic_mismatch",
                "CRITICAL",
                ["PRD / Release Criteria", bin_info["file_name"]],
                "Mismatch PRD: Build Masih Mode Debug (Belum Siap Produksi)",
                "Dokumen PRD mewajibkan rilis produksi tanpa mode debug, tetapi biner yang dicek masih mengaktifkan debugger (`debuggable` / `get-task-allow`).",
                f"Terdeteksi debuggable=true pada {bin_info['file_name']}.",
                "Matikan debuggable di build release (Android Auto-Patch atau Xcode Release Distribution Profile).",
            )

        if spec_info["requires_anti_tamper"] and not bin_info["anti_tamper_ok"]:
            add_issue(
                "logic_mismatch",
                "CRITICAL",
                ["PRD / ADR Security", bin_info["file_name"]],
                "Mismatch PRD/ADR: Proteksi Anti-Root / Anti-Jailbreak / Anti-Frida Belum Terpasang",
                "Dokumen PRD/ADR mewajibkan pertahanan runtime terhadap HP root/jailbreak & Frida, tetapi biner target belum memiliki proteksi tersebut.",
                f"Hasil teardown {bin_info['file_name']}: RuntimeGuard / anti-tamper = BELUM AKTIF.",
                "Bungkus APK dengan RuntimeGuard + App Sealing di tab Guard Policy, atau pasang Native iOS Guard SDK untuk iOS.",
            )

        if spec_info["requires_biometric"] and not (bin_info["biometric_ok"] or src_info["has_biometric_code"]):
            add_issue(
                "logic_mismatch",
                "HIGH",
                ["PRD Business Logic", bin_info["file_name"]],
                "Potensi Logic Drift: Aturan Biometrik / PIN di PRD Belum Terdeteksi di Implementasi",
                "PRD mencantumkan kewajiban verifikasi biometrik/PIN untuk transaksi sensitif, namun belum ditemukan pemanggilan BiometricPrompt / LAContext pada target yang dipindai.",
                f"PRD meminta biometrik, tetapi deteksi biometrik pada {bin_info['file_name']} = tidak terdeteksi.",
                "Pastikan flow transaksi bernilai tinggi memvalidasi biometrik (BiometricPrompt/LAContext) dan verifikasi ulang token otorisasi di backend.",
            )

        # Permission vs PRD cross-check (UU PDP minimization)
        if bin_info["dangerous_permissions"]:
            unjustified = []
            for p in bin_info["dangerous_permissions"]:
                short = p.split(".")[-1].upper()
                for key, keywords in _PERM_PRD_MAP.items():
                    if key in short:
                        if not any(kw in spec_info["raw_lower"] for kw in keywords):
                            unjustified.append(short)
                        break
            unjustified = sorted(set(unjustified))
            if unjustified:
                add_issue(
                    "logic_mismatch",
                    "MEDIUM",
                    ["PRD / UU PDP", bin_info["file_name"]],
                    f"Izin Sensitif Tidak Dijelaskan di PRD ({len(unjustified)} izin)",
                    "Aplikasi meminta akses data sensitif HP pengguna yang tidak disebut kebutuhannya di PRD — berisiko ditolak Play Store / App Store dan melanggar prinsip minimasi data UU PDP.",
                    "Izin tanpa justifikasi di PRD: " + ", ".join(unjustified),
                    "Hapus izin yang tidak dipakai di Manifest/Info.plist, atau dokumentasikan alasan fitur & persetujuan user di PRD.",
                )

    # ---------- 4. ARCHITECTURE & UI SECURITY DRIFT (ADR / FIGMA ↔ CODE) ----------
    if src_info["insecure_storage"]:
        add_issue(
            "architecture_drift",
            "HIGH",
            ["ADR / Security Standard", "Source Code"],
            f"Pelanggaran ADR: Penyimpanan Token/Secret di Storage Polos ({len(src_info['insecure_storage'])} titik)",
            "Menyimpan token/password di SharedPreferences atau UserDefaults biasa membuat data bisa dibaca dalam bentuk teks polos di perangkat yang di-root/backup.",
            "Contoh: " + ", ".join(x["file"] for x in src_info["insecure_storage"][:3]),
            "Ganti ke `EncryptedSharedPreferences` / Android Keystore (Android) atau `Keychain Services` (iOS).",
        )

    if src_info["sensitive_screens_without_flag_secure"]:
        add_issue(
            "architecture_drift",
            "MEDIUM",
            ["Figma UI Privacy Flow", "Source Code"],
            f"Layar Sensitif Belum Dilindungi Anti-Screenshot FLAG_SECURE ({len(src_info['sensitive_screens_without_flag_secure'])} layar)",
            "Layar sensitif (PIN, OTP, Pembayaran, KYC) tanpa FLAG_SECURE dapat di-screenshot atau terekam otomatis di thumbnail Recent Apps.",
            "File layar: " + ", ".join(src_info["sensitive_screens_without_flag_secure"][:4]),
            "Tambahkan `window.setFlags(FLAG_SECURE, FLAG_SECURE)` pada Activity/Fragment sensitif tersebut.",
        )

    if bin_info["scanned"] and (bin_info["allow_backup"] or bin_info["file_sharing"]):
        add_issue(
            "architecture_drift",
            "MEDIUM",
            ["ADR / UU PDP", bin_info["file_name"]],
            "Kebocoran Data Lokal: Backup ADB / File Sharing Masih Terbuka",
            "Data internal aplikasi berpotensi disalin keluar perangkat tanpa enkripsi lewat ADB backup atau iTunes/Files sharing.",
            f"{'android:allowBackup=true' if bin_info['allow_backup'] else 'UIFileSharingEnabled=true'} pada {bin_info['file_name']}.",
            "Set `android:allowBackup=\"false\"` (Android) atau `UIFileSharingEnabled = false` (iOS).",
        )

    # Summary & plain-Indonesian conclusion
    sev_counts = {
        "CRITICAL": sum(1 for i in issues if i["severity"] == "CRITICAL"),
        "HIGH": sum(1 for i in issues if i["severity"] == "HIGH"),
        "MEDIUM": sum(1 for i in issues if i["severity"] == "MEDIUM"),
        "LOW": sum(1 for i in issues if i["severity"] == "LOW"),
    }
    cat_counts = {
        "data_leak": sum(1 for i in issues if i["category"] == "data_leak"),
        "shadow_api": sum(1 for i in issues if i["category"] == "shadow_api"),
        "logic_mismatch": sum(1 for i in issues if i["category"] == "logic_mismatch"),
        "architecture_drift": sum(1 for i in issues if i["category"] == "architecture_drift"),
    }

    active_sources = []
    if bin_info["scanned"]:
        active_sources.append(f"Biner {bin_info['platform'].upper()} ({bin_info['file_name']})")
    if src_info["scanned"]:
        active_sources.append(f"Source Code ({src_info['files_scanned']} file)")
    if spec_info["present"]:
        active_sources.append("Dokumen PRD / ADR / OpenAPI")
    if mcp_status:
        conn_cnt = int(mcp_status.get("connected_count") or 0)
        if conn_cnt:
            active_sources.append(f"{conn_cnt} MCP Connectors")

    if not issues:
        summary_text = (
            f"Seluruh pemeriksaan silang lintas {', '.join(active_sources) or 'sumber aktif'} bersih — "
            "tidak ditemukan kebocoran data, shadow API, maupun ketidaksesuaian logic PRD/ADR."
        )
    else:
        summary_text = (
            f"Ditemukan {len(issues)} temuan lintas sumber ({sev_counts['CRITICAL']} Critical, {sev_counts['HIGH']} High, {sev_counts['MEDIUM']} Medium): "
            f"{cat_counts['data_leak']} Data Leak, {cat_counts['shadow_api']} Shadow API/Protokol, "
            f"{cat_counts['logic_mismatch']} Logic Mismatch PRD, dan {cat_counts['architecture_drift']} Drift Arsitektur/UI."
        )

    return {
        "success": True,
        "sources_used": active_sources,
        "summary_text": summary_text,
        "total_issues": len(issues),
        "severity_counts": sev_counts,
        "category_counts": cat_counts,
        "issues": issues,
        "diagnostics": {
            "binary": {
                "scanned": bin_info["scanned"],
                "file_name": bin_info["file_name"],
                "platform": bin_info["platform"],
                "endpoints_count": len(bin_info["endpoints"]),
                "anti_tamper_ok": bin_info["anti_tamper_ok"],
                "app_sealing_ok": bin_info["app_sealing_ok"],
            },
            "workspace": {
                "scanned": src_info["scanned"],
                "files_scanned": src_info["files_scanned"],
                "git_history_leaks": len(src_info["git_history_leaks"]),
            },
            "spec": {
                "present": spec_info["present"],
                "domains_count": len(spec_info["domains"]),
                "paths_count": len(spec_info["paths"]),
            },
        },
    }
