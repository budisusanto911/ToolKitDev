#!/usr/bin/env python3
"""
ToolKitDev - Main Application Server & API Gateway
Serves the Codexer.ai-styled frontend and handles:
- /api/correlations: Force-Directed Graph nodes and links
- /api/dashboard: Organization metrics and scoring
- /api/scan-sample-apk: Instant demo APK teardown
- /api/scan-apk: Multipart file upload APK analyzer
- /api/mcp: Multi-MCP connector status
- /api/history: Historical feature lineage search
- /api/chat: Context-grounded Q&A assistant
"""

import os
import io
import sys
import json
import zipfile
from email.parser import BytesParser
from email.policy import default as email_default_policy
import tempfile
import datetime
import time
import random
import re
from http.server import HTTPServer, ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List, Optional

# Import engine modules
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine.apk_analyzer import ApkAnalyzer
from engine.correlation_graph import CorrelationGraphEngine
from engine.mcp_hub import McpHub
from engine.context_qa import ContextQaEngine
from engine.auth_manager import AuthManager
from engine.pdf_reporter import ExecutivePdfReporter
from engine.apk_comparator import ApkComparator
from engine.sca_scanner import ScaScanner
from engine.fix_pack_generator import FixPackGenerator
from engine.ipa_analyzer import IpaAnalyzer
from engine.ios_sdk_generator import build_ios_sdk_bundle
from engine.compliance_engine import evaluate_compliance
from engine.cross_source_auditor import run_cross_source_audit
from engine.frida_runner import FridaRunner
from engine.web_scanner import WebSecurityScanner
from engine.threat_modeling import ThreatModelingEngine
from engine.webhook_notifier import format_notification
from engine.apk_patcher import (
    ApkPatcher,
    FIX_CATALOG,
    DEFAULT_GUARD_CONFIG,
    GUARD_FLAG_BITS,
    build_guard_config_payload,
    convert_aab_to_universal_apk,
)
from engine import emulator_lab

PORT = int(os.environ.get("PORT", 8080))
PUBLIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")
UPLOADS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "uploads")
SAMPLES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
BUILD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "build")
GUARD_CONFIG_PATH = os.path.join(BUILD_DIR, "guard_config.json")
PERF_TELEMETRY_PATH = os.path.join(BUILD_DIR, "perf_telemetry.json")

os.makedirs(UPLOADS_DIR, exist_ok=True)
os.makedirs(BUILD_DIR, exist_ok=True)


def load_guard_config() -> dict:
    if os.path.isfile(GUARD_CONFIG_PATH):
        try:
            with open(GUARD_CONFIG_PATH, "r", encoding="utf-8") as fp:
                raw = json.load(fp)
            if isinstance(raw, dict):
                merged = dict(DEFAULT_GUARD_CONFIG)
                merged.update(raw)
                if isinstance(raw.get("toggles"), dict):
                    t = dict(DEFAULT_GUARD_CONFIG["toggles"])
                    t.update(raw["toggles"])
                    merged["toggles"] = t
                if isinstance(raw.get("whitelist_allow_toggles"), dict):
                    wt = dict(DEFAULT_GUARD_CONFIG["whitelist_allow_toggles"])
                    wt.update(raw["whitelist_allow_toggles"])
                    merged["whitelist_allow_toggles"] = wt
                if isinstance(raw.get("whitelist_device_rules"), dict):
                    merged["whitelist_device_rules"] = raw["whitelist_device_rules"]
                else:
                    merged["whitelist_device_rules"] = {}
                return merged
        except Exception:
            pass
    return json.loads(json.dumps(DEFAULT_GUARD_CONFIG))


def _normalize_device_rules(raw_rules: Any) -> dict:
    out = {}
    if not isinstance(raw_rules, dict):
        return out
    for k, v in raw_rules.items():
        h = str(k or "").strip().lower()
        if not h or not isinstance(v, dict):
            continue
        scope = str(v.get("scope") or "all").strip().lower()
        if scope not in ("all", "global", "custom"):
            scope = "all"
        mode_ov = str(v.get("mode") or "").strip().lower()
        if mode_ov not in ("", "enforce", "warn", "monitor"):
            mode_ov = ""
        toggles_clean = {}
        raw_t = v.get("allow_toggles")
        if isinstance(raw_t, dict):
            for tk, tv in raw_t.items():
                if tk in GUARD_FLAG_BITS:
                    toggles_clean[tk] = bool(tv)
        out[h] = {
            "enabled": bool(v.get("enabled", True)),
            "scope": scope,
            "allow_toggles": toggles_clean,
            "mode": mode_ov,
            "label": str(v.get("label") or "").strip()[:120],
            "device_model": str(v.get("device_model") or "").strip()[:120],
            "updated_at": str(v.get("updated_at") or "").strip(),
        }
    return out


def _compute_device_allow_mask(cfg: dict, payload: dict, dev_hash: str) -> tuple:
    """Return (allow_mask, effective_mode, rule_dict_or_none) for a whitelisted device."""
    rules = cfg.get("whitelist_device_rules") if isinstance(cfg, dict) else {}
    rule = rules.get(dev_hash) if (isinstance(rules, dict) and dev_hash) else None
    effective_mode = payload["mode"]
    if isinstance(rule, dict):
        if rule.get("mode") in ("enforce", "warn", "monitor"):
            effective_mode = rule["mode"]
        scope = rule.get("scope") or "global"
        if scope == "all":
            all_mask = 0
            for bit in GUARD_FLAG_BITS.values():
                all_mask |= bit
            return all_mask, effective_mode, rule
        if scope == "custom" and isinstance(rule.get("allow_toggles"), dict):
            custom_mask = 0
            for k, bit in GUARD_FLAG_BITS.items():
                if rule["allow_toggles"].get(k, False):
                    custom_mask |= bit
            return custom_mask, effective_mode, rule
    return payload["whitelist_allow_mask"], effective_mode, rule


def save_guard_config(cfg: dict) -> dict:
    normalized = build_guard_config_payload(cfg)
    merged = load_guard_config()
    merged.update(cfg if isinstance(cfg, dict) else {})
    merged["policy_mask"] = normalized["policy_mask"]
    merged["whitelist_allow_mask"] = normalized["whitelist_allow_mask"]
    merged["toggles"] = normalized["toggles"]
    merged["mode"] = normalized["mode"]
    merged["deployment_mode"] = normalized["deployment_mode"]
    merged["scan_cooldown_ms"] = normalized["scan_cooldown_ms"]
    merged["perf_monitor_enabled"] = normalized["perf_monitor_enabled"]
    merged["app_sealing"] = normalized["app_sealing"]
    merged["whitelist_device_hashes"] = normalized["whitelist_device_hashes"]
    merged["whitelist_user_ids"] = normalized["whitelist_user_ids"]
    merged["whitelist_device_rules"] = _normalize_device_rules(merged.get("whitelist_device_rules"))
    if isinstance(cfg, dict) and "remote_policy_url" in cfg:
        merged["remote_policy_url"] = str(cfg.get("remote_policy_url") or "").strip()
    else:
        merged["remote_policy_url"] = str(merged.get("remote_policy_url") or "").strip()
    merged["telemetry_url"] = normalized["telemetry_url"]
    with open(GUARD_CONFIG_PATH, "w", encoding="utf-8") as fp:
        json.dump(merged, fp, indent=2)
    return merged


def _enrich_perf_summary(summary: dict) -> dict:
    cfg = load_guard_config()
    wl_devs = {str(x).strip().lower() for x in (cfg.get("whitelist_device_hashes") or []) if str(x).strip()}
    wl_users = {str(x).strip() for x in (cfg.get("whitelist_user_ids") or []) if str(x).strip()}
    rules = cfg.get("whitelist_device_rules") if isinstance(cfg.get("whitelist_device_rules"), dict) else {}
    for rec in summary.get("records") or []:
        dh = str(rec.get("device_hash") or "").strip().lower()
        uid = str(rec.get("user_id") or "").strip()
        rec["whitelisted"] = bool((dh and dh in wl_devs) or (uid and uid in wl_users))
        rule = rules.get(dh) if dh else None
        if isinstance(rule, dict):
            rec["whitelist_scope"] = rule.get("scope") or "global"
            rec["whitelist_label"] = rule.get("label") or ""
            rec["whitelist_mode"] = rule.get("mode") or ""
        else:
            rec["whitelist_scope"] = "global" if rec["whitelisted"] else ""
            rec["whitelist_label"] = ""
            rec["whitelist_mode"] = ""
    summary["whitelist_device_hashes"] = sorted(wl_devs)
    summary["whitelist_user_ids"] = sorted(wl_users)
    summary["whitelist_device_rules"] = rules
    return summary


def load_perf_telemetry() -> list:
    if os.path.isfile(PERF_TELEMETRY_PATH):
        try:
            with open(PERF_TELEMETRY_PATH, "r", encoding="utf-8") as fp:
                data = json.load(fp)
            if isinstance(data, list):
                return data
        except Exception:
            pass
    return []


def append_perf_telemetry(entry: dict) -> list:
    records = load_perf_telemetry()
    records.append(entry)
    records = records[-500:]
    with open(PERF_TELEMETRY_PATH, "w", encoding="utf-8") as fp:
        json.dump(records, fp, indent=2)
    return records


def summarize_perf_telemetry(records: list) -> dict:
    cold_starts = sorted([float(r["cold_start_ms"]) for r in records if isinstance(r.get("cold_start_ms"), (int, float)) and r["cold_start_ms"] > 0])
    init_ms = [float(r["guard_init_ms"]) for r in records if isinstance(r.get("guard_init_ms"), (int, float)) and r["guard_init_ms"] >= 0]
    scan_ms = [float(r["guard_scan_ms"]) for r in records if isinstance(r.get("guard_scan_ms"), (int, float)) and r["guard_scan_ms"] >= 0]
    rss_vals = [float(r["rss_mb"]) for r in records if isinstance(r.get("rss_mb"), (int, float)) and r["rss_mb"] > 0]
    jank_vals = [float(r["jank_rate_pct"]) for r in records if isinstance(r.get("jank_rate_pct"), (int, float)) and r["jank_rate_pct"] >= 0]

    def _avg(arr):
        return round(sum(arr) / len(arr), 1) if arr else 0.0

    p95_cold = 0.0
    if cold_starts:
        idx = min(len(cold_starts) - 1, int(len(cold_starts) * 0.95))
        p95_cold = round(cold_starts[idx], 1)

    return {
        "total_samples": len(records),
        "avg_cold_start_ms": _avg(cold_starts),
        "p95_cold_start_ms": p95_cold,
        "avg_guard_init_ms": _avg(init_ms),
        "avg_guard_scan_ms": _avg(scan_ms),
        "avg_rss_mb": _avg(rss_vals),
        "avg_jank_rate_pct": _avg(jank_vals),
        "records": list(reversed(records[-100:])),
    }

# Initialize engines & caches
graph_engine = CorrelationGraphEngine()
mcp_hub = McpHub()
qa_engine = ContextQaEngine()
auth_manager = AuthManager()
frida_runner = FridaRunner()
diff_cache: Dict[str, Any] = {}
sca_cache: Dict[str, Any] = {}


class ToolKitDevHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=PUBLIC_DIR, **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        # API Routes
        if path == "/api/auth/me":
            token = self.headers.get("Authorization", "") or query.get("token", [""])[0]
            sess = auth_manager.get_session(token)
            if sess:
                self._send_json({"authenticated": True, "user": sess["user"], "token": sess["token"]})
            else:
                self._send_json({"authenticated": False}, status=401)
        elif path == "/api/correlations":
            self._send_json(graph_engine.get_correlation_graph())
        elif path == "/api/dashboard":
            self._send_json(graph_engine.get_dashboard_summary())
        elif path == "/api/mcp":
            self._send_json(mcp_hub.get_status())
        elif path == "/api/history":
            q_param = query.get("q", [""])[0]
            self._send_json(qa_engine.search_historical_features(q_param))
        elif path == "/api/scan-target":
            target_type = query.get("type", ["github"])[0]
            target_name = query.get("target", [""])[0]
            res = graph_engine.scan(target_type, target_name)
            self._send_json(res)
        elif path == "/api/repositories":
            self._send_json(graph_engine.get_repositories_list())
        elif path == "/api/vulnerabilities":
            self._send_json(graph_engine.get_vulnerabilities_list())
        elif path == "/api/dependencies":
            self._send_json(graph_engine.get_dependencies_list())
        elif path == "/api/scan-sample-apk":
            base_apk = os.path.join(UPLOADS_DIR, "base.apk")
            sample_apk = base_apk if os.path.exists(base_apk) else os.path.join(SAMPLES_DIR, "sample-debug.apk")
            if os.path.exists(sample_apk):
                analyzer = ApkAnalyzer(sample_apk)
                self._send_json(analyzer.analyze())
            else:
                self._send_json({"error": "Sample APK not found on server"}, status=404)
        elif path == "/api/scan-target-aab":
            target_aab = os.path.join(UPLOADS_DIR, "app (6).aab")
            if os.path.exists(target_aab):
                analyzer = ApkAnalyzer(target_aab)
                self._send_json(analyzer.analyze())
            else:
                self._send_json({"error": "Target AAB file not found in uploads"}, status=404)
        elif path == "/api/web/scan":
            target_url = query.get("url", [""])[0]
            if not target_url:
                self._send_json({"error": "Query parameter 'url' wajib disertakan."}, status=400)
                return
            try:
                scanner = WebSecurityScanner(target_url)
                self._send_json(scanner.scan())
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
        elif path == "/api/apk/decompiled":
            mode = query.get("mode", ["manifest"])[0]
            file_name = os.path.basename(query.get("file", [""])[0])
            target_path = self._resolve_apk_file(file_name)
            if not target_path:
                self._send_json({"error": "APK/AAB binary not found"}, status=404)
                return
            try:
                analyzer = ApkAnalyzer(target_path)
                if mode == "manifest":
                    xml_str = analyzer.get_reconstructed_manifest_xml()
                    self._send_json({"file": os.path.basename(target_path), "mode": "manifest", "content": xml_str})
                elif mode in ("java", "smali"):
                    files_list = analyzer.get_decompiled_sources(mode=mode, limit=80)
                    self._send_json({"file": os.path.basename(target_path), "mode": mode, "files": files_list})
                else:
                    self._send_json({"error": "Invalid mode"}, status=400)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
        elif path == "/api/apk/download":
            dl_type = query.get("type", ["apk"])[0]
            file_name = os.path.basename(query.get("file", [""])[0])
            target_path = self._resolve_apk_file(file_name)
            if not target_path:
                self._send_json({"error": "APK/AAB binary not found"}, status=404)
                return
            try:
                base_stem = os.path.splitext(os.path.basename(target_path))[0]
                if dl_type == "apk":
                    with open(target_path, "rb") as f:
                        raw_bytes = f.read()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/vnd.android.package-archive")
                    self.send_header("Content-Disposition", f'attachment; filename="{os.path.basename(target_path)}"')
                    self.send_header("Content-Length", str(len(raw_bytes)))
                    self.end_headers()
                    self.wfile.write(raw_bytes)
                elif dl_type in ("java", "smali"):
                    analyzer = ApkAnalyzer(target_path)
                    sources = analyzer.get_decompiled_sources(mode=dl_type, limit=120)
                    mem_zip = io.BytesIO()
                    with zipfile.ZipFile(mem_zip, "w", zipfile.ZIP_DEFLATED) as zf:
                        zf.writestr("AndroidManifest.xml", analyzer.get_reconstructed_manifest_xml())
                        prefix = "src/main/java/" if dl_type == "java" else "smali/"
                        for item in sources:
                            zf.writestr(prefix + item["path"], item["code"])
                    zip_bytes = mem_zip.getvalue()
                    out_name = f"{base_stem}-{dl_type}-code.zip"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Disposition", f'attachment; filename="{out_name}"')
                    self.send_header("Content-Length", str(len(zip_bytes)))
                    self.end_headers()
                    self.wfile.write(zip_bytes)
                else:
                    self._send_json({"error": "Unsupported download type"}, status=400)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)
        elif path == "/api/apk/export-pdf":
            file_name = query.get("file", [""])[0]
            auditor = query.get("auditor", ["ToolKitDev Autonomous SecOps"])[0]
            org = query.get("org", ["Enterprise Audit Target"])[0]
            scope = query.get("scope", ["OWASP MASVS, PCI-DSS & OJK Audit"])[0]
            is_inline = query.get("inline", ["0"])[0] in ("1", "true")

            analysis_data = None
            # 1. Check if an analysis json exists directly (e.g. baseline_analysis.json)
            if file_name and file_name.endswith(".json"):
                json_path = os.path.join(PUBLIC_DIR, os.path.basename(file_name))
                if os.path.exists(json_path):
                    try:
                        with open(json_path, "r", encoding="utf-8") as fp:
                            analysis_data = json.load(fp)
                    except Exception as e:
                        sys.stderr.write(f"Error loading analysis json: {e}\n")

            # 2. Or check uploaded/sample apk/aab
            if not analysis_data:
                target_path = self._resolve_apk_file(os.path.basename(file_name) if file_name else "")
                if target_path and os.path.isfile(target_path):
                    try:
                        analyzer = ApkAnalyzer(target_path)
                        analysis_data = analyzer.analyze()
                    except Exception as e:
                        sys.stderr.write(f"Error analyzing apk for pdf: {e}\n")

            # 3. Fallback to baseline_analysis.json
            if not analysis_data:
                baseline_json = os.path.join(PUBLIC_DIR, "baseline_analysis.json")
                if os.path.exists(baseline_json):
                    try:
                        with open(baseline_json, "r", encoding="utf-8") as fp:
                            analysis_data = json.load(fp)
                    except Exception as e:
                        sys.stderr.write(f"Error loading fallback json: {e}\n")

            if not analysis_data:
                self._send_json({"error": "No analysis data available to generate report"}, status=404)
                return

            try:
                reporter = ExecutivePdfReporter(analysis_data, auditor_name=auditor, organization=org, scope=scope)
                pdf_bytes = reporter.generate_pdf()
                target_pkg = analysis_data.get("metadata", {}).get("package_name") or "mobile-app"
                timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
                pdf_filename = f"ToolKitDev-Audit-Report-{target_pkg}-{timestamp}.pdf"

                disp = "inline" if is_inline else "attachment"
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Disposition", f'{disp}; filename="{pdf_filename}"')
                self.send_header("Content-Length", str(len(pdf_bytes)))
                self.end_headers()
                self.wfile.write(pdf_bytes)
            except Exception as e:
                self._send_json({"error": f"Failed to generate PDF: {str(e)}"}, status=500)
        elif path == "/api/apk/diff-list":
            files_list = []
            if os.path.exists(PUBLIC_DIR):
                for f in sorted(os.listdir(PUBLIC_DIR)):
                    if f.endswith(".json") and "analysis" in f:
                        p = os.path.join(PUBLIC_DIR, f)
                        sz = os.path.getsize(p)
                        files_list.append({
                            "name": f"{f} (Pre-analyzed Baseline)",
                            "path": f,
                            "type": "JSON Analysis",
                            "folder": "public",
                            "size_fmt": f"{sz / (1024*1024):.2f} MB"
                        })
            if os.path.exists(UPLOADS_DIR):
                for f in sorted(os.listdir(UPLOADS_DIR)):
                    if f.endswith((".apk", ".aab", ".ipa", ".zip")) and not f.startswith("."):
                        p = os.path.join(UPLOADS_DIR, f)
                        if f.endswith(".zip") and not self._is_ios_archive(p):
                            continue
                        sz = os.path.getsize(p)
                        is_ios = f.endswith(".ipa") or f.endswith(".zip")
                        ftype = "IPA/ZIP (iOS)" if f.endswith(".zip") else ("IPA (iOS)" if f.endswith(".ipa") else ("AAB" if f.endswith(".aab") else "APK"))
                        files_list.append({
                            "name": f,
                            "path": f"uploads/{f}",
                            "type": ftype,
                            "is_ios": is_ios,
                            "folder": "uploads",
                            "size_fmt": f"{sz / (1024*1024):.2f} MB"
                        })
            if os.path.exists(SAMPLES_DIR):
                for f in sorted(os.listdir(SAMPLES_DIR)):
                    if f.endswith((".apk", ".aab", ".ipa", ".zip")):
                        p = os.path.join(SAMPLES_DIR, f)
                        if f.endswith(".zip") and not self._is_ios_archive(p):
                            continue
                        sz = os.path.getsize(p)
                        is_ios = f.endswith(".ipa") or f.endswith(".zip")
                        ftype = "IPA/ZIP (iOS)" if f.endswith(".zip") else ("IPA (iOS)" if f.endswith(".ipa") else ("AAB" if f.endswith(".aab") else "APK"))
                        files_list.append({
                            "name": f,
                            "path": f"samples/{f}",
                            "type": ftype,
                            "is_ios": is_ios,
                            "folder": "samples",
                            "size_fmt": f"{sz / (1024*1024):.2f} MB"
                        })
            self._send_json({"files": files_list})
        elif path == "/api/apk/diff":
            base_file = query.get("base", ["samples/sample-debug.apk"])[0]
            target_file = query.get("target", ["uploads/base.apk"])[0]

            cache_key = f"{base_file}:::_:::{target_file}"
            if cache_key in diff_cache:
                self._send_json(diff_cache[cache_key])
                return

            base_path = self._resolve_diff_target(base_file)
            target_path = self._resolve_diff_target(target_file)

            if not base_path or not target_path:
                self._send_json({"error": f"Base ({base_file}) or Target ({target_file}) not found"}, status=404)
                return

            try:
                comparator = ApkComparator(base_path, target_path)
                result = comparator.compare()
                diff_cache[cache_key] = result
                self._send_json(result)
            except Exception as e:
                self._send_json({"error": f"Comparison failed: {str(e)}"}, status=500)
        elif path == "/api/apk/sca":
            file_name = query.get("file", ["base.apk"])[0]
            resolved = self._resolve_diff_target(file_name)
            if not resolved or not os.path.isfile(resolved):
                resolved = os.path.join(UPLOADS_DIR, "base.apk")

            cache_key = resolved
            if cache_key in sca_cache:
                self._send_json(sca_cache[cache_key])
                return

            try:
                scanner = ScaScanner(resolved)
                res = scanner.scan()
                sca_cache[cache_key] = res
                self._send_json(res)
            except Exception as e:
                self._send_json({"error": f"SCA scan failed: {str(e)}"}, status=500)
        elif path == "/api/apk/fix-pack":
            file_name = query.get("file", [""])[0]
            analysis_data = None
            if file_name and file_name.endswith(".json"):
                json_path = os.path.join(PUBLIC_DIR, os.path.basename(file_name))
                if os.path.exists(json_path):
                    try:
                        with open(json_path, "r", encoding="utf-8") as fp:
                            analysis_data = json.load(fp)
                    except Exception as e:
                        sys.stderr.write(f"Error loading json for fix pack: {e}\n")
            if not analysis_data:
                target_path = self._resolve_apk_file(os.path.basename(file_name) if file_name else "")
                if target_path and os.path.isfile(target_path):
                    try:
                        if target_path.lower().endswith(".ipa") or (target_path.lower().endswith(".zip") and self._is_ios_archive(target_path)):
                            analyzer = IpaAnalyzer(target_path)
                        else:
                            analyzer = ApkAnalyzer(target_path)
                        analysis_data = analyzer.analyze()
                    except Exception as e:
                        sys.stderr.write(f"Error analyzing for fix pack: {e}\n")
            if not analysis_data:
                baseline_json = os.path.join(PUBLIC_DIR, "baseline_analysis.json")
                if os.path.exists(baseline_json):
                    try:
                        with open(baseline_json, "r", encoding="utf-8") as fp:
                            analysis_data = json.load(fp)
                    except Exception:
                        pass
            if not analysis_data:
                self._send_json({"error": "No analysis data available to generate Fix Pack"}, status=404)
                return

            try:
                pkg = analysis_data.get("metadata", {}).get("package_name") or analysis_data.get("metadata", {}).get("bundle_id") or "app"
                app_name = analysis_data.get("metadata", {}).get("app_label") or analysis_data.get("metadata", {}).get("app_name") or pkg
                generator = FixPackGenerator(analysis_data, app_name=app_name)
                zip_data = generator.generate_zip_bytes()
                out_filename = f"ToolKitDev_FixPack_{pkg}.zip"
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{out_filename}"')
                self.send_header("Content-Length", str(len(zip_data)))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(zip_data)
            except Exception as e:
                self._send_json({"error": f"Failed to generate Fix Pack: {str(e)}"}, status=500)
        elif path == "/api/apk/download-patched":
            file_name = os.path.basename(query.get("file", [""])[0])
            if not file_name or not file_name.endswith(".apk"):
                self._send_json({"error": "Invalid patched APK filename"}, status=400)
                return
            patched_path = os.path.join(UPLOADS_DIR, file_name)
            if not os.path.isfile(patched_path):
                self._send_json({"error": f"Patched APK not found: {file_name}"}, status=404)
                return
            try:
                file_size = os.path.getsize(patched_path)
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.android.package-archive")
                self.send_header("Content-Disposition", f'attachment; filename="{file_name}"')
                self.send_header("Content-Length", str(file_size))
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                with open(patched_path, "rb") as fp:
                    while True:
                        chunk = fp.read(65536)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
            except Exception as e:
                self._send_json({"error": f"Failed to download patched APK: {str(e)}"}, status=500)
        elif path == "/api/apk/patch-catalog":
            self._send_json({"catalog": FIX_CATALOG, "guard_flag_bits": GUARD_FLAG_BITS})
        elif path == "/api/guard/config":
            cfg = load_guard_config()
            payload = build_guard_config_payload(cfg)
            self._send_json({
                "config": cfg,
                "effective_payload": payload,
                "flag_bits": GUARD_FLAG_BITS,
            })
        elif path == "/api/guard/remote-policy":
            # App Service endpoint consumed by patched Android apps in Hybrid Mode
            cfg = load_guard_config()
            payload = build_guard_config_payload(cfg)
            dev_hash = (query.get("device_hash", [""])[0] or "").strip().lower()
            if dev_hash:
                emulator_lab.record_observed_device_hash(dev_hash)
            user_id = (query.get("user_id", [""])[0] or "").strip()
            wl_devs = set(payload.get("whitelist_device_hashes") or [])
            wl_users = set(payload.get("whitelist_user_ids") or [])
            is_wl = bool((dev_hash and dev_hash in wl_devs) or (user_id and user_id in wl_users))
            effective_mask = payload["policy_mask"]
            effective_allow_mask = payload["whitelist_allow_mask"]
            effective_mode = payload["mode"]
            if is_wl:
                effective_allow_mask, effective_mode, _ = _compute_device_allow_mask(cfg, payload, dev_hash)
                effective_mask = effective_mask & (~effective_allow_mask)
            check_tee = bool(payload["check_tee_attestation"] and (effective_mask & GUARD_FLAG_BITS["block_bootloader_tee"]))
            self._send_json({
                "version": "3.1",
                "policy_mask": effective_mask,
                "whitelist_allow_mask": effective_allow_mask,
                "check_tee_attestation": check_tee,
                "mode": effective_mode,
                "scan_cooldown_ms": payload["scan_cooldown_ms"],
                "perf_monitor_enabled": payload["perf_monitor_enabled"],
                "whitelisted": is_wl,
                "whitelist_device_hashes": [dev_hash] if (is_wl and dev_hash) else [],
                "whitelist_user_ids": [user_id] if (is_wl and user_id) else [],
                "bypass": bool(is_wl and effective_mask == 0),
                "telemetry_url": payload["telemetry_url"],
            })
        elif path == "/api/telemetry/perf":
            records = load_perf_telemetry()
            self._send_json(_enrich_perf_summary(summarize_perf_telemetry(records)))
        elif path == "/api/emulator/status":
            cfg = load_guard_config()
            wl = cfg.get("whitelist_device_hashes") or []
            st = emulator_lab.get_status(whitelisted_hashes=wl)
            st["guard_mode"] = cfg.get("mode", "enforce")
            st["deployment_mode"] = cfg.get("deployment_mode", "on_device")
            st["remote_policy_url"] = cfg.get("remote_policy_url", "")
            st["telemetry_url"] = cfg.get("telemetry_url", "")
            self._send_json(st)
        elif path == "/api/emulator/logs":
            serial = (query.get("serial", [""])[0] or "").strip() or None
            self._send_json(emulator_lab.get_logs(serial=serial))
        elif path == "/api/emulator/screenshot":
            serial = (query.get("serial", [""])[0] or "").strip() or None
            png_bytes, err = emulator_lab.capture_screenshot(serial=serial)
            if err or not png_bytes:
                self._send_json({"success": False, "error": err or "Screenshot unavailable"}, status=503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(png_bytes)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(png_bytes)
        elif path == "/api/threat-model":
            # Generate live STRIDE threat model report from APK/IPA + active mitigations
            file_name = (query.get("file", [""])[0] or "").strip()
            analysis_data = None
            target_path = ""
            if file_name and file_name.endswith(".json"):
                json_path = os.path.join(PUBLIC_DIR, os.path.basename(file_name))
                if os.path.exists(json_path):
                    with open(json_path, "r", encoding="utf-8") as fp:
                        analysis_data = json.load(fp)
            if not analysis_data and file_name:
                target_path = self._resolve_diff_target(file_name) or self._resolve_apk_file(os.path.basename(file_name))
                if target_path and os.path.isfile(target_path):
                    try:
                        if target_path.lower().endswith((".ipa", ".zip")):
                            analysis_data = IpaAnalyzer(target_path).analyze()
                        else:
                            analysis_data = ApkAnalyzer(target_path).analyze()
                    except Exception:
                        pass
            if not analysis_data:
                baseline_json = os.path.join(PUBLIC_DIR, "baseline_analysis.json")
                if os.path.exists(baseline_json):
                    try:
                        with open(baseline_json, "r", encoding="utf-8") as fp:
                            analysis_data = json.load(fp)
                    except Exception:
                        pass
            if not analysis_data:
                self._send_json({"error": "Analysis data not found"}, status=404)
                return

            # Detect active mitigations actually embedded/present in THIS target binary
            mitigations: Dict[str, Any] = {
                "hybrid_mode": False,
                "has_guard_config": False,
                "has_app_sealing": False,
                "guard_hybrid": False,
                "overall_protected": bool((analysis_data.get("anti_tamper_audit") or {}).get("overall_protected")),
                "has_network_config": bool((analysis_data.get("network_security_audit") or {}).get("has_config")),
                "not_debuggable": not bool((analysis_data.get("manifest_security") or {}).get("debuggable", False)),
            }
            if target_path and os.path.isfile(target_path) and zipfile.is_zipfile(target_path):
                try:
                    with zipfile.ZipFile(target_path, "r") as zf:
                        names = set(zf.namelist())
                        mitigations["has_app_sealing"] = "assets/tkd_seal.dat" in names
                        if "assets/tkd_guard_config.json" in names:
                            mitigations["has_guard_config"] = True
                            raw_gc = json.loads(zf.read("assets/tkd_guard_config.json").decode("utf-8", errors="ignore"))
                            mitigations["guard_hybrid"] = str(raw_gc.get("deployment_mode") or "") == "hybrid_service"
                except Exception:
                    pass

            engine = ThreatModelingEngine(analysis_data.get("findings", []), mitigations=mitigations)
            report = engine.generate_report()
            meta = analysis_data.get("metadata") or {}
            report["target_name"] = os.path.basename(target_path) if target_path else (os.path.basename(file_name) if file_name else "baseline_analysis.json")
            report["app_name"] = meta.get("app_name") or meta.get("package_name") or meta.get("bundle_id") or report["target_name"]
            self._send_json(report)
        elif path == "/api/webhooks/test":
            # Simple test endpoint to preview formatted payloads
            platform = query.get("platform", ["slack"])[0]
            message = query.get("message", ["Test notification"])[0]
            title = query.get("title", ["ToolKitDev Test"])[0]
            severity = query.get("severity", ["info"])[0]
            payload = format_notification(platform, message=message, title=title, severity=severity)
            self._send_json(payload)
        elif path == "/api/export-sarif":
            # Export SARIF report for given analysis JSON or target APK
            file_name = query.get("file", [""])[0]
            analysis_data = None
            if file_name and file_name.endswith(".json"):
                json_path = os.path.join(PUBLIC_DIR, os.path.basename(file_name))
                if os.path.exists(json_path):
                    with open(json_path, "r", encoding="utf-8") as fp:
                        analysis_data = json.load(fp)
            if not analysis_data:
                target_path = self._resolve_apk_file(os.path.basename(file_name) if file_name else "")
                if target_path and os.path.isfile(target_path):
                    try:
                        analyzer = ApkAnalyzer(target_path)
                        analysis_data = analyzer.analyze()
                    except Exception:
                        pass
            if not analysis_data:
                baseline_json = os.path.join(PUBLIC_DIR, "baseline_analysis.json")
                if os.path.exists(baseline_json):
                    try:
                        with open(baseline_json, "r", encoding="utf-8") as fp:
                            analysis_data = json.load(fp)
                    except Exception:
                        pass
            if not analysis_data:
                self._send_json({"error": "Analysis data not found"}, status=404)
                return
            sarif_payload = format_notification("sarif", analysis=analysis_data)
            sarif_bytes = json.dumps(sarif_payload, indent=2).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Disposition", 'attachment; filename="report.sarif.json"')
            self.send_header("Content-Length", str(len(sarif_bytes)))
            self.end_headers()
            self.wfile.write(sarif_bytes)
        elif path == "/api/compliance/report":
            file_param = (query.get("file", [""])[0] or "").strip()
            resolved = ""
            if file_param and not file_param.lower().endswith(".json"):
                resolved = self._resolve_diff_target(file_param)
            if not resolved or not os.path.isfile(resolved):
                # Prefer newest real binary: uploads/app (1)_patched.apk -> build/*_patched.apk -> uploads/*.apk -> samples
                candidates = []
                for folder in (UPLOADS_DIR, BUILD_DIR, SAMPLES_DIR):
                    if os.path.isdir(folder):
                        for fn in os.listdir(folder):
                            if fn.lower().endswith((".apk", ".aab", ".ipa")):
                                fp = os.path.join(folder, fn)
                                if os.path.isfile(fp):
                                    candidates.append((os.path.getmtime(fp), fp))
                candidates.sort(reverse=True)
                resolved = candidates[0][1] if candidates else ""
            if not resolved or not os.path.isfile(resolved):
                self._send_json({"error": "Belum ada file APK/IPA untuk dievaluasi."}, status=404)
                return
            try:
                cfg = load_guard_config()
                tel = load_perf_telemetry()
                report = evaluate_compliance(resolved, guard_cfg=cfg, telemetry_records=tel)
                # Also attach relative target path so dropdown can select it
                rel_path = os.path.relpath(resolved, os.path.dirname(os.path.abspath(__file__)))
                report["target"]["file_path"] = rel_path.replace("\\", "/")
                self._send_json(report)
            except Exception as e:
                self._send_json({"error": f"Gagal menghitung laporan compliance: {str(e)}"}, status=500)
        elif path == "/api/ipa/sdk-bundle":
            file_name = query.get("file", ["sample-ios.ipa"])[0]
            resolved = self._resolve_diff_target(file_name)
            if not resolved or not os.path.isfile(resolved):
                resolved = os.path.join(SAMPLES_DIR, "sample-ios.ipa")
            ipa_res = None
            if resolved and os.path.isfile(resolved):
                try:
                    ipa_res = IpaAnalyzer(resolved).analyze()
                except Exception:
                    ipa_res = None
            try:
                cfg = load_guard_config()
                payload = build_guard_config_payload(cfg)
                host_hdr = self.headers.get("Host", f"localhost:{PORT}")
                zip_bytes = build_ios_sdk_bundle(
                    guard_payload=payload,
                    ipa_analysis=ipa_res,
                    server_origin=f"http://{host_hdr}",
                )
                meta = (ipa_res or {}).get("metadata") or {}
                safe_bid = re.sub(r"[^A-Za-z0-9._-]+", "_", str(meta.get("bundle_id") or "ios_app"))
                dl_name = f"ToolKitDevGuard-iOS-SDK-{safe_bid}.zip"
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{dl_name}"')
                self.send_header("Content-Length", str(len(zip_bytes)))
                self.end_headers()
                self.wfile.write(zip_bytes)
            except Exception as e:
                self._send_json({"error": f"Gagal membuat iOS Guard SDK bundle: {str(e)}"}, status=500)
        elif path == "/api/ipa/inspect" or path == "/api/scan-sample-ipa":
            file_name = query.get("file", ["sample-ios.ipa"])[0]
            resolved = self._resolve_diff_target(file_name)
            if not resolved or not os.path.isfile(resolved):
                resolved = os.path.join(SAMPLES_DIR, "sample-ios.ipa")
            if not os.path.isfile(resolved):
                self._send_json({"error": "IPA/ZIP sample or target file not found"}, status=404)
                return
            try:
                analyzer = IpaAnalyzer(resolved)
                result = analyzer.analyze()
                self._send_json(result)
            except ValueError as ve:
                self._send_json({
                    "error": str(ve),
                    "suggestions": [
                        "Pastikan arsip .zip berisi folder Payload/<NamaApp>.app/, <NamaApp>.app/, file .ipa, atau .xcarchive.",
                        "Jika file tersebut adalah Android APK/AAB, gunakan tab APK Inspector.",
                        "Cek integritas ZIP dengan `unzip -t <file.zip>` sebelum upload ulang."
                    ]
                }, status=400)
            except Exception as e:
                self._send_json({"error": f"Failed to analyze IPA/ZIP: {str(e)}"}, status=500)
        elif path == "/api/frida/scripts":
            self._send_json({"scripts": frida_runner.get_available_scripts()})
        elif path == "/api/billing/status":
            token = self.headers.get("Authorization", "") or query.get("token", [""])[0]
            sess = auth_manager.get_session(token)
            user_tier = sess.get("user", {}).get("tier", "Community Free") if sess else "Community Free"
            is_pro = user_tier.startswith("Enterprise") or (sess and sess.get("user", {}).get("is_premium", False))
            self._send_json({
                "tier": user_tier,
                "is_premium": is_pro,
                "scans_remaining": "Unlimited" if is_pro else 3,
                "features_unlocked": ["apk_diff", "sca_cve", "fix_pack", "ios_ipa", "formal_pdf", "ai_forensic_agent"] if is_pro else ["static_sast"]
            })
        elif path == "/api/mcp/oauth-url":
            conn = query.get("connector", ["github"])[0]
            cid = query.get("client_id", [""])[0]
            redirect_uri = query.get("redirect_uri", [f"http://localhost:{PORT}/api/mcp/oauth/callback"])[0]
            state = query.get("state", [""])[0]
            url = mcp_hub.get_oauth_url(conn, cid, redirect_uri, state)
            self._send_json({"auth_url": url, "connector": conn})
        elif path == "/api/mcp/oauth/callback":
            code = query.get("code", [""])[0]
            state = query.get("state", [""])[0]
            err = query.get("error", [""])[0]
            html_content = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>ToolKitDev MCP - OAuth Authentication</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }}
        .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px 32px; max-width: 440px; text-align: center; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }}
        .spinner {{ width: 36px; height: 36px; border: 3px solid rgba(59,130,246,0.3); border-top-color: #3b82f6; border-radius: 50%; animation: spin 1s infinite linear; margin: 0 auto 16px; }}
        @keyframes spin {{ 0% {{ transform: rotate(0deg); }} 100% {{ transform: rotate(360deg); }} }}
        h2 {{ margin: 0 0 8px; font-size: 18px; color: #38bdf8; }}
        p {{ margin: 0 0 16px; color: #94a3b8; font-size: 13px; line-height: 1.5; }}
        code {{ background: #0f172a; padding: 4px 8px; border-radius: 6px; color: #a5b4fc; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="card">
        <div class="spinner"></div>
        <h2>Menghubungkan Akun OAuth...</h2>
        <p>Autentikasi provider berhasil diterima. ToolKitDev sedang memverifikasi token dan menyinkronkan profil.</p>
        <p><code>Code: {code[:12]}...</code></p>
    </div>
    <script>
        const authData = {{
            type: "mcp_oauth_response",
            code: "{code}",
            state: "{state}",
            error: "{err}"
        }};
        if (window.opener) {{
            window.opener.postMessage(authData, "*");
            setTimeout(() => window.close(), 1200);
        }} else {{
            localStorage.setItem("toolkitdev_oauth_pending", JSON.stringify(authData));
            setTimeout(() => window.location.href = "/", 1500);
        }}
    </script>
</body>
</html>"""
            body = html_content.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            # Fallback to static file serving
            super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/login":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                email = payload.get("email", "")
                password = payload.get("password", "")
                res = auth_manager.login(email, password)
                self._send_json(res, status=200 if res.get("success") else 401)
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/auth/register":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                name = payload.get("name", "")
                email = payload.get("email", "")
                password = payload.get("password", "")
                res = auth_manager.register(name, email, password)
                self._send_json(res, status=200 if res.get("success") else 400)
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/auth/demo":
            res = auth_manager.login_demo()
            self._send_json(res)

        elif path == "/api/auth/oauth":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body else {}
                provider = payload.get("provider", "github")
                res = auth_manager.login_oauth(provider, mcp_hub.get_status())
                self._send_json(res, status=200 if res.get("success") else 400)
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/auth/logout":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                token = self.headers.get("Authorization", "") or payload.get("token", "")
                res = auth_manager.logout(token)
                self._send_json(res)
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/chat":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body)
                q = payload.get("question", "")
                apk_ctx = payload.get("apk_context", None)
                res = qa_engine.answer_question(q, apk_ctx)
                self._send_json(res)
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)

        elif path == "/api/chat/stream":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                q = payload.get("question", "")
                apk_ctx = payload.get("apk_context", None)
                res = qa_engine.answer_question(q, apk_ctx)
                full_text = res.get("answer", "")
                citations = res.get("citations", [])

                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()

                # Stream tokens
                tokens = re.findall(r"\S+|\n+", full_text)
                for idx, tok in enumerate(tokens):
                    is_nl = "\n" in tok
                    chunk = tok if is_nl else (tok + " ")
                    payload_chunk = json.dumps({"token": chunk})
                    self.wfile.write(f"data: {payload_chunk}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    if idx % 2 == 0:
                        time.sleep(0.012)

                terminal = json.dumps({"done": True, "citations": citations, "confidence": res.get("confidence", 0.95)})
                self.wfile.write(f"data: {terminal}\n\n".encode("utf-8"))
                self.wfile.flush()
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)

        elif path == "/api/billing/checkout":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                plan = payload.get("plan", "pro")
                cycle = payload.get("cycle", "monthly")
                method = payload.get("method", "qris")
                token = self.headers.get("Authorization", "") or payload.get("token", "")

                inv_id = f"INV-TKD-{datetime.datetime.datetime.now().strftime('%Y%m%d')}-{random.randint(1000, 9999)}"
                amount = "$49.00 USD" if plan == "pro" else "$199.00 USD"

                # Upgrade session user to Pro
                sess = auth_manager.get_session(token)
                if sess and "user" in sess:
                    sess["user"]["tier"] = "Enterprise Pro"
                    sess["user"]["is_premium"] = True
                    sess["user"]["plan"] = plan

                self._send_json({
                    "success": True,
                    "invoice_id": inv_id,
                    "plan": plan.upper(),
                    "amount": amount,
                    "payment_method": method.upper(),
                    "status": "PAID_ACTIVE",
                    "activated_at": datetime.datetime.now().isoformat(),
                    "valid_until": (datetime.datetime.now() + datetime.timedelta(days=365 if cycle == 'annual' else 30)).strftime("%Y-%m-%d"),
                    "message": "Langganan Enterprise Pro berhasil diaktifkan. Seluruh kuota dan fitur otonom telah aktif!"
                })
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/frida/execute":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                script_id = payload.get("script_id", "ssl_unpinning")
                pkg = payload.get("package", "com.example.app")
                session_result = frida_runner.execute_live_session(script_id, target_package=pkg)
                self._send_json(session_result)
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)

        elif path == "/api/mcp/connect":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body)
                conn = payload.get("connector", "github")
                token = payload.get("token", "")
                code = payload.get("code", "")
                cid = payload.get("client_id", "")
                csecret = payload.get("client_secret", "")
                redirect_uri = payload.get("redirect_uri", f"http://localhost:{PORT}/api/mcp/oauth/callback")
                custom_target = payload.get("custom_target", "")

                if code and cid and csecret:
                    res = mcp_hub.exchange_oauth_code(conn, code, cid, csecret, redirect_uri)
                elif token:
                    res = mcp_hub.verify_and_connect(conn, token, custom_target)
                else:
                    res = {"success": False, "error": "Harap masukkan OAuth Access Token atau Client ID & Secret"}
                
                status_code = 200 if res.get("success") else 400
                self._send_json(res, status=status_code)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)

        elif path == "/api/mcp/disconnect":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body)
                conn = payload.get("connector", "")
                res = mcp_hub.disconnect(conn)
                self._send_json(res)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)

        elif path == "/api/apk/diff":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                base_file = payload.get("base", "samples/sample-debug.apk")
                target_file = payload.get("target", "uploads/base.apk")

                cache_key = f"{base_file}:::_:::{target_file}"
                if cache_key in diff_cache:
                    self._send_json(diff_cache[cache_key])
                    return

                base_path = self._resolve_diff_target(base_file)
                target_path = self._resolve_diff_target(target_file)

                if not base_path or not target_path:
                    self._send_json({"error": f"Base ({base_file}) or Target ({target_file}) not found"}, status=404)
                    return

                comparator = ApkComparator(base_path, target_path)
                result = comparator.compare()
                diff_cache[cache_key] = result
                self._send_json(result)
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)

        elif path == "/api/web/scan":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8")
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                target_url = payload.get("url") or payload.get("target") or ""
                if not target_url:
                    self._send_json({"error": "Parameter 'url' wajib disertakan."}, status=400)
                    return
                scanner = WebSecurityScanner(target_url)
                self._send_json(scanner.scan())
            except Exception as e:
                self._send_json({"error": str(e)}, status=500)

        elif path == "/api/apk/patch":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                payload = json.loads(post_body) if post_body.strip().startswith("{") else {}
                raw_file = str(payload.get("file") or "").strip()
                file_name = os.path.basename(raw_file)
                fixes = payload.get("fixes") or ["all"]
                if isinstance(fixes, str):
                    fixes = [fixes]

                # Resolve exact requested file (NEVER silently fall back to sample-debug.apk!)
                target_path = ""
                if file_name:
                    for folder in (UPLOADS_DIR, BUILD_DIR, SAMPLES_DIR):
                        cand = os.path.join(folder, file_name)
                        if os.path.isfile(cand):
                            target_path = cand
                            break
                if not target_path or not os.path.isfile(target_path):
                    self._send_json({
                        "success": False,
                        "error": f"File target '{file_name or raw_file}' tidak ditemukan di server. Silakan upload ulang file .apk Anda.",
                    }, status=404)
                    return

                converted_from_aab = ""
                if target_path.lower().endswith(".aab"):
                    converted_from_aab = file_name
                    target_path = convert_aab_to_universal_apk(target_path, output_dir=UPLOADS_DIR)

                guard_cfg = payload.get("guard_config") or load_guard_config()
                patcher = ApkPatcher(target_path, output_dir=UPLOADS_DIR)
                result = patcher.patch(fixes, guard_config=guard_cfg)
                if converted_from_aab and isinstance(result, dict):
                    result.setdefault("patches_applied", []).insert(0, {
                        "file": converted_from_aab,
                        "detail": f"Auto-converted Android App Bundle (.aab) → {os.path.basename(target_path)} via Google bundletool before patching.",
                    })
                    result.setdefault("logs", []).insert(0, f"[AAB→APK] Converted {converted_from_aab} to {os.path.basename(target_path)} via bundletool")
                status_code = 200 if result.get("success") else 400
                self._send_json(result, status=status_code)
            except ValueError as ve:
                self._send_json({"success": False, "error": str(ve)}, status=400)
            except Exception as e:
                self._send_json({"success": False, "error": f"Auto-patch gagal: {str(e)}"}, status=500)

        elif path == "/api/guard/config":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                saved = save_guard_config(body)
                self._send_json({
                    "success": True,
                    "config": saved,
                    "effective_payload": build_guard_config_payload(saved),
                })
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/telemetry/perf":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                entry = json.loads(post_body) if post_body.strip().startswith("{") else {}
                entry["received_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                records = append_perf_telemetry(entry)
                self._send_json({"success": True, "total_samples": len(records)})
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/telemetry/perf/simulate":
            now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            samples = [
                {
                    "event": "cold_start",
                    "package_name": "com.example.app",
                    "device_model": "Samsung SM-S928B (S24 Ultra)",
                    "android_api": 35,
                    "device_hash": "8f3c2a1b9e4d7f6a",
                    "user_id": "qa_lead_01",
                    "cold_start_ms": 412,
                    "guard_init_ms": 0.6,
                    "guard_scan_ms": 14,
                    "rss_mb": 142.4,
                    "heap_used_mb": 34,
                    "heap_max_mb": 512,
                    "ram_total_mb": 12288,
                    "ram_avail_mb": 6140,
                    "cpu_cores": 8,
                    "total_frames": 320,
                    "jank_frames": 2,
                    "frozen_frames": 0,
                    "jank_rate_pct": 0.63,
                    "thermal_status": "nominal",
                    "enforcement_mode": "enforce",
                    "threat_detected": False,
                    "received_at": now_str,
                },
                {
                    "event": "cold_start",
                    "package_name": "com.example.app",
                    "device_model": "Xiaomi Redmi Note 12",
                    "android_api": 33,
                    "device_hash": "4a9e1c7d2b5f8e01",
                    "user_id": "user_prod_8821",
                    "cold_start_ms": 685,
                    "guard_init_ms": 0.9,
                    "guard_scan_ms": 23,
                    "rss_mb": 128.1,
                    "heap_used_mb": 29,
                    "heap_max_mb": 256,
                    "ram_total_mb": 6144,
                    "ram_avail_mb": 2180,
                    "cpu_cores": 8,
                    "total_frames": 280,
                    "jank_frames": 5,
                    "frozen_frames": 0,
                    "jank_rate_pct": 1.79,
                    "thermal_status": "nominal",
                    "enforcement_mode": "enforce",
                    "threat_detected": False,
                    "received_at": now_str,
                },
                {
                    "event": "background_snapshot",
                    "package_name": "com.example.app",
                    "device_model": "Google Pixel 8",
                    "android_api": 35,
                    "device_hash": "c7b1e3a90f2d6c44",
                    "user_id": "vip_beta_03",
                    "cold_start_ms": 388,
                    "guard_init_ms": 0.4,
                    "guard_scan_ms": 11,
                    "rss_mb": 135.8,
                    "heap_used_mb": 31,
                    "heap_max_mb": 512,
                    "ram_total_mb": 8192,
                    "ram_avail_mb": 4310,
                    "cpu_cores": 9,
                    "total_frames": 610,
                    "jank_frames": 3,
                    "frozen_frames": 0,
                    "jank_rate_pct": 0.49,
                    "thermal_status": "nominal",
                    "enforcement_mode": "enforce",
                    "threat_detected": False,
                    "received_at": now_str,
                },
            ]
            for s in samples:
                append_perf_telemetry(s)
            self._send_json({"success": True, "summary": _enrich_perf_summary(summarize_perf_telemetry(load_perf_telemetry()))})

        elif path == "/api/telemetry/perf/clear":
            with open(PERF_TELEMETRY_PATH, "w", encoding="utf-8") as fp:
                json.dump([], fp)
            self._send_json({"success": True, "summary": _enrich_perf_summary(summarize_perf_telemetry([]))})

        elif path == "/api/emulator/boot":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            body = json.loads(post_body) if post_body.strip().startswith("{") else {}
            avd = str(body.get("avd") or "").strip()
            res = emulator_lab.boot_avd(avd)
            self._send_json(res, status=200 if res.get("success") else 400)

        elif path == "/api/emulator/run":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                apk_id = str(body.get("apk_id") or "").strip()
                serial = str(body.get("serial") or "").strip() or None
                auto_patch = bool(body.get("auto_patch", False))
                apk_path = emulator_lab.resolve_apk_id(apk_id)
                if not apk_path:
                    self._send_json({"success": False, "error": f"APK tidak ditemukan: {apk_id}"}, status=404)
                    return

                patch_info = None
                if auto_patch:
                    cfg = load_guard_config()
                    if not str(cfg.get("telemetry_url") or "").strip():
                        cfg["telemetry_url"] = f"http://10.0.2.2:{PORT}/api/telemetry/perf"
                    if not str(cfg.get("remote_policy_url") or "").strip():
                        cfg["remote_policy_url"] = f"http://10.0.2.2:{PORT}/api/guard/remote-policy"
                    cfg["deployment_mode"] = "hybrid_service"
                    cfg = save_guard_config(cfg)
                    patcher = ApkPatcher(apk_path, output_dir=BUILD_DIR)
                    p_res = patcher.patch(["missing_anti_tamper"], guard_config=cfg)
                    if not p_res.get("success") or not p_res.get("patched_path"):
                        self._send_json({"success": False, "error": p_res.get("error") or "Gagal patch APK."}, status=500)
                        return
                    apk_path = p_res["patched_path"]
                    patch_info = {
                        "patched_file": os.path.basename(apk_path),
                        "signature_verified": p_res.get("signature_verified"),
                        "before_score": p_res.get("before_score"),
                        "after_score": p_res.get("after_score"),
                    }

                run_res = emulator_lab.install_and_run_apk(apk_path, serial=serial, wait_sec=5.0)
                if patch_info:
                    run_res["patch_info"] = patch_info
                self._send_json(run_res, status=200 if run_res.get("success") else 400)
            except Exception as e:
                self._send_json({"success": False, "error": f"Emulator run error: {str(e)}"}, status=500)

        elif path == "/api/emulator/relaunch":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                pkg = str(body.get("package_name") or "").strip()
                act = str(body.get("activity") or "").strip()
                serial = str(body.get("serial") or "").strip() or None
                apk_id = str(body.get("apk_id") or "").strip()
                if not pkg and apk_id:
                    apk_path = emulator_lab.resolve_apk_id(apk_id)
                    if apk_path:
                        pkg, act = emulator_lab.inspect_apk_launch_info(apk_path)
                res = emulator_lab.launch_package(pkg, act, serial=serial, wait_sec=4.5)
                self._send_json(res, status=200 if res.get("success") else 400)
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=500)

        elif path == "/api/compliance/upload":
            content_type = self.headers.get("Content-Type", "")
            if not content_type.lower().startswith("multipart/form-data"):
                self._send_json({"success": False, "error": "Invalid Content-Type, expected multipart/form-data"}, status=400)
                return
            files = self._parse_multipart_files()
            file_item = None
            for key in ("file", "binary", "apk", "ipa"):
                if key in files:
                    file_item = files[key]
                    break
            if not file_item:
                self._send_json({"success": False, "error": "File tidak ditemukan pada request upload."}, status=400)
                return
            orig_name = os.path.basename(file_item.get("filename") or "uploaded.apk")
            if not orig_name.lower().endswith((".apk", ".aab", ".ipa", ".zip")):
                self._send_json({"success": False, "error": f"Format '{orig_name}' tidak didukung. Gunakan .apk, .aab, .ipa, atau .zip."}, status=400)
                return
            save_path = os.path.join(UPLOADS_DIR, orig_name)
            try:
                with open(save_path, "wb") as fp:
                    fp.write(file_item["data"])
                report = evaluate_compliance(save_path, guard_cfg=load_guard_config(), telemetry_records=load_perf_telemetry())
                report["target"]["file_path"] = f"uploads/{orig_name}"
                self._send_json({
                    "success": True,
                    "file_name": orig_name,
                    "saved_path": f"uploads/{orig_name}",
                    "report": report,
                })
            except Exception as e:
                self._send_json({"success": False, "error": f"Gagal mengevaluasi compliance untuk {orig_name}: {str(e)}"}, status=500)

        elif path == "/api/sca/upload":
            content_type = self.headers.get("Content-Type", "")
            if not content_type.lower().startswith("multipart/form-data"):
                self._send_json({"success": False, "error": "Invalid Content-Type, expected multipart/form-data"}, status=400)
                return
            files = self._parse_multipart_files()
            file_item = None
            for key in ("file", "binary", "apk", "ipa"):
                if key in files:
                    file_item = files[key]
                    break
            if not file_item:
                self._send_json({"success": False, "error": "File tidak ditemukan pada request upload."}, status=400)
                return
            orig_name = os.path.basename(file_item.get("filename") or "uploaded.apk")
            if not orig_name.lower().endswith((".apk", ".aab", ".ipa", ".zip")):
                self._send_json({"success": False, "error": f"Format '{orig_name}' tidak didukung. Gunakan .apk, .aab, .ipa, atau .zip."}, status=400)
                return
            save_path = os.path.join(UPLOADS_DIR, orig_name)
            try:
                with open(save_path, "wb") as fp:
                    fp.write(file_item["data"])
                sca_cache.pop(save_path, None)
                scanner = ScaScanner(save_path)
                scan_res = scanner.scan()
                sca_cache[save_path] = scan_res
                self._send_json({
                    "success": True,
                    "file_name": orig_name,
                    "saved_path": f"uploads/{orig_name}",
                    "scan": scan_res,
                })
            except Exception as e:
                self._send_json({"success": False, "error": f"Gagal memindai SCA untuk {orig_name}: {str(e)}"}, status=500)

        elif path == "/api/mcp/cross-audit":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                target_file = str(body.get("target_file") or "").strip()
                workspace_path = str(body.get("workspace_path") or "").strip()
                spec_text = str(body.get("spec_text") or "")

                resolved_bin = ""
                if target_file:
                    resolved_bin = self._resolve_diff_target(target_file) or self._resolve_apk_file(os.path.basename(target_file)) or ""

                # Expand ~ if user enters ~/Projects/...
                if workspace_path:
                    workspace_path = os.path.expanduser(workspace_path)

                report = run_cross_source_audit(
                    binary_path=resolved_bin,
                    workspace_path=workspace_path,
                    spec_text=spec_text,
                    mcp_status=mcp_hub.get_status(),
                )
                self._send_json(report)
            except Exception as e:
                self._send_json({"success": False, "error": f"Cross-Source Audit gagal: {str(e)}"}, status=500)

        elif path == "/api/webhooks/send":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                webhook_url = str(body.get("webhook_url") or "").strip()
                platform = str(body.get("platform") or "slack").strip().lower()
                severity = str(body.get("severity") or "danger").strip().lower()
                title = str(body.get("title") or "ToolKitDev Security Alert").strip()
                message = str(body.get("message") or "Security alert from ToolKitDev").strip()

                if not webhook_url or not (webhook_url.startswith("http://") or webhook_url.startswith("https://")):
                    self._send_json({"success": False, "error": "Masukkan Webhook URL yang valid (harus diawali http:// atau https://)."}, status=400)
                    return

                payload = format_notification(platform, message=message, title=title, severity=severity)
                import urllib.request
                import urllib.error
                req = urllib.request.Request(
                    webhook_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "ToolKitDev-AlertHub/3.1"},
                    method="POST",
                )
                try:
                    with urllib.request.urlopen(req, timeout=8) as resp:
                        resp_body = resp.read(500).decode("utf-8", errors="ignore")
                        self._send_json({
                            "success": True,
                            "http_status": resp.status,
                            "response_preview": resp_body or "OK",
                            "payload": payload,
                        })
                except urllib.error.HTTPError as he:
                    err_body = he.read(400).decode("utf-8", errors="ignore") if hasattr(he, "read") else str(he)
                    self._send_json({
                        "success": False,
                        "http_status": he.code,
                        "error": f"Server tujuan menolak dengan HTTP {he.code}: {err_body}",
                        "payload": payload,
                    }, status=502)
                except Exception as net_err:
                    self._send_json({
                        "success": False,
                        "error": f"Gagal menghubungi Webhook URL: {str(net_err)}",
                        "payload": payload,
                    }, status=502)
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=400)

        elif path == "/api/guard/whitelist-device":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                dev_hash = str(body.get("device_hash") or "").strip().lower()
                user_id = str(body.get("user_id") or "").strip()
                also_wl_user = bool(body.get("also_whitelist_user", False))
                enable = bool(body.get("enable", True))
                scope = str(body.get("scope") or "all").strip().lower()
                if scope not in ("all", "global", "custom"):
                    scope = "all"
                mode_ov = str(body.get("mode") or "").strip().lower()
                if mode_ov not in ("", "enforce", "warn", "monitor"):
                    mode_ov = ""
                label = str(body.get("label") or "").strip()[:120]
                device_model = str(body.get("device_model") or "").strip()[:120]
                raw_allow = body.get("allow_toggles") if isinstance(body.get("allow_toggles"), dict) else {}

                if not dev_hash and not user_id:
                    self._send_json({"success": False, "error": "device_hash atau user_id wajib diisi."}, status=400)
                    return

                cfg = load_guard_config()
                wl = [str(x).strip().lower() for x in (cfg.get("whitelist_device_hashes") or []) if str(x).strip()]
                wl_users = [str(x).strip() for x in (cfg.get("whitelist_user_ids") or []) if str(x).strip()]
                rules = _normalize_device_rules(cfg.get("whitelist_device_rules"))

                if dev_hash:
                    if enable:
                        if dev_hash not in wl:
                            wl.append(dev_hash)
                    else:
                        wl = [x for x in wl if x != dev_hash]

                    allow_clean = {}
                    if raw_allow:
                        for k in GUARD_FLAG_BITS:
                            allow_clean[k] = bool(raw_allow.get(k, False))
                    else:
                        for k in GUARD_FLAG_BITS:
                            allow_clean[k] = bool(cfg.get("whitelist_allow_toggles", {}).get(k, True))

                    rules[dev_hash] = {
                        "enabled": enable,
                        "scope": scope,
                        "allow_toggles": allow_clean,
                        "mode": mode_ov,
                        "label": label or device_model,
                        "device_model": device_model,
                        "updated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    }

                if user_id and also_wl_user:
                    if enable:
                        if user_id not in wl_users:
                            wl_users.append(user_id)
                    else:
                        wl_users = [x for x in wl_users if x != user_id]

                cfg["whitelist_device_hashes"] = wl
                cfg["whitelist_user_ids"] = wl_users
                cfg["whitelist_device_rules"] = rules
                if enable:
                    cfg["deployment_mode"] = "hybrid_service"
                    if not str(cfg.get("remote_policy_url") or "").strip():
                        cfg["remote_policy_url"] = f"http://127.0.0.1:{PORT}/api/guard/remote-policy"

                saved = save_guard_config(cfg)
                payload = build_guard_config_payload(saved)
                eff_mask = payload["policy_mask"]
                eff_mode = payload["mode"]
                if enable and dev_hash:
                    eff_allow, eff_mode, _ = _compute_device_allow_mask(saved, payload, dev_hash)
                    eff_mask = eff_mask & (~eff_allow)

                self._send_json({
                    "success": True,
                    "whitelisted": enable,
                    "device_hash": dev_hash,
                    "user_id": user_id,
                    "effective_mask_for_device": eff_mask,
                    "effective_mode_for_device": eff_mode,
                    "rule": rules.get(dev_hash) if dev_hash else None,
                    "config": saved,
                    "effective_payload": payload,
                })
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=500)

        elif path == "/api/emulator/whitelist":
            content_len = int(self.headers.get("Content-Length", 0))
            post_body = self.rfile.read(content_len).decode("utf-8") if content_len > 0 else "{}"
            try:
                body = json.loads(post_body) if post_body.strip().startswith("{") else {}
                dev_hash = str(body.get("device_hash") or "").strip().lower()
                enable = bool(body.get("enable", True))
                serial = str(body.get("serial") or "").strip() or None
                target_hashes: List[str] = []
                devs = emulator_lab.list_devices()
                target_dev = next((d for d in devs if d.get("state") == "device" and (not serial or d["serial"] == serial)), None)
                if target_dev:
                    for h in (target_dev.get("all_device_hashes") or []):
                        if h and h not in target_hashes:
                            target_hashes.append(h)
                if dev_hash and dev_hash not in target_hashes:
                    target_hashes.append(dev_hash)
                if not target_hashes:
                    self._send_json({"success": False, "error": "Device hash emulator tidak ditemukan. Pastikan emulator aktif."}, status=400)
                    return

                cfg = load_guard_config()
                wl = [str(x).strip().lower() for x in (cfg.get("whitelist_device_hashes") or []) if str(x).strip()]
                if enable:
                    for h in target_hashes:
                        if h not in wl:
                            wl.append(h)
                else:
                    wl = [x for x in wl if x not in set(target_hashes)]
                cfg["whitelist_device_hashes"] = wl
                cfg["deployment_mode"] = "hybrid_service"
                if not str(cfg.get("remote_policy_url") or "").strip() or "/api/guard/policy" in str(cfg.get("remote_policy_url") or ""):
                    cfg["remote_policy_url"] = f"http://10.0.2.2:{PORT}/api/guard/remote-policy"
                if not str(cfg.get("telemetry_url") or "").strip():
                    cfg["telemetry_url"] = f"http://10.0.2.2:{PORT}/api/telemetry/perf"
                saved = save_guard_config(cfg)
                self._send_json({
                    "success": True,
                    "whitelisted": enable,
                    "device_hash": target_hashes[0],
                    "device_hashes": target_hashes,
                    "config": saved,
                    "effective_payload": build_guard_config_payload(saved),
                })
            except Exception as e:
                self._send_json({"success": False, "error": str(e)}, status=500)

        elif path == "/api/ipa/upload":
            content_type = self.headers.get("Content-Type", "")
            if not content_type.lower().startswith("multipart/form-data"):
                self._send_json({"error": "Invalid Content-Type, expected multipart/form-data"}, status=400)
                return
            files = self._parse_multipart_files()
            file_item = None
            for key in ("ipa", "file", "apk"):
                if key in files:
                    file_item = files[key]
                    break
            if file_item is None or file_item.get("data") is None:
                self._send_json({
                    "error": "Tidak ada file .ipa atau .zip yang diunggah.",
                    "suggestions": ["Pilih file berformat .ipa atau .zip berisi bundle iOS (Payload/*.app/)."]
                }, status=400)
                return

            raw_name = file_item.get("filename") or "uploaded_ios.ipa"
            clean_name = re.sub(r"[^A-Za-z0-9._\- ()]", "_", os.path.basename(raw_name)).strip() or "uploaded_ios.ipa"
            if not clean_name.lower().endswith((".ipa", ".zip")):
                self._send_json({
                    "error": f"Ekstensi file tidak didukung untuk iOS Inspector: '{clean_name}'.",
                    "suggestions": [
                        "Unggah file berformat .ipa atau .zip (Payload/*.app/, *.app/, *.xcarchive.zip, atau .zip berisi .ipa).",
                        "Untuk aplikasi Android (.apk / .aab), gunakan tab APK Inspector."
                    ]
                }, status=400)
                return

            dest_path = os.path.join(UPLOADS_DIR, clean_name)
            try:
                with open(dest_path, "wb") as out_f:
                    out_f.write(file_item["data"])
                analyzer = IpaAnalyzer(dest_path)
                result = analyzer.analyze()
                result["saved_path"] = f"uploads/{clean_name}"
                self._send_json(result)
            except ValueError as ve:
                try:
                    if os.path.isfile(dest_path):
                        os.unlink(dest_path)
                except Exception:
                    pass
                self._send_json({
                    "error": str(ve),
                    "suggestions": [
                        "Pastikan arsip .zip berisi folder 'Payload/<NamaApp>.app/' atau '<NamaApp>.app/' beserta 'Info.plist'.",
                        "Untuk hasil Archive Xcode, kompres folder '.xcarchive' atau ekspor sebagai '.ipa'.",
                        "Jika file berisi AndroidManifest.xml / .dex, silakan pindai di tab APK Inspector."
                    ]
                }, status=400)
            except Exception as e:
                self._send_json({
                    "error": f"Gagal menganalisis paket iOS ({clean_name}): {str(e)}",
                    "suggestions": ["Periksa apakah file tidak korup saat proses transfer/download (misal Telegram/Slack)."]
                }, status=500)

        elif path == "/api/scan-apk":
            content_type = self.headers.get("Content-Type", "")
            if content_type.lower().startswith("multipart/form-data"):
                files = self._parse_multipart_files()

                if "apk" in files:
                    apk_item = files["apk"]
                    filename = apk_item.get("filename") or "uploaded.apk"
                    # Clean filename
                    clean_name = os.path.basename(filename)
                    dest_path = os.path.join(UPLOADS_DIR, clean_name)
                    with open(dest_path, "wb") as f:
                        f.write(apk_item["data"])

                    try:
                        if clean_name.lower().endswith(".ipa") or (clean_name.lower().endswith(".zip") and self._is_ios_archive(dest_path)):
                            analyzer = IpaAnalyzer(dest_path)
                        else:
                            analyzer = ApkAnalyzer(dest_path)
                        result = analyzer.analyze()
                        self._send_json(result)
                    except Exception as e:
                        self._send_json({"error": f"Failed to analyze package: {str(e)}"}, status=500)
                else:
                    self._send_json({"error": "No 'apk' file provided in form data"}, status=400)
            else:
                self._send_json({"error": "Invalid Content-Type, expected multipart/form-data"}, status=400)
        else:
            self._send_json({"error": "Not Found"}, status=404)

    def _parse_multipart_files(self) -> Dict[str, Dict[str, Any]]:
        """Parse multipart/form-data request body without deprecated cgi module (Python 3.13+ compatible)."""
        content_type = self.headers.get("Content-Type", "")
        content_length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(content_length) if content_length > 0 else b""
        raw_msg = f"MIME-Version: 1.0\r\nContent-Type: {content_type}\r\n\r\n".encode("utf-8") + body
        msg = BytesParser(policy=email_default_policy).parsebytes(raw_msg)
        result: Dict[str, Dict[str, Any]] = {}
        if msg.is_multipart():
            for part in msg.iter_parts():
                field_name = part.get_param("name", header="content-disposition")
                if not field_name:
                    continue
                payload = part.get_payload(decode=True)
                result[field_name] = {
                    "filename": part.get_filename(),
                    "data": payload if payload is not None else b"",
                }
        return result

    def _serve_video_file(self, fpath: str, fname: str, download: bool = False):
        """Serves MP4 files with HTTP Range support for smooth HTML5 video playback & seeking."""
        file_size = os.path.getsize(fpath)
        range_header = self.headers.get("Range")
        if range_header and not download:
            m = re.match(r"bytes=(\d+)-(\d*)", range_header.strip())
            if m:
                start = int(m.group(1))
                end = int(m.group(2)) if m.group(2) else file_size - 1
                start = max(0, min(start, file_size - 1))
                end = max(start, min(end, file_size - 1))
                length = end - start + 1
                with open(fpath, "rb") as f:
                    f.seek(start)
                    data = f.read(length)
                self.send_response(206)
                self.send_header("Content-Type", "video/mp4")
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Range", f"bytes {start}-{end}/{file_size}")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

        with open(fpath, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "video/mp4")
        self.send_header("Accept-Ranges", "bytes")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _is_ios_archive(self, file_path: str) -> bool:
        """Fast check whether a .ipa or .zip file contains an iOS .app bundle or nested .ipa."""
        if not file_path or not os.path.isfile(file_path):
            return False
        if file_path.lower().endswith(".ipa"):
            return True
        if not file_path.lower().endswith(".zip"):
            return False
        try:
            with zipfile.ZipFile(file_path, "r") as z:
                for n in z.namelist()[:200]:
                    if ".app/" in n or n.lower().endswith(".ipa"):
                        return True
        except Exception:
            return False
        return False

    def _resolve_diff_target(self, file_param: str) -> str:
        """Resolve a file path or filename to an absolute path for diff/SCA."""
        if not file_param:
            return ""
        if os.path.isabs(file_param) and os.path.isfile(file_param):
            return file_param
        if os.path.isfile(file_param):
            return os.path.abspath(file_param)
        clean = os.path.basename(file_param)
        candidates = [
            os.path.join(PUBLIC_DIR, clean),
            os.path.join(UPLOADS_DIR, clean),
            os.path.join(SAMPLES_DIR, clean),
            os.path.join(PUBLIC_DIR, "baseline_analysis.json")
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
        return ""

    def _resolve_apk_file(self, file_name: str) -> str:
        """Resolve an APK/AAB/IPA filename in uploads/ or samples/, falling back to base.apk or sample-debug.apk."""
        candidates = []
        if file_name:
            candidates.append(os.path.join(UPLOADS_DIR, file_name))
            candidates.append(os.path.join(SAMPLES_DIR, file_name))
            if file_name.endswith(".ipa"):
                candidates.append(os.path.join(SAMPLES_DIR, "sample-ios.ipa"))
        candidates.append(os.path.join(UPLOADS_DIR, "base.apk"))
        candidates.append(os.path.join(SAMPLES_DIR, "sample-debug.apk"))
        candidates.append(os.path.join(SAMPLES_DIR, "sample-ios.ipa"))
        for c in candidates:
            if os.path.isfile(c):
                return c
        return ""

    def end_headers(self):
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Pragma", "no-cache")
        self.send_header("Expires", "0")
        super().end_headers()

    def _send_json(self, data, status=200):
        body = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        # Clean logging
        sys.stderr.write(f"[ToolKitDev API] {self.address_string()} - {format % args}\n")


def run():
    server_address = ("0.0.0.0", PORT)
    httpd = ThreadingHTTPServer(server_address, ToolKitDevHandler)
    print(f"🚀 ToolKitDev AI Server running at http://localhost:{PORT}")
    print(f"📁 Public root: {PUBLIC_DIR}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        httpd.server_close()


if __name__ == "__main__":
    run()

