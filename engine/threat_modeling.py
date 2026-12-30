# engine/threat_modeling.py
"""
Threat Modeling Engine for ToolKitDev.

Maps findings from Android (APK/AAB) or iOS (IPA) analysis to:
1. STRIDE categories (Spoofing, Tampering, Repudiation, Information Disclosure,
   Denial of Service, Elevation of Privilege)
2. MITRE ATT&CK for Mobile technique IDs
3. Real Inherent vs Residual Risk scores using active security mitigations
   (RuntimeGuard, App Sealing, Hybrid Remote Policy, Network Security Config, etc.)
4. Plain-Indonesian explanations so both security engineers and stakeholders
   immediately understand the threat and mitigation status.
"""

import datetime
from typing import Dict, List, Any, Optional


_STRIDE_MAP = {
    "Spoofing": ["T1418"],
    "Tampering": ["T1456"],
    "Repudiation": ["T1478"],
    "Information Disclosure": ["T1406"],
    "Denial of Service": ["T1499"],
    "Elevation of Privilege": ["T1405"],
}

_STRIDE_ID_LABELS = {
    "Spoofing": "Spoofing (Penyamaran Identitas)",
    "Tampering": "Tampering (Modifikasi / Bypass)",
    "Repudiation": "Repudiation (Tanpa Jejak Audit)",
    "Information Disclosure": "Information Disclosure (Kebocoran Data)",
    "Denial of Service": "Denial of Service (Gangguan Layanan)",
    "Elevation of Privilege": "Elevation of Privilege (Eskalasi Hak Akses)",
}

_SEVERITY_WEIGHT = {
    "low": 3.0,
    "medium": 6.0,
    "high": 9.0,
    "critical": 10.0,
}

# Heuristic keyword rules for accurate mobile STRIDE + MITRE ATT&CK classification
_KEYWORD_RULES = [
    (
        "Tampering",
        ["T1456", "T1407"],
        ("anti_tamper", "tamper", "root", "jailbreak", "frida", "hook", "emulator", "sealing", "obfuscat", "mach-o", "pie", "canary", "signature", "repack", "pinning", "cert"),
    ),
    (
        "Elevation of Privilege",
        ["T1405", "T1404"],
        ("debuggable", "get-task-allow", "debugger", "permission", "exported", "privilege", "root_mount", "selinux", "webview"),
    ),
    (
        "Spoofing",
        ["T1418", "T1628"],
        ("spoof", "intent", "deep-link", "deeplink", "url_scheme", "url scheme", "bundle", "hijack", "exported_component", "broadcast"),
    ),
    (
        "Information Disclosure",
        ["T1406", "T1437"],
        ("cleartext", "ats", "http", "secret", "apikey", "api key", "token", "password", "backup", "file_sharing", "uifilesharing", "crypto", "md5", "sha1", "ecb", "des", "log", "staging", "disclosure", "cve", "sca", "vulnerable"),
    ),
    (
        "Repudiation",
        ["T1478"],
        ("audit", "telemetry", "logging", "repudiation"),
    ),
    (
        "Denial of Service",
        ["T1499"],
        ("dos", "denial", "crash", "exhaust"),
    ),
]


class ThreatModelingEngine:
    """Translates security findings + active controls into a STRIDE & MITRE ATT&CK risk model."""

    def __init__(
        self,
        findings: List[Dict[str, Any]],
        mitigations: Optional[Dict[str, Any]] = None,
    ):
        self.findings = findings or []
        self.mitigations = mitigations or {}
        self.report: Dict[str, Any] = {}

    def _map_to_stride(self, finding: Dict[str, Any]) -> List[Dict[str, Any]]:
        haystack = " ".join([
            str(finding.get("id") or ""),
            str(finding.get("fix_id") or ""),
            str(finding.get("title") or ""),
            str(finding.get("category") or ""),
            str(finding.get("description") or ""),
        ]).lower()

        matched: List[Dict[str, Any]] = []
        seen = set()

        for stride, techniques in _STRIDE_MAP.items():
            if stride.lower() in haystack:
                matched.append({"stride": stride, "techniques": list(techniques)})
                seen.add(stride)

        for stride, techniques, keywords in _KEYWORD_RULES:
            if stride in seen:
                continue
            if any(kw in haystack for kw in keywords):
                matched.append({"stride": stride, "techniques": list(techniques)})
                seen.add(stride)

        if not matched:
            matched.append({"stride": "Information Disclosure", "techniques": list(_STRIDE_MAP["Information Disclosure"])})
        return matched[:2]

    def _evaluate_mitigation(self, finding: Dict[str, Any], stride_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Check whether active RuntimeGuard / App Sealing / config controls mitigate this finding."""
        if finding.get("mitigated", False):
            return {"mitigated": True, "factor": 0.35, "reason": str(finding.get("mitigation_reason") or "Kontrol mitigasi aktif")}

        m = self.mitigations
        if not m:
            return {"mitigated": False, "factor": 1.0, "reason": "Belum ada kontrol mitigasi aktif"}

        haystack = " ".join([
            str(finding.get("id") or ""),
            str(finding.get("fix_id") or ""),
            str(finding.get("title") or ""),
            str(finding.get("description") or ""),
        ]).lower()
        strides = {e["stride"] for e in stride_entries}

        has_guard = bool(m.get("has_guard_config") or m.get("overall_protected"))
        has_sealing = bool(m.get("has_app_sealing"))
        has_hybrid = bool(m.get("guard_hybrid") or m.get("hybrid_mode"))
        has_net_cfg = bool(m.get("has_network_config"))
        not_debuggable = bool(m.get("not_debuggable"))

        reasons: List[str] = []
        factor = 1.0

        if ("Tampering" in strides or any(k in haystack for k in ("tamper", "root", "frida", "hook", "reverse", "smali", "decompile"))) and (has_guard or has_sealing):
            if has_guard and has_sealing:
                factor = min(factor, 0.2)
                reasons.append("Dilindungi RuntimeGuard aktif + App Sealing DEX Vault")
            elif has_guard:
                factor = min(factor, 0.35)
                reasons.append("Dilindungi RuntimeGuard Anti-Root / Anti-Frida")
            elif has_sealing:
                factor = min(factor, 0.45)
                reasons.append("Dilindungi App Sealing (enkripsi DEX)")

        if ("Elevation of Privilege" in strides or "debug" in haystack) and (has_guard or not_debuggable):
            if has_guard and not_debuggable:
                factor = min(factor, 0.3)
                reasons.append("Non-debuggable + RuntimeGuard anti-debugger/root aktif")
            elif has_guard:
                factor = min(factor, 0.5)
                reasons.append("RuntimeGuard memantau debugger & eskalasi root")

        if ("Information Disclosure" in strides or any(k in haystack for k in ("cleartext", "http", "network", "tls", "secret", "crypto"))) and (has_net_cfg or has_sealing):
            if has_net_cfg and any(k in haystack for k in ("cleartext", "http", "network", "tls", "ssl")):
                factor = min(factor, 0.3)
                reasons.append("Network Security Config HTTPS aktif")
            elif has_sealing:
                factor = min(factor, 0.55)
                reasons.append("Kode & string dilindungi App Sealing DEX Vault")

        if has_hybrid and factor < 1.0:
            factor = max(0.15, round(factor - 0.1, 2))
            reasons.append("Live Remote Policy & Telemetry aktif")
        elif has_hybrid and ("Spoofing" in strides or "Repudiation" in strides):
            factor = min(factor, 0.65)
            reasons.append("Pemantauan Hybrid Remote Policy & jejak audit aktif")

        if factor < 1.0:
            return {"mitigated": True, "factor": factor, "reason": " + ".join(dict.fromkeys(reasons))}
        return {"mitigated": False, "factor": 1.0, "reason": "Belum dimitigasi — perlu patch atau aktifkan RuntimeGuard"}

    def _calc_risk(self, severity: str, mitigated: bool = False, factor: Optional[float] = None) -> Dict[str, float]:
        base = _SEVERITY_WEIGHT.get(str(severity or "medium").lower(), 5.0)
        inherent = float(base)
        if factor is not None:
            residual = round(inherent * float(factor), 1)
        else:
            residual = round(inherent * (0.5 if mitigated else 1.0), 1)
        return {"inherent": inherent, "residual": residual}

    def generate_report(self) -> Dict[str, Any]:
        stride_mapping: Dict[str, List[Dict[str, Any]]] = {}
        risk_scores: Dict[str, Dict[str, float]] = {}
        finding_details: List[Dict[str, Any]] = []
        category_counts: Dict[str, Dict[str, int]] = {
            k: {"total": 0, "mitigated": 0, "active": 0}
            for k in _STRIDE_MAP
        }

        total_inherent = 0.0
        total_residual = 0.0
        mitigated_count = 0

        for idx, f in enumerate(self.findings):
            fid = str(f.get("id") or f.get("fix_id") or f"finding_{idx + 1}")
            if fid in stride_mapping:
                fid = f"{fid}_{idx + 1}"
            sev = str(f.get("severity") or "medium").lower()
            title = str(f.get("title") or fid)
            desc = str(f.get("description") or "")

            mapped = self._map_to_stride(f)
            mit_eval = self._evaluate_mitigation(f, mapped)
            risk = self._calc_risk(sev, mitigated=mit_eval["mitigated"], factor=mit_eval["factor"])

            stride_mapping[fid] = mapped
            risk_scores[fid] = risk
            total_inherent += risk["inherent"]
            total_residual += risk["residual"]
            if mit_eval["mitigated"]:
                mitigated_count += 1

            for entry in mapped:
                st_name = entry["stride"]
                if st_name in category_counts:
                    category_counts[st_name]["total"] += 1
                    if mit_eval["mitigated"]:
                        category_counts[st_name]["mitigated"] += 1
                    else:
                        category_counts[st_name]["active"] += 1

            finding_details.append({
                "id": fid,
                "title": title,
                "description": desc,
                "severity": sev.upper(),
                "strides": [m["stride"] for m in mapped],
                "stride_labels": [_STRIDE_ID_LABELS.get(m["stride"], m["stride"]) for m in mapped],
                "techniques": sorted({t for m in mapped for t in m["techniques"]}),
                "inherent": risk["inherent"],
                "residual": risk["residual"],
                "mitigated": mit_eval["mitigated"],
                "mitigation_reason": mit_eval["reason"],
            })

        reduction_pct = (
            round(((total_inherent - total_residual) / total_inherent) * 100.0, 2)
            if total_inherent > 0 else 0.0
        )

        self.report = {
            "generated_at": datetime.datetime.utcnow().isoformat() + "Z",
            "findings_count": len(self.findings),
            "mitigated_count": mitigated_count,
            "stride_mapping": stride_mapping,
            "risk_scores": risk_scores,
            "finding_details": finding_details,
            "category_counts": category_counts,
            "active_mitigations": self.mitigations,
            "summary": {
                "total_inherent_risk": round(total_inherent, 2),
                "total_residual_risk": round(total_residual, 2),
                "risk_reduction_percent": reduction_pct,
            },
        }
        return self.report
