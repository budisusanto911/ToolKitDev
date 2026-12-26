"""Read-only checks on an exported iOS bundle."""
import plistlib
import re
import tempfile
from collections import Counter
from pathlib import Path, PurePosixPath
from engine.ios_codesign import signing, unpack


PASS, FAIL, REVIEW, UNKNOWN, NA = ("Lolos", "Perlu tindakan", "Perlu tinjauan", "Belum terverifikasi", "Tidak berlaku")
SCOPED = ("NSAllowsLocalNetworking", "NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia")


def effective_global(info):
    ats = info.get("NSAppTransportSecurity", {})
    if not isinstance(ats, dict) or ats.get("NSAllowsArbitraryLoads") is not True:
        return False
    minimum = str(info.get("MinimumOSVersion", "")).split(".")[0]
    return not (minimum.isdigit() and int(minimum) >= 10 and any(k in ats for k in SCOPED))


def local_strings(data):
    try:
        return plistlib.loads(data)
    except Exception:
        encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        return dict(re.findall(r'"([^"]+)"\s*=\s*"((?:\\.|[^"\\])*)"\s*;', data.decode(encoding)))


def aasa_for_domain(aasa, host):
    if aasa is None:
        return None
    if isinstance(aasa.get("applinks"), dict):
        return aasa
    return aasa.get(host)


def aasa_matches(document, identifier):
    details = document["applinks"]["details"]
    for entry in details:
        if identifier in entry.get("appIDs", []):
            return True
        if entry.get("appID") == identifier:
            return True
    return identifier in document["applinks"].get("apps", [])


def validate_aasa(aasa):
    if aasa is None:
        return
    documents = [aasa] if isinstance(aasa, dict) and "applinks" in aasa else aasa.values() if isinstance(aasa, dict) else []
    if not documents:
        raise ValueError("AASA harus berisi applinks atau pemetaan domain ke AASA")
    for document in documents:
        if not isinstance(document, dict) or not isinstance(document.get("applinks"), dict):
            raise ValueError("AASA harus memuat objek applinks")
        details = document["applinks"].get("details", [])
        if not isinstance(details, list) or not all(isinstance(item, dict) for item in details):
            raise ValueError("Format applinks.details tidak sesuai")


def audit_domain(domain, config, add):
    if not isinstance(config, dict):
        add("ATS-DOMAIN", UNKNOWN, f"{domain}: konfigurasi bukan dictionary",
            f"Perbaiki entri {domain} di Info.plist > NSAppTransportSecurity > NSExceptionDomains agar berisi dictionary pengaturan domain.")
        return
    insecure = config.get("NSExceptionAllowsInsecureHTTPLoads") is True
    tls = str(config.get("NSExceptionMinimumTLSVersion", "default"))
    lowered_tls = tls in ("TLSv1.0", "TLSv1.1", "TLSv1", "1.0", "1.1")
    forward_secrecy_disabled = config.get("NSExceptionRequiresForwardSecrecy") is False
    includes = config.get("NSIncludesSubdomains") is True
    evidence = (f"{domain} | HTTP={insecure} | TLS minimum={tls} | "
                f"forward secrecy={config.get('NSExceptionRequiresForwardSecrecy', 'default')} | "
                f"subdomain={includes} | certificate transparency={config.get('NSRequiresCertificateTransparency', 'default')}")
    status = FAIL if insecure or lowered_tls or forward_secrecy_disabled else REVIEW if config else PASS
    fixes = []
    if insecure:
        fixes.append("NSExceptionAllowsInsecureHTTPLoads=true mengizinkan HTTP; periksa apakah aplikasi memakainya. "
                     "Jika akses HTTP tidak diperlukan, pastikan URL memakai HTTPS dan hapus pengecualian ini.")
    if lowered_tls:
        fixes.append(f"NSExceptionMinimumTLSVersion={tls} menurunkan batas TLS. "
                     "Pastikan server mendukung TLS 1.2 atau lebih baru, lalu hapus pengecualian versi TLS.")
    if forward_secrecy_disabled:
        fixes.append("NSExceptionRequiresForwardSecrecy=false melepas syarat forward secrecy. "
                     "Perbarui konfigurasi TLS server dan hapus pengecualian ini jika tidak diperlukan.")
    if fixes:
        fixes.append("Jika pengecualian tetap diperlukan, batasi cakupannya dan catat alasannya.")
        if insecure or lowered_tls:
            fixes.append("Pengecualian HTTP atau batas TLS yang lebih rendah memerlukan justifikasi saat peninjauan App Store.")
    elif config:
        fixes.append("Tinjau pengaturan domain ini, termasuk cakupan subdomain; pertahankan hanya yang diperlukan.")
    else:
        fixes.append("Tidak ada pengecualian ATS aktif pada entri domain ini.")
    add("ATS-DOMAIN", status, evidence,
        f"Di Info.plist > NSAppTransportSecurity > NSExceptionDomains > {domain}: " + " ".join(fixes))


def inspect_release(z, prefix, mode, aasa, distribution="unknown"):
    if mode not in ("debug", "release", "unknown"):
        raise ValueError("Mode build tidak dikenal")
    names = set(z.namelist())
    validate_aasa(aasa)
    paths = set()
    for name in names:
        if name.startswith(prefix) and not PurePosixPath(name).name.startswith("._"):
            path = PurePosixPath(name)
            paths.update(str(p) for p in (path, *path.parents) if p.suffix in (".app", ".appex", ".framework", ".dylib") and not p.name.startswith("._"))
    targets, rows = [], []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) if Path("/usr/bin/codesign").is_file() else None
        if root:
            try:
                unpack(z, root, prefix)
            except (ValueError, OSError):
                root = None
        for path in sorted(paths):
            def add(rule, status, evidence, fix):
                rows.append(dict(id="IOS-"+rule, target=path, status=status, evidence=evidence,
                                 severity="HIGH" if status == FAIL else "INFO", remediation=fix,
                                 verification="Scan ulang paket hasil ekspor pada komponen ini."))
            info = {}
            if not path.endswith(".dylib"):
                try:
                    info = plistlib.loads(z.read(path+"/Info.plist"))
                    if not isinstance(info, dict):
                        raise ValueError()
                except Exception:
                    info = {}
                    add("INFO-PLIST", UNKNOWN, "Info.plist tidak terbaca", "Periksa metadata target.")
            target = dict(path=path, kind=PurePosixPath(path).suffix[1:], bundle_id=info.get("CFBundleIdentifier"), executable=info.get("CFBundleExecutable"),
                          size_bytes=sum(z.getinfo(n).file_size for n in names if n.startswith(path + "/")) if not path.endswith(".dylib") else z.getinfo(path).file_size,
                          privacy_manifest=path + "/PrivacyInfo.xcprivacy" in names)
            targets.append(target)
            claims = signing(root / path if root else None, mode, add, distribution)
            target["signed_entitlement_keys"] = sorted(claims)
            target["signed_entitlements"] = claims
            app_id = claims.get("application-identifier")
            bundle_id = info.get("CFBundleIdentifier")
            if app_id and bundle_id:
                signed_bundle = app_id.split(".", 1)[1] if "." in app_id else ""
                add("BUNDLE-ID", PASS if signed_bundle == bundle_id else FAIL,
                    f"Bundle ID={bundle_id} | signed application-identifier={app_id}",
                    "Sesuaikan Bundle ID target dan signing.")
            team = claims.get("com.apple.developer.team-identifier")
            if team and app_id:
                add("TEAM-ID", PASS if app_id.startswith(team + ".") else FAIL,
                    f"Signed team={team} | application-identifier={app_id}",
                    "Gunakan team signing yang sesuai dengan application-identifier.")
            binary = path if path.endswith(".dylib") else path + "/" + str(info.get("CFBundleExecutable", ""))
            if binary in names and z.getinfo(binary).file_size <= 64 * 1024**2:
                hosts = set(re.findall(rb"http://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", z.read(binary)))
                for host in sorted(hosts)[:50]:
                    add("HTTP-TEXT", REVIEW, host.decode("ascii"), "Konfirmasi penggunaan URL di proyek.")
            texts = [(path+"/Info.plist", info)]
            for n in sorted(names):
                if n.startswith(path+"/") and re.fullmatch(r"[^/]+\.lproj/InfoPlist\.strings", n[len(path)+1:]):
                    try:
                        texts.append((n, local_strings(z.read(n))))
                    except Exception:
                        add("PERMISSION", UNKNOWN, n, "Periksa format terjemahan.")
            for location, entries in texts:
                for key, value in entries.items():
                    if key.startswith("NS") and key.endswith("UsageDescription"):
                        msg = str(value).strip()
                        status = PASS if msg else FAIL
                        fix = (f"Isi {key} di {location} dengan alasan spesifik: sebutkan fitur yang memakai akses ini "
                               "dan untuk apa aksesnya digunakan. Bangun ulang aplikasi, lalu periksa dialog izinnya.")
                        if not msg and location.endswith("Info.plist") and any(t.get(key) for _, t in texts[1:]):
                            status = REVIEW
                            fix = (f"Teks dasar {key} di {location} kosong, meski ada terjemahan. "
                                   "Isi teks dasar sebagai cadangan, lalu uji dialog izin pada bahasa yang didukung.")
                        if msg.lower() in ("required", "needed", "diperlukan"):
                            status = REVIEW
                            fix = (f"Ganti teks '{msg}' untuk {key} di {location} dengan alasan spesifik: "
                                   "sebutkan fitur yang meminta akses dan kegunaannya bagi pengguna.")
                        elif status == PASS:
                            fix = ("Teks tersedia. Pastikan alasannya sesuai fitur aplikasi, lalu uji dialog izin "
                                   "secara manual pada bahasa yang didukung.")
                        add("PERMISSION", status, f"{location} → {key}: {msg}", fix)
            ats = info.get("NSAppTransportSecurity", {})
            if isinstance(ats, dict):
                for k in ("NSAllowsArbitraryLoads", *SCOPED, "NSPinnedDomains"):
                    if k in ats:
                        value = ats[k]
                        status = REVIEW if value else PASS
                        guidance = "Periksa cakupan pengecualian sesuai minimum iOS."
                        if k == "NSAllowsArbitraryLoads" and value is True:
                            if effective_global(info):
                                status = FAIL
                            else:
                                status = PASS
                                guidance = "Pengaturan global diabaikan pada versi iOS yang didukung."
                        if k == "NSPinnedDomains" and isinstance(value, dict):
                            value = sorted(value)
                            status = PASS
                        add("ATS", status, f"{k}: {value}", guidance)
                exceptions = ats.get("NSExceptionDomains", {})
                for domain, config in exceptions.items() if isinstance(exceptions, dict) else ():
                    audit_domain(domain, config, add)
            for item in info.get("CFBundleURLTypes", []):
                for scheme in item.get("CFBundleURLSchemes", []):
                    common = scheme.lower() in ("login", "auth", "payment", "app")
                    fix = (f"Nama {scheme}:// bersifat umum; aplikasi lain dapat mendaftarkan scheme yang sama. "
                           "Tinjau URL masuk dan validasi host, path, serta parameternya. "
                           "Untuk tautan login atau pembayaran, pertimbangkan Universal Links.") if common else "Periksa penggunaan scheme pada target."
                    add("URL-SCHEME", REVIEW if common else PASS, scheme, fix)
            domains = [d for d in claims.get("com.apple.developer.associated-domains", []) if isinstance(d, str) and d.startswith("applinks:")]
            for domain in domains:
                host = domain[len("applinks:"):].split("?", 1)[0]
                document = None if len(domains) > 1 and isinstance(aasa, dict) and "applinks" in aasa else aasa_for_domain(aasa, host)
                identifier = claims.get("application-identifier")
                status = UNKNOWN if document is None or not identifier else PASS if aasa_matches(document, identifier) else FAIL
                add("UNIVERSAL-LINK", status, domain, "Cocokkan application-identifier dengan salinan AASA untuk domain ini.")
    counts = Counter(r["evidence"].lower() for r in rows if r["id"] == "IOS-URL-SCHEME")
    for r in rows:
        if r["id"] == "IOS-URL-SCHEME" and counts[r["evidence"].lower()] > 1:
            r["status"] = REVIEW
            r["remediation"] += " Scheme ini juga terdaftar di komponen lain pada IPA yang sama; pastikan target penerima tautan sesuai rencana."
    return dict(mode=mode, targets=targets, checks=rows, summary=dict(Counter(r["status"] for r in rows)))
