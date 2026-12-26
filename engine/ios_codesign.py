"""Verifikasi code signature dan izin iOS pada macOS."""
import plistlib
import shutil
import stat
import subprocess
import datetime
from pathlib import Path, PurePosixPath

PASS, FAIL, REVIEW, UNKNOWN, NA = ("Lolos", "Perlu tindakan", "Perlu tinjauan", "Belum terverifikasi", "Tidak berlaku")


def profile_allows(claimed, allowed):
    """A profile authorizes entitlements, including Apple wildcard prefixes."""
    for key, value in claimed.items():
        if key not in allowed:
            return key
        actual = value if isinstance(value, list) else [value]
        permitted = allowed[key] if isinstance(allowed[key], list) else [allowed[key]]
        for item in actual:
            if not any(item == pattern or
                       isinstance(item, str) and isinstance(pattern, str) and
                       pattern.endswith("*") and item.startswith(pattern[:-1])
                       for pattern in permitted):
                return key
    return None

def unpack(z, root, prefix):
    entries = [e for e in z.infolist() if e.filename.startswith(prefix)]
    if sum(e.file_size for e in entries) > 512 * 1024**2 or len(entries) > 30000:
        raise ValueError("Paket melampaui batas verifikasi signature")
    for e in entries:
        parts = PurePosixPath(e.filename)
        if parts.is_absolute() or ".." in parts.parts:
            raise ValueError("Struktur arsip tidak didukung untuk verifikasi")
        dest = root / parts
        if e.is_dir():
            dest.mkdir(exist_ok=True, parents=True)
        else:
            dest.parent.mkdir(exist_ok=True, parents=True)
            if stat.S_ISLNK(e.external_attr >> 16):
                target = z.read(e).decode("utf-8")
                if Path(target).is_absolute() or not (dest.parent / target).resolve().is_relative_to(root.resolve()):
                    raise ValueError("Symlink keluar dari paket aplikasi")
                dest.symlink_to(target)
                continue
            with dest.open("xb") as out, z.open(e) as src:
                shutil.copyfileobj(src, out)
            if e.external_attr >> 16 & 0o111:
                dest.chmod(0o700)


def signing(path, mode, add, distribution):
    if path is None:
        add("SIGNATURE", UNKNOWN, "Verifikasi lokal tidak tersedia",
            "Pindai IPA di server macOS yang memiliki codesign untuk memverifikasi tanda tangan komponen ini.")
        return {}
    try:
        def run(*args):
            return subprocess.run(args, capture_output=True, timeout=20)
        check = run("/usr/bin/codesign", "--verify", "--strict", str(path))
        if check.returncode:
            reason = check.stderr.decode(errors="replace").lower()
            status = FAIL if any(s in reason for s in ("not signed", "invalid signature", "modified", "sealed resource", "invalid resource", "code object is not signed")) else UNKNOWN
            summary = "Kode belum ditandatangani" if "not signed" in reason else "Tanda tangan atau isi paket tidak valid" if status == FAIL else "Verifikasi tanda tangan gagal dijalankan"
            if status == UNKNOWN:
                fix = "Jalankan codesign --verify --strict pada komponen ini di server macOS; periksa pesan kesalahannya, lalu pindai ulang."
            elif "not signed" in reason:
                if path.suffix in (".framework", ".dylib"):
                    fix = ("Komponen ini belum ditandatangani. Periksa penandatanganan komponen tertanam "
                           "pada target aplikasi di Xcode, lalu ekspor ulang IPA dan pindai hasil ekspornya.")
                else:
                    fix = ("Target ini belum ditandatangani. Atur Team dan signing pada target di Xcode, "
                           "ekspor ulang IPA untuk distribusi, lalu pindai hasil ekspornya. "
                           "Pada paket uji yang sengaja unsigned, temuan ini memang diharapkan.")
            else:
                fix = ("Tanda tangan tidak cocok dengan isi komponen. Periksa signing target di Xcode dan "
                       "pastikan isi paket tidak diubah setelah ditandatangani; ekspor ulang IPA dan pindai hasil ekspornya.")
            add("SIGNATURE", status, summary, fix)
            return {}
        add("SIGNATURE", PASS, "Tanda tangan terverifikasi", "Periksa kembali setelah ekspor.")
        dump = run("/usr/bin/codesign", "-d", "--entitlements", "-", "--xml", str(path))
        if dump.returncode and not dump.stdout.strip():
            raise ValueError()
        claims = plistlib.loads(dump.stdout) if dump.stdout.strip() else {}
        if path.suffix in (".app", ".appex"):
            debug = claims.get("get-task-allow") is True
            status = FAIL if debug and mode == "release" else REVIEW if debug and mode == "unknown" else PASS
            add("DEBUG", status, f"get-task-allow aktif: {debug}", "Periksa tujuan build dan signing di Xcode.")
            profile = path / "embedded.mobileprovision"
            if profile.is_file():
                cms = run("/usr/bin/security", "cms", "-D", "-i", str(profile))
                if cms.returncode:
                    raise ValueError("Profil tidak bisa diverifikasi")
                payload = plistlib.loads(cms.stdout)
                allowed = payload["Entitlements"]
                mismatch = profile_allows(claims, allowed)
                add("PROFILE", FAIL if mismatch else PASS,
                    f"Entitlement tidak diizinkan: {mismatch}" if mismatch else "Signed entitlements sesuai izin profil",
                    "Cocokkan capability dan profil target.")
                expiration = payload.get("ExpirationDate")
                if isinstance(expiration, datetime.datetime):
                    now = datetime.datetime.now(expiration.tzinfo)
                    add("PROFILE-EXPIRY", FAIL if expiration < now else PASS,
                        f"Profil berlaku hingga {expiration.isoformat()}", "Gunakan provisioning profile yang masih berlaku.")
            else:
                add("PROFILE", NA if distribution == "app-store" else UNKNOWN, "Profil tidak disertakan", "Konfirmasi asal distribusi.")
        return claims
    except (OSError, ValueError, KeyError, plistlib.InvalidFileException, subprocess.TimeoutExpired):
        add("ENTITLEMENTS", UNKNOWN, "Bukti signing tidak terbaca", "Periksa profil dan entitlements pada hasil ekspor.")
        return {}
