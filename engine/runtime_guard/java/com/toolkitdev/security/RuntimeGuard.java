package com.toolkitdev.security;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Application;
import android.content.ContentResolver;
import android.content.Context;
import android.content.DialogInterface;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.os.Debug;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.MessageQueue;
import android.os.PowerManager;
import android.os.Process;
import android.os.SystemClock;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.view.FrameMetrics;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.lang.ref.WeakReference;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ToolKitDev RuntimeGuard v2.1 — Multi-Layer Anti-Root, Anti-Frida, Anti-Zygisk & Anti-Hide RASP
 *
 * Policy:
 * - Developer Options / USB Debugging alone are ALLOWED so normal users & QA are not blocked.
 * - Strictly BLOCKS Root (Magisk, KernelSU, KSU-Next, SukiSU, APatch, SuperSU),
 *   Root Hiding & Attestation Spoofers (Shamiko, Zygisk, Zygisk-Next, ReZygisk, Hide My Applist,
 *   TrickyStore, PlayIntegrityFix), Frida (active D-Bus port probe + maps + threads + fds),
 *   LSPosed / Xposed / Inline Memory Hooking (/proc/self/smaps dirty .text),
 *   Bootloader Unlocked (Hardware TEE Key Attestation + vbmeta.digest cross-check),
 *   SELinux Permissive, Active Debugger/Tracer (TracerPid), and Emulators.
 */
public class RuntimeGuard {

    private static final String TAG = "ToolKitDevGuard";
    private static final String PERF_TAG = "ToolKitDevPerf";
    private static final String CONFIG_ASSET = "tkd_guard_config.json";
    private static final String PREFS_NAME = "tkd_guard_v3_prefs";

    /* Bitmask flags synchronized with native tkdguard.c */
    public static final int FLAG_ROOT_BINARY     = 1 << 0;
    public static final int FLAG_ROOT_MOUNT      = 1 << 1;
    public static final int FLAG_HIDDEN_ROOT_APP = 1 << 2;
    public static final int FLAG_BOOTLOADER_PROP = 1 << 3;
    public static final int FLAG_HOOK_FRAMEWORK  = 1 << 4;
    public static final int FLAG_DEBUGGER_TRACER = 1 << 5;
    public static final int FLAG_EMULATOR        = 1 << 6;
    public static final int FLAG_SELINUX_TAMPER  = 1 << 7;
    public static final int FLAG_MEMORY_HOOK     = 1 << 8;
    public static final int FLAG_FRIDA_ACTIVE    = 1 << 9;
    public static final int FLAG_USB_DEBUG       = 1 << 10;
    public static final int FLAG_DEV_OPTIONS     = 1 << 11;

    private static final int POLICY_DEFAULT_MASK = 0x03FF; // Core ON, USB Debug & Dev Options opt-in
    private static final long DEFAULT_SCAN_COOLDOWN_MS = 60000L;
    private static final long REMOTE_POLICY_REFRESH_MS = 15L * 60L * 1000L;
    private static final long FRAME_SAMPLE_WINDOW_MS = 15000L;
    private static final long SLOW_SCAN_BACKOFF_THRESHOLD_MS = 250L;
    private static final long POST_FIRST_FRAME_SETTLE_MS = 1800L;
    private static final long HEADLESS_FALLBACK_DELAY_MS = 3500L;

    /* Lazy-loaded native state (loaded off Main Thread to keep cold start < 1ms) */
    private static volatile boolean sNativeLoadAttempted = false;
    private static volatile boolean sNativeLoaded = false;
    private static volatile boolean sInstalled = false;
    private static volatile boolean sConfigLoaded = false;
    private static volatile boolean sAttestationChecked = false;
    private static volatile String sCachedAttestationThreat = null;
    private static volatile boolean sKillScheduled = false;
    private static volatile int sDialogShownActivityHash = 0;

    /* Dynamic Policy & Whitelist State */
    private static volatile int sPolicyMask = POLICY_DEFAULT_MASK;
    private static volatile boolean sCheckTeeAttestation = true;
    private static volatile String sEnforcementMode = "enforce"; // enforce | warn | monitor
    private static volatile long sScanCooldownMs = DEFAULT_SCAN_COOLDOWN_MS;
    private static volatile int sWhitelistAllowMask = 0x0FFF;
    private static final Set<String> sWhitelistedDeviceHashes = new HashSet<String>();
    private static final Set<String> sWhitelistedUserIds = new HashSet<String>();
    private static volatile String sCurrentUserId = "";
    private static volatile String sDeviceHash = "";
    private static volatile String sRawAndroidId = "";
    private static volatile long sLastRemoteFetchElapsedMs = 0L;
    private static volatile Window.OnFrameMetricsAvailableListener sFrameListener = null;
    private static volatile String sRemotePolicyUrl = "";
    private static volatile String sTelemetryUrl = "";
    private static volatile boolean sPerfMonitorEnabled = true;

    /* Async Worker & Scan Cache */
    private static final AtomicBoolean sScanInFlight = new AtomicBoolean(false);
    private static volatile long sLastDeepScanElapsedMs = 0L;
    private static volatile String sLastThreatResult = null;
    private static volatile WeakReference<Activity> sCurrentActivityRef = new WeakReference<Activity>(null);
    private static volatile Context sAppContext = null;

    /* Zero-Jank Startup & Performance Telemetry */
    private static volatile long sInstallStartElapsedMs = 0L;
    private static volatile long sGuardInitMainThreadMs = 0L;
    private static volatile long sColdStartMs = -1L;
    private static volatile long sLastScanDurationMs = 0L;
    private static final AtomicBoolean sFirstFrameCaptured = new AtomicBoolean(false);
    private static final AtomicBoolean sColdStartSettled = new AtomicBoolean(false);
    private static final AtomicBoolean sInitialScanScheduled = new AtomicBoolean(false);
    private static final AtomicBoolean sColdStartTelemetrySent = new AtomicBoolean(false);
    private static final AtomicInteger sTotalFrames = new AtomicInteger(0);
    private static final AtomicInteger sJankFrames = new AtomicInteger(0);
    private static final AtomicInteger sFrozenFrames = new AtomicInteger(0);
    private static volatile HandlerThread sFrameMetricsThread = null;
    private static volatile Handler sFrameMetricsHandler = null;
    private static volatile long sLastTelemetryPushElapsedMs = 0L;
    private static volatile ExecutorService sGuardExecutor = null;

    private static ExecutorService getGuardExecutor() {
        if (sGuardExecutor != null) return sGuardExecutor;
        synchronized (RuntimeGuard.class) {
            if (sGuardExecutor == null) {
                sGuardExecutor = Executors.newSingleThreadExecutor(new ThreadFactory() {
                    @Override
                    public Thread newThread(final Runnable r) {
                        Thread t = new Thread(new Runnable() {
                            @Override
                            public void run() {
                                try {
                                    Process.setThreadPriority(Process.THREAD_PRIORITY_LOWEST);
                                } catch (Throwable ignored) {}
                                r.run();
                            }
                        }, "tkd-guard-bg");
                        t.setDaemon(true);
                        t.setPriority(Thread.MIN_PRIORITY);
                        return t;
                    }
                });
            }
            return sGuardExecutor;
        }
    }

    private static synchronized void ensureNativeLoaded() {
        if (sNativeLoadAttempted) return;
        sNativeLoadAttempted = true;
        try {
            System.loadLibrary("tkdguard");
            sNativeLoaded = true;
        } catch (Throwable t) {
            sNativeLoaded = false;
            Log.e(TAG, "Native guard load failed: " + t.getMessage());
        }
    }

    private static native int nativeScan();
    private static native int nativeScanWithPolicy(int policyMask);
    private static native int nativeFastCheck();
    private static native String nativeScanDetails();
    private static native String nativeReadPerfSnapshot();
    private static native String nativeGetProp(String key);
    private static native void nativeHardTerminate();

    private static boolean fileExists(String path) {
        try {
            return new File(path).exists();
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean hasPackage(Context ctx, String pkg) {
        if (ctx == null || pkg == null) return false;
        try {
            ctx.getPackageManager().getPackageInfo(pkg, 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String getProp(String key) {
        if (sNativeLoaded) {
            try {
                String v = nativeGetProp(key);
                if (v != null && v.length() > 0) return v.trim();
            } catch (Throwable ignored) {}
        }
        BufferedReader br = null;
        try {
            java.lang.Process p = Runtime.getRuntime().exec(new String[]{"getprop", key});
            br = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line = br.readLine();
            if (line != null) return line.trim();
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return "";
    }

    private static String toHexLower(byte[] bytes) {
        if (bytes == null) return "";
        char[] hex = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = hex[v >>> 4];
            out[i * 2 + 1] = hex[v & 0x0F];
        }
        return new String(out);
    }

    private static boolean isAllZero(byte[] bytes) {
        if (bytes == null || bytes.length == 0) return true;
        for (byte b : bytes) {
            if (b != 0) return false;
        }
        return true;
    }

    /* ---------------- Layer 1: Java Root / Binary / Mount Fallback ---------------- */

    public static boolean isDeviceRooted() {
        String[] paths = new String[]{
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/vendor/bin/su",
            "/data/local/xbin/su",
            "/system/app/Superuser.apk",
            "/sbin/.magisk",
            "/debug_ramdisk/.magisk",
            "/data/adb/magisk",
            "/data/adb/ksu",
            "/data/adb/apatch"
        };
        for (String p : paths) {
            if (fileExists(p)) return true;
        }

        if (Build.TAGS != null && Build.TAGS.contains("test-keys")) {
            return true;
        }

        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/self/mounts"));
            String line;
            while ((line = br.readLine()) != null) {
                String lower = line.toLowerCase();
                if (lower.contains("magisk") || lower.contains("kernelsu")
                        || lower.contains("apatch") || lower.contains("debug_ramdisk")
                        || lower.contains("core/mirror") || lower.contains("/data/adb/modules")
                        || lower.contains("shamiko") || lower.contains("susfs")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return false;
    }

    public static boolean isMagiskOrRootAppInstalled(Context ctx) {
        String[] pkgs = new String[]{
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "io.github.huskydg.magisk",
            "com.topjohnwu.magisk.alpha",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.sukisu.ultra",
            "io.github.a13e300.ksuwebui",
            "me.bmax.apatch",
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "org.meowcat.edxposed.manager",
            "de.robv.android.xposed.installer",
            "com.solohsu.android.edxp.manager",
            "net.accelf.devoptshide",
            "com.accelforce.devoptshide",
            "com.tsng.hidemyapplist",
            "com.google.android.hmal",
            "icu.nullptr.hidemyapplist",
            "io.github.chankyin.bootloaderspoofer",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "com.noshufou.android.su",
            "com.thirdparty.superuser",
            "ru.aaaaaccg.installer",
            "com.chelpus.lackypatch",
            "com.dimonvideo.luckypatcher",
            "net.jolivier.cert.Importer"
        };
        for (String pkg : pkgs) {
            if (hasPackage(ctx, pkg)) return true;
        }

        String vb = getProp("ro.boot.verifiedbootstate");
        if ("orange".equalsIgnoreCase(vb) || "yellow".equalsIgnoreCase(vb) || "red".equalsIgnoreCase(vb)) {
            return true;
        }
        if ("0".equals(getProp("ro.boot.flash.locked"))) return true;
        if ("unlocked".equalsIgnoreCase(getProp("ro.boot.vbmeta.device_state"))) return true;
        if ("1".equals(getProp("ro.boot.warranty_bit")) || "1".equals(getProp("ro.warranty_bit"))) return true;

        return false;
    }

    /* ---------------- Layer 2: Hardware-Backed Key Attestation (TEE + Anti-TrickyStore) ---------------- */

    private static String checkHardwareKeyAttestation(Context ctx) {
        if (sAttestationChecked) {
            return sCachedAttestationThreat;
        }
        if (Build.VERSION.SDK_INT < 24) {
            sAttestationChecked = true;
            return null;
        }

        // Boot-session cache: bootloader & hardware keybox cannot change without a device reboot.
        // Saves 150-800ms of TEE/StrongBox IPC on every subsequent cold start within the same boot!
        int bootCount = -1;
        SharedPreferences sp = null;
        if (ctx != null) {
            try {
                bootCount = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.BOOT_COUNT, -1);
                sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
                if (bootCount > 0 && sp.getInt("tee_checked_boot", -2) == bootCount) {
                    String cachedThreat = sp.getString("tee_cached_threat", "");
                    sCachedAttestationThreat = (cachedThreat != null && cachedThreat.length() > 0) ? cachedThreat : null;
                    sAttestationChecked = true;
                    return sCachedAttestationThreat;
                }
            } catch (Throwable ignored) {}
        }

        String alias = "tkd_att_" + (System.nanoTime() & 0xFFFFL);
        KeyStore ks = null;
        try {
            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                    alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(nonce)
                    .build();
            kpg.initialize(spec);
            kpg.generateKeyPair();

            ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            Certificate[] chain = ks.getCertificateChain(alias);
            if (chain == null || chain.length < 2) {
                Log.w(TAG, "KeyAttestation chain unavailable/short (len=" + (chain == null ? 0 : chain.length) + ")");
                sAttestationChecked = true;
                return null;
            }

            // 1. Verify cryptographic chain integrity & reject AOSP software/fake keyboxes
            for (int i = 0; i < chain.length; i++) {
                if (chain[i] instanceof X509Certificate) {
                    X509Certificate x = (X509Certificate) chain[i];
                    String subj = x.getSubjectX500Principal() != null ? x.getSubjectX500Principal().getName() : "";
                    String iss = x.getIssuerX500Principal() != null ? x.getIssuerX500Principal().getName() : "";
                    String lowSubj = subj.toLowerCase();
                    String lowIss = iss.toLowerCase();
                    if (lowSubj.contains("software attestation") || lowIss.contains("software attestation")
                            || lowSubj.contains("aosp") || lowIss.contains("aosp")
                            || lowSubj.contains("tricky") || lowIss.contains("tricky")) {
                        sCachedAttestationThreat = "Keystore Software Attestation / Fake Keybox terdeteksi (TEE tidak valid)";
                        sAttestationChecked = true;
                        return sCachedAttestationThreat;
                    }
                }
                if (i + 1 < chain.length) {
                    try {
                        chain[i].verify(chain[i + 1].getPublicKey());
                    } catch (Throwable verifyErr) {
                        sCachedAttestationThreat = "Integritas sertifikat Hardware Attestation tidak valid (TrickyStore / Keybox spoofing)";
                        sAttestationChecked = true;
                        return sCachedAttestationThreat;
                    }
                }
            }

            // 2. Parse ASN.1 KeyDescription extension (OID 1.3.6.1.4.1.11129.2.1.17)
            if (chain[0] instanceof X509Certificate) {
                byte[] extBytes = ((X509Certificate) chain[0]).getExtensionValue("1.3.6.1.4.1.11129.2.1.17");
                if (extBytes != null && extBytes.length > 8) {
                    String vbmetaDigest = getProp("ro.boot.vbmeta.digest");
                    String err = parseKeyAttestationExtension(extBytes, nonce, vbmetaDigest, Build.VERSION.SDK_INT);
                    if (err != null) {
                        sCachedAttestationThreat = err;
                        sAttestationChecked = true;
                        return err;
                    }
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "KeyAttestation skipped/failed: " + t.getClass().getSimpleName() + ": " + t.getMessage());
        } finally {
            if (ks != null) {
                try { ks.deleteEntry(alias); } catch (Throwable ignored) {}
            }
        }
        if (sp != null && bootCount > 0) {
            try {
                sp.edit()
                        .putInt("tee_checked_boot", bootCount)
                        .putString("tee_cached_threat", sCachedAttestationThreat == null ? "" : sCachedAttestationThreat)
                        .apply();
            } catch (Throwable ignored) {}
        }
        sAttestationChecked = true;
        return null;
    }

    /** Minimal zero-dependency DER TLV parser for Android Key Attestation OID 1.3.6.1.4.1.11129.2.1.17 */
    private static final class DerElement {
        int tagClass;
        boolean constructed;
        int tagNumber;
        int valStart;
        int valLen;
        int nextPos;
    }

    private static DerElement readDer(byte[] data, int pos, int limit) {
        if (pos >= limit) return null;
        int first = data[pos++] & 0xFF;
        DerElement el = new DerElement();
        el.tagClass = (first >> 6) & 0x03;
        el.constructed = (first & 0x20) != 0;
        int tagNum = first & 0x1F;
        if (tagNum == 0x1F) {
            tagNum = 0;
            int guard = 0;
            while (pos < limit && guard++ < 5) {
                int b = data[pos++] & 0xFF;
                tagNum = (tagNum << 7) | (b & 0x7F);
                if ((b & 0x80) == 0) break;
            }
        }
        el.tagNumber = tagNum;
        if (pos >= limit) return null;

        int lenByte = data[pos++] & 0xFF;
        int len;
        if ((lenByte & 0x80) == 0) {
            len = lenByte;
        } else {
            int numBytes = lenByte & 0x7F;
            if (numBytes == 0 || numBytes > 4 || pos + numBytes > limit) return null;
            len = 0;
            for (int i = 0; i < numBytes; i++) {
                len = (len << 8) | (data[pos++] & 0xFF);
            }
        }
        if (len < 0 || pos + len > limit) return null;
        el.valStart = pos;
        el.valLen = len;
        el.nextPos = pos + len;
        return el;
    }

    private static int readDerInt(byte[] data, DerElement el) {
        int val = 0;
        for (int i = 0; i < el.valLen; i++) {
            val = (val << 8) | (data[el.valStart + i] & 0xFF);
        }
        return val;
    }

    static String parseKeyAttestationExtension(byte[] extValue, byte[] expectedNonce, String vbmetaDigestProp, int sdkInt) {
        DerElement outerOctet = readDer(extValue, 0, extValue.length);
        if (outerOctet == null || outerOctet.tagNumber != 4) return null;

        DerElement seq = readDer(extValue, outerOctet.valStart, outerOctet.valStart + outerOctet.valLen);
        if (seq == null || !seq.constructed || seq.tagNumber != 16) return null;

        int cur = seq.valStart;
        int end = seq.valStart + seq.valLen;
        List<DerElement> fields = new ArrayList<DerElement>();
        while (cur < end && fields.size() < 10) {
            DerElement f = readDer(extValue, cur, end);
            if (f == null) break;
            fields.add(f);
            cur = f.nextPos;
        }
        if (fields.size() < 8) return null;

        // Field 1: attestationSecurityLevel (0=Software, 1=TEE, 2=StrongBox)
        int attLevel = readDerInt(extValue, fields.get(1));
        if (attLevel == 0 && sdkInt >= 29) {
            return "Software-Only Key Attestation terdeteksi (TEE dibypass / Fake Keybox)";
        }

        // Field 4: attestationChallenge (OCTET STRING)
        DerElement challengeEl = fields.get(4);
        if (challengeEl.valLen != expectedNonce.length) {
            return "Challenge Hardware Attestation tidak cocok (Spoofing terdeteksi)";
        }
        byte[] gotNonce = Arrays.copyOfRange(extValue, challengeEl.valStart, challengeEl.valStart + challengeEl.valLen);
        if (!Arrays.equals(gotNonce, expectedNonce)) {
            return "Challenge Hardware Attestation dimanipulasi (Spoofing terdeteksi)";
        }

        // Field 7: teeEnforced AuthorizationList (and fallback Field 6: softwareEnforced)
        String teeResult = inspectAuthorizationListForRootOfTrust(extValue, fields.get(7), vbmetaDigestProp);
        if (teeResult != null) return teeResult;

        String swResult = inspectAuthorizationListForRootOfTrust(extValue, fields.get(6), vbmetaDigestProp);
        if (swResult != null) return swResult;

        return null;
    }

    private static String inspectAuthorizationListForRootOfTrust(byte[] data, DerElement authList, String vbmetaDigestProp) {
        if (authList == null || !authList.constructed) return null;
        int cur = authList.valStart;
        int end = authList.valStart + authList.valLen;
        while (cur < end) {
            DerElement entry = readDer(data, cur, end);
            if (entry == null) break;
            cur = entry.nextPos;
            // Context-specific constructed tag [704] = RootOfTrust
            if (entry.tagClass == 2 && entry.tagNumber == 704) {
                DerElement rotSeq = readDer(data, entry.valStart, entry.valStart + entry.valLen);
                if (rotSeq == null || !rotSeq.constructed) return null;
                int rc = rotSeq.valStart;
                int re = rotSeq.valStart + rotSeq.valLen;
                List<DerElement> rotFields = new ArrayList<DerElement>();
                while (rc < re && rotFields.size() < 6) {
                    DerElement rf = readDer(data, rc, re);
                    if (rf == null) break;
                    rotFields.add(rf);
                    rc = rf.nextPos;
                }
                if (rotFields.size() >= 3) {
                    DerElement vbKeyEl = rotFields.get(0);
                    byte[] vbKey = Arrays.copyOfRange(data, vbKeyEl.valStart, vbKeyEl.valStart + vbKeyEl.valLen);
                    DerElement lockedEl = rotFields.get(1);
                    boolean deviceLocked = lockedEl.valLen > 0 && (data[lockedEl.valStart] != 0);
                    int bootState = readDerInt(data, rotFields.get(2));

                    if (!deviceLocked) {
                        return "Bootloader Unlocked terdeteksi langsung dari Hardware TEE Keystore";
                    }
                    if (bootState != 0) {
                        return "Verified Boot tidak terverifikasi pada Hardware TEE (state=" + bootState + ")";
                    }
                    // Anti-TrickyStore check #1: genuine locked TEE never has an empty or all-zero verifiedBootKey
                    if (isAllZero(vbKey)) {
                        return "Hardware Attestation dipalsukan (TrickyStore / verifiedBootKey kosong/nol)";
                    }
                    // Anti-TrickyStore check #2: compare TEE verifiedBootHash against kernel ro.boot.vbmeta.digest
                    if (rotFields.size() >= 4) {
                        DerElement vbHashEl = rotFields.get(3);
                        byte[] vbHash = Arrays.copyOfRange(data, vbHashEl.valStart, vbHashEl.valStart + vbHashEl.valLen);
                        if (vbHash.length > 0 && isAllZero(vbHash)) {
                            return "Hardware Attestation dipalsukan (TrickyStore / verifiedBootHash nol)";
                        }
                        if (vbHash.length == 32 && vbmetaDigestProp != null) {
                            String propHex = vbmetaDigestProp.trim().toLowerCase();
                            if (propHex.length() == 64 && !propHex.equals("0000000000000000000000000000000000000000000000000000000000000000")) {
                                String teeHashHex = toHexLower(vbHash);
                                if (!propHex.equals(teeHashHex)) {
                                    return "Manipulasi Hardware Attestation terdeteksi (TrickyStore / vbmeta.digest tidak cocok dengan TEE)";
                                }
                            }
                        }
                    }
                }
            }
        }
        return null;
    }

    /* ---------------- Layer 3: ART / LSPosed / Xposed / Frida Hook Detection ---------------- */

    private static boolean isPureJavaMethodHooked() {
        try {
            Method m1 = Settings.Global.class.getDeclaredMethod(
                    "getInt", ContentResolver.class, String.class, int.class);
            if (Modifier.isNative(m1.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Method m1b = Settings.Global.class.getDeclaredMethod(
                    "getInt", ContentResolver.class, String.class);
            if (Modifier.isNative(m1b.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Method m2 = Settings.Global.class.getDeclaredMethod(
                    "getString", ContentResolver.class, String.class);
            if (Modifier.isNative(m2.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Method m3 = Settings.Secure.class.getDeclaredMethod(
                    "getInt", ContentResolver.class, String.class, int.class);
            if (Modifier.isNative(m3.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Method m3b = Settings.Secure.class.getDeclaredMethod(
                    "getString", ContentResolver.class, String.class);
            if (Modifier.isNative(m3b.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Method m4 = File.class.getDeclaredMethod("exists");
            if (Modifier.isNative(m4.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Method m4b = Runtime.class.getDeclaredMethod("exec", String.class);
            if (Modifier.isNative(m4b.getModifiers())) return true;
        } catch (Throwable ignored) {}
        try {
            Class<?> apm = Class.forName("android.app.ApplicationPackageManager");
            Method m5 = apm.getDeclaredMethod("getPackageInfo", String.class, int.class);
            if (Modifier.isNative(m5.getModifiers())) return true;
        } catch (Throwable ignored) {}
        return false;
    }

    public static boolean isHookFrameworkDetected() {
        if (isPureJavaMethodHooked()) return true;

        try {
            StackTraceElement[] frames = new Throwable().getStackTrace();
            if (frames != null) {
                for (StackTraceElement el : frames) {
                    String cn = el.getClassName();
                    if (cn != null) {
                        String low = cn.toLowerCase();
                        if (low.contains("xposed") || low.contains("lsposed")
                                || low.contains("lsphooker") || low.contains("edhooker")
                                || low.contains("substrate") || low.contains("frida")) {
                            return true;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}

        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/self/maps"));
            String line;
            while ((line = br.readLine()) != null) {
                String low = line.toLowerCase();
                if (low.contains("frida-agent") || low.contains("frida-server")
                        || low.contains("gumjs") || low.contains("libfrida")
                        || low.contains("libzygisk") || low.contains("lsposed")
                        || low.contains("lsplant") || low.contains("edxposed")
                        || low.contains("riru") || low.contains("substrate")
                        || low.contains("libgadget") || low.contains("shamiko")
                        || low.contains("devoptshide") || low.contains("hidemyapplist")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }

        BufferedReader br2 = null;
        try {
            br2 = new BufferedReader(new FileReader("/proc/net/tcp"));
            String line;
            while ((line = br2.readLine()) != null) {
                if (line.contains(":69A2") || line.contains("27042")) {
                    return true;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (br2 != null) {
                try { br2.close(); } catch (Throwable ignored) {}
            }
        }

        String[] hookClasses = new String[]{
            "de.robv.android.xposed.XposedBridge",
            "de.robv.android.xposed.XC_MethodHook",
            "org.lsposed.lspd.core.Main",
            "com.saurik.substrate.MS$2"
        };
        for (String hc : hookClasses) {
            try {
                Class.forName(hc);
                return true;
            } catch (Throwable ignored) {}
        }
        return false;
    }

    public static boolean isEmulatorDetected() {
        String[] emuPaths = new String[] {
            "/dev/qemu_pipe",
            "/dev/socket/qemud",
            "/dev/goldfish_pipe",
            "/sys/qemu_trace",
            "/dev/socket/genyd",
            "/dev/vboxguest",
            "/dev/mumu_pipe",
            "/dev/waydroid_pipe",
            "/system/bin/nox-prop",
            "/system/bin/microvirt-prop",
            "/system/lib64/libndk_translation.so",
            "/system/lib/libhoudini.so"
        };
        for (String p : emuPaths) {
            if (fileExists(p)) return true;
        }
        String[] buildFields = new String[] {
            Build.FINGERPRINT,
            Build.HARDWARE,
            Build.MODEL,
            Build.MANUFACTURER,
            Build.BRAND,
            Build.DEVICE,
            Build.PRODUCT,
            Build.BOARD
        };
        String[] emuTokens = new String[] {
            "goldfish", "ranchu", "qemu", "sdk_gphone", "generic_x86",
            "vbox86", "nox", "genymotion", "bluestacks", "ldplayer",
            "memu", "mumu", "microvirt", "waydroid", "cuttlefish",
            "vsoc_", "emulator", "android sdk built for", "windows subsystem for android"
        };
        for (String field : buildFields) {
            if (field == null) continue;
            String low = field.toLowerCase();
            for (String tok : emuTokens) {
                if (low.contains(tok)) return true;
            }
        }
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/tty/drivers"));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.toLowerCase().contains("goldfish")) return true;
            }
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return false;
    }

    public static boolean isTracerOrDebuggerAttached() {
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) return true;
        BufferedReader br = null;
        try {
            br = new BufferedReader(new FileReader("/proc/self/status"));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("TracerPid:")) {
                    String pid = line.substring(10).trim();
                    if (!"0".equals(pid)) return true;
                    break;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) {}
            }
        }
        return false;
    }

    /* ---------------- Policy, Whitelist & USB Debugging / Dev Options ---------------- */

    public static void setCurrentUserId(String userId) {
        sCurrentUserId = (userId == null) ? "" : userId.trim();
        sLastDeepScanElapsedMs = 0L; // Force refresh on next check
    }

    public static String getDeviceHash(Context ctx) {
        if (sDeviceHash != null && sDeviceHash.length() > 0) return sDeviceHash;
        if (ctx == null) return "";
        try {
            String androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (androidId == null) androidId = "";
            sRawAndroidId = androidId.toLowerCase();
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(androidId.getBytes("UTF-8"));
            sDeviceHash = toHexLower(digest);
            return sDeviceHash;
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static boolean isCurrentDeviceOrUserWhitelisted(Context ctx) {
        if (sCurrentUserId != null && sCurrentUserId.length() > 0) {
            synchronized (sWhitelistedUserIds) {
                if (sWhitelistedUserIds.contains(sCurrentUserId)) {
                    return true;
                }
            }
        }
        if (ctx != null) {
            String hash = getDeviceHash(ctx);
            String rawId = sRawAndroidId; // cached: no Settings IPC on hot path
            synchronized (sWhitelistedDeviceHashes) {
                if ((hash.length() > 0 && sWhitelistedDeviceHashes.contains(hash))
                        || (rawId.length() > 0 && sWhitelistedDeviceHashes.contains(rawId))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static int getEffectivePolicyMask(Context ctx) {
        int mask = sPolicyMask;
        if (isCurrentDeviceOrUserWhitelisted(ctx)) {
            mask = mask & (~sWhitelistAllowMask);
        }
        return mask;
    }

    public static boolean isUsbDebuggingEnabled(Context ctx) {
        if (ctx == null) return false;
        try {
            ContentResolver cr = ctx.getContentResolver();
            int adb = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0);
            if (adb == 1) return true;
            if (Build.VERSION.SDK_INT >= 30) {
                int wifiAdb = Settings.Global.getInt(cr, "adb_wifi_enabled", 0);
                if (wifiAdb == 1) return true;
            }
        } catch (Throwable ignored) {}
        return false;
    }

    public static boolean isDeveloperOptionsEnabled(Context ctx) {
        if (ctx == null) return false;
        try {
            ContentResolver cr = ctx.getContentResolver();
            int dev = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0);
            if (dev == 1) return true;
        } catch (Throwable ignored) {}
        return false;
    }

    private static synchronized void loadEmbeddedConfigOnce(Context ctx) {
        if (sConfigLoaded || ctx == null) return;
        sConfigLoaded = true;
        InputStream is = null;
        try {
            is = ctx.getAssets().open(CONFIG_ASSET);
            BufferedReader br = new BufferedReader(new InputStreamReader(is, "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line);
            }
            applyPolicyJson(sb.toString());
        } catch (Throwable ignored) {
            // Optional asset; defaults remain active
        } finally {
            if (is != null) {
                try { is.close(); } catch (Throwable ignored) {}
            }
        }

        // Apply cached remote policy if available
        try {
            SharedPreferences sp = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
            String cached = sp.getString("remote_policy_json", "");
            if (cached != null && cached.length() > 2) {
                applyPolicyJson(cached);
            }
        } catch (Throwable ignored) {}
    }

    private static void applyPolicyJson(String jsonStr) {
        if (jsonStr == null || jsonStr.length() < 2) return;
        try {
            JSONObject obj = new JSONObject(jsonStr);
            if (obj.has("policy_mask")) {
                sPolicyMask = obj.optInt("policy_mask", sPolicyMask);
            }
            if (obj.has("check_tee_attestation")) {
                sCheckTeeAttestation = obj.optBoolean("check_tee_attestation", sCheckTeeAttestation);
            }
            if (obj.has("mode")) {
                String m = obj.optString("mode", "enforce").trim().toLowerCase();
                if ("enforce".equals(m) || "warn".equals(m) || "monitor".equals(m)) {
                    sEnforcementMode = m;
                }
            }
            if (obj.has("scan_cooldown_ms")) {
                long cd = obj.optLong("scan_cooldown_ms", DEFAULT_SCAN_COOLDOWN_MS);
                if (cd >= 5000L && cd <= 600000L) sScanCooldownMs = cd;
            }
            if (obj.has("whitelist_allow_mask")) {
                sWhitelistAllowMask = obj.optInt("whitelist_allow_mask", sWhitelistAllowMask);
            }
            if (obj.has("remote_policy_url")) {
                String u = obj.optString("remote_policy_url", "").trim();
                if (u.length() > 0) sRemotePolicyUrl = u;
            }
            if (obj.has("telemetry_url")) {
                String u = obj.optString("telemetry_url", "").trim();
                if (u.length() > 0) sTelemetryUrl = u;
            }
            if (obj.has("perf_monitor_enabled")) {
                sPerfMonitorEnabled = obj.optBoolean("perf_monitor_enabled", true);
            }
            if (obj.optBoolean("bypass", false)) {
                sPolicyMask = 0;
            }
            if (obj.has("whitelisted") && !obj.optBoolean("whitelisted", false)) {
                synchronized (sWhitelistedDeviceHashes) {
                    sWhitelistedDeviceHashes.clear();
                }
                synchronized (sWhitelistedUserIds) {
                    sWhitelistedUserIds.clear();
                }
            }
            if (obj.has("whitelist_device_hashes")) {
                JSONArray devArr = obj.optJSONArray("whitelist_device_hashes");
                synchronized (sWhitelistedDeviceHashes) {
                    sWhitelistedDeviceHashes.clear();
                    if (devArr != null) {
                        for (int i = 0; i < devArr.length(); i++) {
                            String v = devArr.optString(i, "").trim().toLowerCase();
                            if (v.length() > 0) sWhitelistedDeviceHashes.add(v);
                        }
                    }
                }
            }
            if (obj.has("whitelist_user_ids")) {
                JSONArray usrArr = obj.optJSONArray("whitelist_user_ids");
                synchronized (sWhitelistedUserIds) {
                    sWhitelistedUserIds.clear();
                    if (usrArr != null) {
                        for (int i = 0; i < usrArr.length(); i++) {
                            String v = usrArr.optString(i, "").trim();
                            if (v.length() > 0) sWhitelistedUserIds.add(v);
                        }
                    }
                }
            }
        } catch (Throwable t) {
            Log.w(TAG, "Policy JSON parse skipped: " + t.getMessage());
        }
    }

    private static void fetchRemotePolicySync(Context ctx) {
        if (ctx == null || sRemotePolicyUrl == null || sRemotePolicyUrl.length() < 8) return;
        long nowMs = SystemClock.elapsedRealtime();
        if (sLastRemoteFetchElapsedMs > 0L && (nowMs - sLastRemoteFetchElapsedMs) < REMOTE_POLICY_REFRESH_MS) return;
        sLastRemoteFetchElapsedMs = nowMs;
        HttpURLConnection conn = null;
        try {
            String devHash = getDeviceHash(ctx);
            String sep = sRemotePolicyUrl.contains("?") ? "&" : "?";
            String fullUrl = sRemotePolicyUrl + sep
                    + "device_hash=" + URLEncoder.encode(devHash, "UTF-8")
                    + "&user_id=" + URLEncoder.encode(sCurrentUserId == null ? "" : sCurrentUserId, "UTF-8")
                    + "&pkg=" + URLEncoder.encode(ctx.getPackageName(), "UTF-8");
            conn = (HttpURLConnection) new URL(fullUrl).openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(2000);
            conn.setReadTimeout(2000);
            conn.setUseCaches(false);
            if (conn.getResponseCode() == 200) {
                BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), "UTF-8"));
                StringBuilder sb = new StringBuilder();
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
                br.close();
                String body = sb.toString();
                if (body.startsWith("{")) {
                    applyPolicyJson(body);
                    ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                            .edit().putString("remote_policy_json", body).apply();
                }
            }
        } catch (Throwable ignored) {
            // Silent fail: offline-first guarantee
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /* ---------------- Zero-Jank Startup & Device Performance Monitor ---------------- */

    private static void ensureFrameMetricsThread() {
        if (sFrameMetricsHandler != null) return;
        synchronized (RuntimeGuard.class) {
            if (sFrameMetricsHandler == null) {
                HandlerThread ht = new HandlerThread("tkd-perf-metrics", Process.THREAD_PRIORITY_BACKGROUND);
                ht.setDaemon(true);
                ht.start();
                sFrameMetricsThread = ht;
                sFrameMetricsHandler = new Handler(ht.getLooper());
            }
        }
    }

    private static void captureColdStartOnFirstFrame(final Activity activity) {
        if (activity == null || sFirstFrameCaptured.get()) return;
        try {
            Window w = activity.getWindow();
            if (w == null) return;
            final View decor = w.getDecorView();
            if (decor == null) return;
            decor.post(new Runnable() {
                @Override
                public void run() {
                    if (sFirstFrameCaptured.compareAndSet(false, true)) {
                        long now = SystemClock.elapsedRealtime();
                        long base = sInstallStartElapsedMs;
                        if (Build.VERSION.SDK_INT >= 24) {
                            try {
                                long procStart = Process.getStartElapsedRealtime();
                                if (procStart > 0 && procStart <= now) {
                                    base = procStart;
                                }
                            } catch (Throwable ignored) {}
                        }
                        sColdStartMs = (base > 0 && now >= base) ? (now - base) : 0L;

                        // Attach lightweight 15s frame metrics AFTER first frame so HandlerThread creation never touches cold start
                        attachFrameMetricsMonitor(activity);

                        // Defer first deep security scan until MainLooper is idle + settle window (zero cold-start contention!)
                        final Context appCtx = activity.getApplicationContext();
                        Looper.myQueue().addIdleHandler(new MessageQueue.IdleHandler() {
                            @Override
                            public boolean queueIdle() {
                                new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
                                    @Override
                                    public void run() {
                                        sColdStartSettled.set(true);
                                        scheduleAsyncSecurityCheck(appCtx, true);
                                    }
                                }, POST_FIRST_FRAME_SETTLE_MS);
                                return false;
                            }
                        });
                    }
                }
            });
        } catch (Throwable ignored) {}
    }

    private static void attachFrameMetricsMonitor(final Activity activity) {
        if (!sPerfMonitorEnabled || activity == null || Build.VERSION.SDK_INT < 24) return;
        // Sampling is limited to the startup window: zero per-frame overhead afterwards.
        long base = sInstallStartElapsedMs;
        if (base <= 0L || (SystemClock.elapsedRealtime() - base) > FRAME_SAMPLE_WINDOW_MS) return;
        try {
            final Window w = activity.getWindow();
            if (w == null) return;
            ensureFrameMetricsThread();
            final Window.OnFrameMetricsAvailableListener listener = new Window.OnFrameMetricsAvailableListener() {
                @Override
                public void onFrameMetricsAvailable(Window window, FrameMetrics frameMetrics, int dropCountSinceLastInvocation) {
                    sTotalFrames.incrementAndGet();
                    long totalNs = frameMetrics.getMetric(FrameMetrics.TOTAL_DURATION);
                    if (totalNs > 700_000_000L) {
                        sFrozenFrames.incrementAndGet();
                        sJankFrames.incrementAndGet();
                    } else if (totalNs > 16_666_667L) {
                        sJankFrames.incrementAndGet();
                    }
                }
            };
            w.addOnFrameMetricsAvailableListener(listener, sFrameMetricsHandler);
            long remaining = Math.max(1000L, FRAME_SAMPLE_WINDOW_MS - (SystemClock.elapsedRealtime() - base));
            sFrameMetricsHandler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    try { w.removeOnFrameMetricsAvailableListener(listener); } catch (Throwable ignored) {}
                }
            }, remaining);
        } catch (Throwable ignored) {}
    }

    private static String getThermalStateString(Context ctx) {
        if (ctx == null || Build.VERSION.SDK_INT < 29) return "unknown";
        try {
            PowerManager pm = (PowerManager) ctx.getSystemService(Context.POWER_SERVICE);
            if (pm != null) {
                Method m = pm.getClass().getMethod("getCurrentThermalStatus");
                Object res = m.invoke(pm);
                if (res instanceof Integer) {
                    int st = ((Integer) res).intValue();
                    if (st == 0) return "nominal";
                    if (st == 1) return "light";
                    if (st == 2) return "moderate";
                    if (st == 3) return "severe";
                    if (st >= 4) return "critical";
                }
            }
        } catch (Throwable ignored) {}
        return "unknown";
    }

    public static String getPerfSnapshotJson(Context ctx, String eventType) {
        try {
            long rssKb = 0L;
            long memTotalKb = 0L;
            long memAvailKb = 0L;
            if (sNativeLoaded) {
                try {
                    String raw = nativeReadPerfSnapshot();
                    if (raw != null && raw.length() > 0) {
                        String[] parts = raw.split(",");
                        if (parts.length >= 3) {
                            rssKb = Long.parseLong(parts[0].trim());
                            memTotalKb = Long.parseLong(parts[1].trim());
                            memAvailKb = Long.parseLong(parts[2].trim());
                        }
                    }
                } catch (Throwable ignored) {}
            }

            Runtime rt = Runtime.getRuntime();
            long heapUsedMb = (rt.totalMemory() - rt.freeMemory()) / (1024L * 1024L);
            long heapMaxMb = rt.maxMemory() / (1024L * 1024L);
            int totalF = sTotalFrames.get();
            int jankF = sJankFrames.get();
            int frozenF = sFrozenFrames.get();
            double jankPct = totalF > 0 ? Math.round((jankF * 10000.0) / totalF) / 100.0 : 0.0;

            JSONObject obj = new JSONObject();
            obj.put("event", eventType == null ? "snapshot" : eventType);
            obj.put("package_name", ctx != null ? ctx.getPackageName() : "");
            obj.put("device_model", Build.MANUFACTURER + " " + Build.MODEL);
            obj.put("android_api", Build.VERSION.SDK_INT);
            obj.put("device_hash", getDeviceHash(ctx));
            obj.put("user_id", sCurrentUserId == null ? "" : sCurrentUserId);
            obj.put("cold_start_ms", sColdStartMs);
            obj.put("guard_init_ms", sGuardInitMainThreadMs);
            obj.put("guard_scan_ms", sLastScanDurationMs);
            obj.put("rss_mb", Math.round((rssKb / 1024.0) * 10.0) / 10.0);
            obj.put("heap_used_mb", heapUsedMb);
            obj.put("heap_max_mb", heapMaxMb);
            obj.put("ram_total_mb", memTotalKb / 1024L);
            obj.put("ram_avail_mb", memAvailKb / 1024L);
            obj.put("cpu_cores", rt.availableProcessors());
            obj.put("total_frames", totalF);
            obj.put("jank_frames", jankF);
            obj.put("frozen_frames", frozenF);
            obj.put("jank_rate_pct", jankPct);
            obj.put("thermal_status", getThermalStateString(ctx));
            obj.put("policy_mask", sPolicyMask);
            obj.put("enforcement_mode", sEnforcementMode);
            obj.put("threat_detected", sLastThreatResult != null);
            return obj.toString();
        } catch (Throwable ignored) {
            return "{}";
        }
    }

    private static void scheduleTelemetryPush(final Context ctx, final String eventType) {
        if (!sPerfMonitorEnabled || ctx == null) return;
        long now = SystemClock.elapsedRealtime();
        if ("cold_start".equals(eventType)) {
            if (!sColdStartTelemetrySent.compareAndSet(false, true)) return;
        } else if (now - sLastTelemetryPushElapsedMs < 60000L) {
            return;
        }
        sLastTelemetryPushElapsedMs = now;

        getGuardExecutor().execute(new Runnable() {
            @Override
            public void run() {
                try {
                    String json = getPerfSnapshotJson(ctx, eventType);
                    Log.i(PERF_TAG, json);
                    if (sTelemetryUrl == null || sTelemetryUrl.length() < 8) return;
                    HttpURLConnection conn = null;
                    try {
                        conn = (HttpURLConnection) new URL(sTelemetryUrl).openConnection();
                        conn.setRequestMethod("POST");
                        conn.setConnectTimeout(2000);
                        conn.setReadTimeout(2000);
                        conn.setDoOutput(true);
                        conn.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
                        byte[] payload = json.getBytes("UTF-8");
                        OutputStream os = conn.getOutputStream();
                        os.write(payload);
                        os.flush();
                        os.close();
                        conn.getResponseCode();
                    } finally {
                        if (conn != null) conn.disconnect();
                    }
                } catch (Throwable ignored) {
                    // Never disturb app performance on network errors
                }
            }
        });
    }

    /* ---------------- Unified Policy-Aware Threat Aggregation (Zero-Duplication) ---------------- */

    public static String detectThreat(Context ctx) {
        long t0 = SystemClock.elapsedRealtime();
        ensureNativeLoaded();
        loadEmbeddedConfigOnce(ctx);

        int effectiveMask = getEffectivePolicyMask(ctx);
        if (effectiveMask == 0) {
            sLastScanDurationMs = SystemClock.elapsedRealtime() - t0;
            sLastThreatResult = null;
            return null;
        }

        List<String> reasons = new ArrayList<String>();
        int nativeFlags = 0;
        String nativeDetails = "";

        if (sNativeLoaded) {
            try {
                nativeFlags = nativeScanWithPolicy(effectiveMask);
                if (nativeFlags != 0) {
                    nativeDetails = nativeScanDetails();
                }
            } catch (Throwable t) {
                reasons.add("Integritas modul keamanan native (libtkdguard) terganggu");
            }
        } else {
            reasons.add("Pustaka keamanan native (libtkdguard.so) tidak termuat / dimodifikasi");
        }

        // 1. Hardware Key Attestation (boot-session cached, opt-in via policy)
        if (sCheckTeeAttestation && ((effectiveMask & FLAG_BOOTLOADER_PROP) != 0)) {
            String attestationErr = checkHardwareKeyAttestation(ctx);
            if (attestationErr != null) {
                reasons.add(attestationErr);
            }
        }

        // 2. Root / Magisk / KernelSU / APatch / Overlay Mount / Hidden Root Package / Bootloader / SELinux
        int rootMask = FLAG_ROOT_BINARY | FLAG_ROOT_MOUNT | FLAG_HIDDEN_ROOT_APP | FLAG_BOOTLOADER_PROP | FLAG_SELINUX_TAMPER;
        if ((effectiveMask & rootMask) != 0) {
            boolean rootFound = ((nativeFlags & rootMask) != 0);
            // Only run Java fallback if native didn't load (eliminates duplicate I/O & PackageManager IPC)
            if (!rootFound && !sNativeLoaded) {
                rootFound = isDeviceRooted() || isMagiskOrRootAppInstalled(ctx);
            }
            if (rootFound) {
                reasons.add("Perangkat Root / Magisk / KernelSU / APatch / Modul Hide terdeteksi");
            }
        }

        // 3. Active Frida Server / Instrumentation
        if ((effectiveMask & FLAG_FRIDA_ACTIVE) != 0 && (nativeFlags & FLAG_FRIDA_ACTIVE) != 0) {
            reasons.add("Frida Server / Dynamic Instrumentation aktif terdeteksi (port 27042)");
        }

        // 4. Zygisk / Shamiko / LSPosed / Xposed / Inline Memory Hooking
        if ((effectiveMask & FLAG_MEMORY_HOOK) != 0 && (nativeFlags & FLAG_MEMORY_HOOK) != 0) {
            reasons.add("Injeksi Memori / Zygisk / Shamiko / LSPlant Inline Hook terdeteksi pada pustaka sistem");
        }
        if ((effectiveMask & FLAG_HOOK_FRAMEWORK) != 0) {
            boolean hookFound = ((nativeFlags & FLAG_HOOK_FRAMEWORK) != 0);
            if (!hookFound && !sNativeLoaded) {
                hookFound = isHookFrameworkDetected();
            }
            if (hookFound) {
                reasons.add("Framework Hooking (Frida / LSPosed / Zygisk / Xposed / Hide Module) terdeteksi");
            }
        }

        // 5. Emulator
        if ((effectiveMask & FLAG_EMULATOR) != 0) {
            boolean emuFound = ((nativeFlags & FLAG_EMULATOR) != 0) || isEmulatorDetected();
            if (emuFound) {
                reasons.add("Lingkungan Emulator / Virtual Device terdeteksi");
            }
        }

        // 6. Active Debugger / ptrace Tracer
        if ((effectiveMask & FLAG_DEBUGGER_TRACER) != 0) {
            boolean dbgFound = ((nativeFlags & FLAG_DEBUGGER_TRACER) != 0)
                    || Debug.isDebuggerConnected()
                    || Debug.waitingForDebugger();
            if (dbgFound) {
                reasons.add("Debugger / Tracer aktif terdeteksi pada proses aplikasi");
            }
        }

        // 7. Optional USB Debugging (controlled by Policy Menu)
        if ((effectiveMask & FLAG_USB_DEBUG) != 0) {
            if (((nativeFlags & FLAG_USB_DEBUG) != 0) || isUsbDebuggingEnabled(ctx)) {
                reasons.add("USB Debugging (ADB) aktif — diblokir oleh kebijakan keamanan aplikasi");
            }
        }

        // 8. Optional Developer Options (controlled by Policy Menu)
        if ((effectiveMask & FLAG_DEV_OPTIONS) != 0) {
            if (isDeveloperOptionsEnabled(ctx)) {
                reasons.add("Developer Options aktif — diblokir oleh kebijakan keamanan aplikasi");
            }
        }

        sLastScanDurationMs = SystemClock.elapsedRealtime() - t0;

        if (reasons.isEmpty()) {
            sLastThreatResult = null;
            return null;
        }

        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < reasons.size(); i++) {
            if (i > 0) sb.append("\n\u2022 ");
            sb.append(reasons.get(i));
        }
        if (nativeDetails != null && nativeDetails.length() > 0) {
            Log.e(TAG, "Native diagnostics: " + nativeDetails);
        }
        sLastThreatResult = sb.toString();
        return sLastThreatResult;
    }

    /* ---------------- Hard Transaction & Process Lockout ---------------- */

    public static void terminateApp() {
        try {
            if (sNativeLoaded) {
                nativeHardTerminate();
            }
        } catch (Throwable ignored) {}
        try {
            Process.killProcess(Process.myPid());
        } catch (Throwable ignored) {}
        try {
            Runtime.getRuntime().halt(1);
        } catch (Throwable ignored) {}
        try {
            System.exit(1);
        } catch (Throwable ignored) {}
    }

    private static void terminateActivityAndApp(Activity activity) {
        if (activity != null) {
            try {
                activity.finishAffinity();
            } catch (Throwable ignored) {
                try { activity.finish(); } catch (Throwable ignored2) {}
            }
        }
        terminateApp();
    }

    private static void lockActivitySurface(final Activity activity, String threatSummary) {
        try {
            FrameLayout root = new FrameLayout(activity);
            root.setBackgroundColor(Color.parseColor("#0B1120"));
            root.setClickable(true);
            root.setFocusable(true);
            root.setLayoutParams(new ViewGroup.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));

            LinearLayout box = new LinearLayout(activity);
            box.setOrientation(LinearLayout.VERTICAL);
            box.setGravity(Gravity.CENTER);
            box.setPadding(64, 64, 64, 64);

            TextView title = new TextView(activity);
            title.setText("\u26a0\ufe0f AKSES & TRANSAKSI DIBLOKIR");
            title.setTextColor(Color.parseColor("#EF4444"));
            title.setTextSize(18f);
            title.setGravity(Gravity.CENTER);

            TextView body = new TextView(activity);
            body.setText("\nPerangkat terdeteksi tidak aman:\n\n\u2022 " + threatSummary
                    + "\n\nDemi keamanan akun & transaksi, aplikasi ditutup otomatis.");
            body.setTextColor(Color.parseColor("#E2E8F0"));
            body.setTextSize(14f);
            body.setGravity(Gravity.CENTER);

            box.addView(title);
            box.addView(body);
            root.addView(box, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT));

            activity.setContentView(root);
            activity.setFinishOnTouchOutside(false);
        } catch (Throwable ignored) {}
    }

    private static void scheduleFailsafeKill(final Activity activity) {
        if (sKillScheduled) return;
        sKillScheduled = true;
        try {
            new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
                @Override
                public void run() {
                    terminateActivityAndApp(activity);
                }
            }, 6000L);
        } catch (Throwable ignored) {}

        try {
            Thread watchdog = new Thread(new Runnable() {
                @Override
                public void run() {
                    try { Thread.sleep(7000L); } catch (Throwable ignored) {}
                    terminateApp();
                }
            });
            watchdog.setDaemon(true);
            watchdog.start();
        } catch (Throwable ignored) {}
    }

    public static void enforceSecurity(Context ctx) {
        scheduleAsyncSecurityCheck(ctx, true);
    }

    private static void scheduleAsyncSecurityCheck(final Context ctx, final boolean showDialog) {
        if (ctx == null) return;
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        long now = SystemClock.elapsedRealtime();

        // Fast path: if a threat was already detected, react immediately without re-scanning
        if (sLastThreatResult != null) {
            handleThreatResult(ctx, sLastThreatResult, showDialog);
            return;
        }

        // ZERO-JNI / ZERO-IPC Main Thread fast check between deep-scan cooldowns (< 0.001ms in-memory VM flag)
        if (sLastDeepScanElapsedMs > 0L && (now - sLastDeepScanElapsedMs) < sScanCooldownMs) {
            if ((sPolicyMask & FLAG_DEBUGGER_TRACER) != 0 && Debug.isDebuggerConnected()) {
                sLastThreatResult = "Debugger / Tracer aktif terdeteksi pada proses aplikasi";
                handleThreatResult(ctx, sLastThreatResult, showDialog);
            }
            return;
        }

        // Protect cold start: never spawn worker thread or dlopen before first frame has settled
        if (!sColdStartSettled.get()) {
            return;
        }

        if (!sScanInFlight.compareAndSet(false, true)) {
            return;
        }

        getGuardExecutor().execute(new Runnable() {
            @Override
            public void run() {
                try {
                    loadEmbeddedConfigOnce(appCtx);
                    fetchRemotePolicySync(appCtx);
                    final String threat = detectThreat(appCtx);
                    sLastDeepScanElapsedMs = SystemClock.elapsedRealtime();
                    // Adaptive backoff: slow device -> scan less often (never more than 10 min apart)
                    if (sLastScanDurationMs > SLOW_SCAN_BACKOFF_THRESHOLD_MS && sScanCooldownMs < 600000L) {
                        sScanCooldownMs = Math.min(600000L, sScanCooldownMs * 2L);
                    }
                    // Send cold-start telemetry beacon AFTER first background scan finishes
                    if (sColdStartMs >= 0L) {
                        scheduleTelemetryPush(appCtx, "cold_start");
                    }
                    if (threat != null) {
                        new Handler(Looper.getMainLooper()).post(new Runnable() {
                            @Override
                            public void run() {
                                Activity active = sCurrentActivityRef.get();
                                Context uiCtx = (active != null && !active.isFinishing()) ? active : ctx;
                                handleThreatResult(uiCtx, threat, showDialog);
                            }
                        });
                    }
                } catch (Throwable ignored) {
                } finally {
                    sScanInFlight.set(false);
                }
            }
        });
    }

    private static void handleThreatResult(Context ctx, String threat, boolean showDialog) {
        if (threat == null) return;

        Log.e(TAG, "SECURITY TRIGGERED [mode=" + sEnforcementMode + "]: " + threat);
        scheduleTelemetryPush(ctx, "threat_detected");

        if ("monitor".equals(sEnforcementMode)) {
            return;
        }
        if ("warn".equals(sEnforcementMode)) {
            if (ctx != null) {
                try {
                    Toast.makeText(ctx, "\u26a0\ufe0f Peringatan Keamanan: " + threat, Toast.LENGTH_LONG).show();
                } catch (Throwable ignored) {}
            }
            return;
        }

        if (ctx instanceof Activity) {
            final Activity activity = (Activity) ctx;
            lockActivitySurface(activity, threat);
            scheduleFailsafeKill(activity);

            if (!showDialog || activity.isFinishing()) {
                return;
            }
            int actHash = System.identityHashCode(activity);
            if (sDialogShownActivityHash == actHash) {
                return;
            }
            sDialogShownActivityHash = actHash;

            try {
                String msg = "Perangkat Anda terdeteksi memiliki pelanggaran keamanan:\n\n\u2022 "
                        + threat
                        + "\n\nDemi melindungi data dan transaksi Anda, seluruh akses & transaksi diblokir pada perangkat ini.";

                AlertDialog.Builder builder = new AlertDialog.Builder(
                        activity, android.R.style.Theme_DeviceDefault_Dialog_Alert);
                builder.setTitle("\u26a0\ufe0f Peringatan Keamanan Perangkat");
                builder.setMessage(msg);
                builder.setCancelable(false);
                builder.setPositiveButton("Keluar Aplikasi", new ExitListener(activity));
                AlertDialog dialog = builder.create();
                dialog.setCanceledOnTouchOutside(false);
                dialog.setOnCancelListener(new DialogInterface.OnCancelListener() {
                    @Override
                    public void onCancel(DialogInterface d) {
                        terminateActivityAndApp(activity);
                    }
                });
                dialog.setOnDismissListener(new DialogInterface.OnDismissListener() {
                    @Override
                    public void onDismiss(DialogInterface d) {
                        terminateActivityAndApp(activity);
                    }
                });
                dialog.setOnKeyListener(new DialogInterface.OnKeyListener() {
                    @Override
                    public boolean onKey(DialogInterface d, int keyCode, KeyEvent event) {
                        if (keyCode == KeyEvent.KEYCODE_BACK || keyCode == KeyEvent.KEYCODE_SEARCH) {
                            terminateActivityAndApp(activity);
                            return true;
                        }
                        return false;
                    }
                });
                dialog.show();
                return;
            } catch (Throwable t) {
                terminateActivityAndApp(activity);
                return;
            }
        }

        if (ctx != null) {
            try {
                Toast.makeText(ctx, "Keamanan perangkat tidak memenuhi syarat: " + threat, Toast.LENGTH_LONG).show();
            } catch (Throwable ignored) {}
        }
        terminateApp();
    }

    public static void install(Context ctx) {
        if (ctx == null) return;
        long t0 = SystemClock.elapsedRealtime();
        if (sInstallStartElapsedMs == 0L) {
            sInstallStartElapsedMs = t0;
        }
        try {
            sAppContext = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
            if (sAppContext instanceof Application && !sInstalled) {
                sInstalled = true;
                ((Application) sAppContext).registerActivityLifecycleCallbacks(new GuardCallbacks());
            }
            if (ctx instanceof Activity) {
                sCurrentActivityRef = new WeakReference<Activity>((Activity) ctx);
                captureColdStartOnFirstFrame((Activity) ctx);
            }
            // Headless fallback: if no Activity renders within 3.5s (e.g. background receiver/service), allow scan
            if (sInitialScanScheduled.compareAndSet(false, true)) {
                new Handler(Looper.getMainLooper()).postDelayed(new Runnable() {
                    @Override
                    public void run() {
                        if (!sColdStartSettled.get()) {
                            sColdStartSettled.set(true);
                            scheduleAsyncSecurityCheck(sAppContext, true);
                        }
                    }
                }, HEADLESS_FALLBACK_DELAY_MS);
            }
            sGuardInitMainThreadMs = SystemClock.elapsedRealtime() - t0;
        } catch (Throwable ignored) {}
    }

    public static final class ExitListener implements DialogInterface.OnClickListener {
        private final Activity mActivity;

        public ExitListener() {
            this.mActivity = null;
        }

        public ExitListener(Activity activity) {
            this.mActivity = activity;
        }

        @Override
        public void onClick(DialogInterface dialog, int which) {
            terminateActivityAndApp(mActivity);
        }
    }

    public static final class GuardCallbacks implements Application.ActivityLifecycleCallbacks {
        @Override
        public void onActivityCreated(Activity activity, Bundle savedInstanceState) {
            sCurrentActivityRef = new WeakReference<Activity>(activity);
            captureColdStartOnFirstFrame(activity);
        }

        @Override
        public void onActivityStarted(Activity activity) {
            // Intentionally no-op: avoids redundant scan during activity launch
        }

        @Override
        public void onActivityResumed(Activity activity) {
            sCurrentActivityRef = new WeakReference<Activity>(activity);
            scheduleAsyncSecurityCheck(activity, true);
        }

        @Override
        public void onActivityPaused(Activity activity) {}

        @Override
        public void onActivityStopped(Activity activity) {
            scheduleTelemetryPush(activity.getApplicationContext(), "background_snapshot");
        }

        @Override
        public void onActivitySaveInstanceState(Activity activity, Bundle outState) {}

        @Override
        public void onActivityDestroyed(Activity activity) {}
    }
}
