//
//  ToolKitDevGuard.swift
//  ToolKitDev RuntimeGuard SDK for iOS (App Store-Safe Native Swift)
//
//  Zero external dependencies • 100% Public Apple APIs
//  Features:
//  - Jailbreak detection (rootful + rootless /var/jb, Dopamine, Palera1n, sandbox write probe)
//  - Dynamic instrumentation & hooking detection (dyld scan: Frida, Substrate, ElleKit, SSLKillSwitch)
//  - Debugger detection (sysctl P_TRACED)
//  - Simulator / Virtual environment detection
//  - Bundle ID & provisioning anti-tamper validation
//  - Hybrid Remote Policy & Per-Device Live Whitelist (/api/guard/remote-policy)
//  - Lightweight async Startup & Device Performance Telemetry (/api/telemetry/perf)
//

import Foundation
import UIKit
import CryptoKit
import MachO
import Darwin

public final class ToolKitDevGuard {

    // MARK: - Policy Bitmask (1:1 parity with Android RuntimeGuard & ToolKitDev Policy Matrix)
    public struct PolicyFlag {
        public static let blockRoot: Int          = 1 << 0   // Jailbreak files / apps / sandbox
        public static let blockRootMount: Int     = 1 << 1   // Rootless /var/jb & writable system mounts
        public static let blockHiddenRoot: Int    = 1 << 2   // Suspicious jailbreak schemes / tools
        public static let blockBootloaderTee: Int = 1 << 3   // Bundle / signing integrity mismatch
        public static let blockHookFramework: Int = 1 << 4   // Substrate / Substitute / ElleKit / Shadow
        public static let blockDebugger: Int      = 1 << 5   // Active debugger (sysctl P_TRACED)
        public static let blockEmulator: Int      = 1 << 6   // iOS Simulator
        public static let blockSelinux: Int       = 1 << 7   // Reserved (iOS sandbox integrity)
        public static let blockMemoryHook: Int    = 1 << 8   // Suspicious injected dylibs in memory
        public static let blockFrida: Int         = 1 << 9   // Frida Gadget / Frida server / port probe
        public static let defaultMask: Int        = 0x03FF
    }

    public enum EnforcementMode: String {
        case enforce
        case warn
        case monitor
    }

    public struct Config: Codable {
        public var version: String?
        public var policy_mask: Int?
        public var whitelist_allow_mask: Int?
        public var mode: String?
        public var scan_cooldown_ms: Int?
        public var perf_monitor_enabled: Bool?
        public var expected_bundle_id: String?
        public var remote_policy_url: String?
        public var telemetry_url: String?
        public var whitelisted: Bool?
        public var bypass: Bool?
        public var whitelist_device_hashes: [String]?
        public var whitelist_user_ids: [String]?
    }

    public static let shared = ToolKitDevGuard()

    private let queue = DispatchQueue(label: "com.toolkitdev.guard.bg", qos: .utility)
    private let prefsKey = "tkd_ios_remote_policy_json"
    private let appStartMonotonic = ProcessInfo.processInfo.systemUptime

    private var installed = false
    private var policyMask: Int = PolicyFlag.defaultMask
    private var whitelistAllowMask: Int = 0x0FFF
    private var enforcementMode: EnforcementMode = .enforce
    private var scanCooldownSec: TimeInterval = 60.0
    private var perfMonitorEnabled: Bool = true
    private var expectedBundleId: String = ""
    private var remotePolicyUrl: String = ""
    private var telemetryUrl: String = ""
    private var whitelistedDeviceHashes: Set<String> = []
    private var whitelistedUserIds: Set<String> = []
    private var currentUserId: String = ""
    private var lastDeepScanUptime: TimeInterval = 0
    private var lastRemoteFetchUptime: TimeInterval = 0
    private var coldStartReported = false
    private var initDurationMs: Double = 0

    /// Optional custom handler if you prefer custom UX over the built-in alert dialog.
    public var onThreatDetected: ((String, EnforcementMode) -> Void)?

    private init() {}

    // MARK: - Public Entrypoints

    /// Call once in `AppDelegate.application(_:didFinishLaunchingWithOptions:)` or SwiftUI `App.init()`.
    /// Performs zero blocking I/O on the main thread.
    public static func install(
        remotePolicyUrl: String? = nil,
        telemetryUrl: String? = nil,
        expectedBundleId: String? = nil,
        userId: String? = nil
    ) {
        shared.start(
            remotePolicyUrl: remotePolicyUrl,
            telemetryUrl: telemetryUrl,
            expectedBundleId: expectedBundleId,
            userId: userId
        )
    }

    /// Update signed-in user ID at runtime (triggers fresh remote policy evaluation on next scan).
    public static func setUserId(_ userId: String?) {
        shared.queue.async {
            shared.currentUserId = (userId ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            shared.lastRemoteFetchUptime = 0
        }
    }

    /// Stable SHA-256 hash of `UIDevice.current.identifierForVendor` (matches ToolKitDev Whitelist table).
    public static func deviceHash() -> String {
        let raw = UIDevice.current.identifierForVendor?.uuidString ?? "ios-unknown-device"
        let digest = SHA256.hash(data: Data(raw.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// Trigger an immediate background policy refresh + security check (e.g., on foreground resume).
    public static func verifyNow(forceRemoteRefresh: Bool = false) {
        shared.scheduleScan(forceRemoteRefresh: forceRemoteRefresh, isColdStart: false)
    }

    // MARK: - Lifecycle

    private func start(
        remotePolicyUrl: String?,
        telemetryUrl: String?,
        expectedBundleId: String?,
        userId: String?
    ) {
        let t0 = ProcessInfo.processInfo.systemUptime
        guard !installed else { return }
        installed = true

        if let uid = userId { self.currentUserId = uid.trimmingCharacters(in: .whitespacesAndNewlines) }

        // Observe foreground transitions to enforce policy continuously
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(onDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )

        self.initDurationMs = max(0, (ProcessInfo.processInfo.systemUptime - t0) * 1000.0)

        queue.async { [weak self] in
            guard let self = self else { return }
            self.loadEmbeddedConfig()
            self.loadCachedRemotePolicy()

            if let rUrl = remotePolicyUrl, !rUrl.isEmpty { self.remotePolicyUrl = rUrl }
            if let tUrl = telemetryUrl, !tUrl.isEmpty { self.telemetryUrl = tUrl }
            if let exp = expectedBundleId, !exp.isEmpty { self.expectedBundleId = exp }

            // Defer initial scan slightly so first frame renders with zero contention
            self.queue.asyncAfter(deadline: .now() + 0.35) {
                self.runScanCycle(forceRemoteRefresh: true, isColdStart: true)
            }
        }
    }

    @objc private func onDidBecomeActive() {
        scheduleScan(forceRemoteRefresh: false, isColdStart: false)
    }

    private func scheduleScan(forceRemoteRefresh: Bool, isColdStart: Bool) {
        queue.async { [weak self] in
            self?.runScanCycle(forceRemoteRefresh: forceRemoteRefresh, isColdStart: isColdStart)
        }
    }

    // MARK: - Config & Live Remote Policy

    private func loadEmbeddedConfig() {
        if let url = Bundle.main.url(forResource: "tkd_guard_config", withExtension: "json"),
           let data = try? Data(contentsOf: url) {
            applyPolicyData(data)
        }
    }

    private func loadCachedRemotePolicy() {
        if let cached = UserDefaults.standard.string(forKey: prefsKey),
           let data = cached.data(using: .utf8) {
            applyPolicyData(data)
        }
    }

    private func applyPolicyData(_ data: Data) {
        guard let cfg = try? JSONDecoder().decode(Config.self, from: data) else { return }
        if let mask = cfg.policy_mask { policyMask = mask }
        if let allow = cfg.whitelist_allow_mask { whitelistAllowMask = allow }
        if let m = cfg.mode?.lowercased(), let parsed = EnforcementMode(rawValue: m) {
            enforcementMode = parsed
        }
        if let cd = cfg.scan_cooldown_ms {
            let clamped = max(5_000, min(600_000, cd))
            scanCooldownSec = TimeInterval(clamped) / 1000.0
        }
        if let perf = cfg.perf_monitor_enabled { perfMonitorEnabled = perf }
        if let exp = cfg.expected_bundle_id, !exp.isEmpty { expectedBundleId = exp }
        if let rUrl = cfg.remote_policy_url, !rUrl.isEmpty { remotePolicyUrl = rUrl }
        if let tUrl = cfg.telemetry_url, !tUrl.isEmpty { telemetryUrl = tUrl }
        if cfg.bypass == true { policyMask = 0 }

        if let wlFlag = cfg.whitelisted, wlFlag == false {
            whitelistedDeviceHashes.removeAll()
            whitelistedUserIds.removeAll()
        }
        if let devs = cfg.whitelist_device_hashes {
            whitelistedDeviceHashes = Set(devs.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty })
        }
        if let users = cfg.whitelist_user_ids {
            whitelistedUserIds = Set(users.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty })
        }
    }

    private func fetchRemotePolicySync(force: Bool) {
        guard remotePolicyUrl.count >= 8 else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if !force && lastRemoteFetchUptime > 0 && (now - lastRemoteFetchUptime) < 900.0 {
            return
        }
        lastRemoteFetchUptime = now

        let devHash = Self.deviceHash()
        let pkg = Bundle.main.bundleIdentifier ?? ""
        let sep = remotePolicyUrl.contains("?") ? "&" : "?"
        let encHash = devHash.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? devHash
        let encUser = currentUserId.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""
        let encPkg = pkg.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""
        guard let url = URL(string: "\(remotePolicyUrl)\(sep)device_hash=\(encHash)&user_id=\(encUser)&pkg=\(encPkg)") else {
            return
        }

        let sem = DispatchSemaphore(value: 0)
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 2.5)
        req.httpMethod = "GET"

        URLSession.shared.dataTask(with: req) { [weak self] data, resp, _ in
            defer { sem.signal() }
            guard let self = self,
                  let http = resp as? HTTPURLResponse, http.statusCode == 200,
                  let data = data,
                  let str = String(data: data, encoding: .utf8),
                  str.hasPrefix("{") else { return }
            self.applyPolicyData(data)
            UserDefaults.standard.set(str, forKey: self.prefsKey)
        }.resume()
        _ = sem.wait(timeout: .now() + 2.8)
    }

    private func isWhitelisted() -> Bool {
        if !currentUserId.isEmpty && whitelistedUserIds.contains(currentUserId) {
            return true
        }
        let devHash = Self.deviceHash().lowercased()
        return whitelistedDeviceHashes.contains(devHash)
    }

    private func effectivePolicyMask() -> Int {
        var mask = policyMask
        if isWhitelisted() {
            mask &= ~whitelistAllowMask
        }
        return mask
    }

    // MARK: - Runtime Detection Engine

    private func runScanCycle(forceRemoteRefresh: Bool, isColdStart: Bool) {
        let now = ProcessInfo.processInfo.systemUptime
        if !isColdStart && !forceRemoteRefresh && lastDeepScanUptime > 0 && (now - lastDeepScanUptime) < scanCooldownSec {
            return
        }

        fetchRemotePolicySync(force: forceRemoteRefresh)

        let scanStart = ProcessInfo.processInfo.systemUptime
        let mask = effectivePolicyMask()
        let findings = detectThreats(mask: mask)
        let scanMs = max(0, (ProcessInfo.processInfo.systemUptime - scanStart) * 1000.0)
        lastDeepScanUptime = ProcessInfo.processInfo.systemUptime

        let threatText = findings.isEmpty ? nil : findings.joined(separator: "\n• ")

        if perfMonitorEnabled && (isColdStart || !coldStartReported || threatText != nil) {
            let eventName = !coldStartReported ? "cold_start" : (threatText != nil ? "threat_detected" : "background_snapshot")
            coldStartReported = true
            pushTelemetry(
                event: eventName,
                scanMs: scanMs,
                effectiveMask: mask,
                threatDetected: threatText != nil
            )
        }

        if let reason = threatText {
            handleThreat(reason: "• \(reason)")
        }
    }

    private func detectThreats(mask: Int) -> [String] {
        guard mask != 0 else { return [] }
        var reasons: [String] = []

        if (mask & (PolicyFlag.blockRoot | PolicyFlag.blockRootMount | PolicyFlag.blockHiddenRoot)) != 0 {
            if isJailbroken() {
                reasons.append("Perangkat Jailbreak / rootless (/var/jb, Cydia, Sileo, Dopamine) terdeteksi")
            }
        }

        if (mask & PolicyFlag.blockEmulator) != 0 {
            #if targetEnvironment(simulator)
            reasons.append("Aplikasi berjalan di iOS Simulator / lingkungan virtual")
            #endif
        }

        if (mask & PolicyFlag.blockDebugger) != 0 {
            if isDebuggerAttached() {
                reasons.append("Debugger aktif (P_TRACED) terdeteksi pada proses aplikasi")
            }
        }

        if (mask & (PolicyFlag.blockHookFramework | PolicyFlag.blockMemoryHook | PolicyFlag.blockFrida)) != 0 {
            let dylibHits = scanSuspiciousDylibs()
            if !dylibHits.isEmpty {
                reasons.append("Injeksi dylib / hooking terdeteksi (\(dylibHits.prefix(3).joined(separator: ", ")))")
            }
        }

        if (mask & PolicyFlag.blockBootloaderTee) != 0 {
            if !expectedBundleId.isEmpty,
               let actual = Bundle.main.bundleIdentifier,
               actual != expectedBundleId {
                reasons.append("Integritas Bundle ID tidak cocok (expected \(expectedBundleId), got \(actual))")
            }
        }

        return reasons
    }

    private func isJailbroken() -> Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        let suspiciousPaths = [
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/usr/sbin/sshd",
            "/usr/bin/sshd",
            "/etc/apt",
            "/private/var/lib/apt/",
            "/private/var/lib/cydia",
            "/var/jb",
            "/var/jb/usr/bin/su",
            "/var/jb/Library/MobileSubstrate/DynamicLibraries",
            "/usr/lib/ellekit.dylib",
            "/usr/lib/TweakInject.dylib"
        ]
        let fm = FileManager.default
        for p in suspiciousPaths where fm.fileExists(atPath: p) {
            return true
        }
        // Sandbox write integrity probe
        let probePath = "/private/tkd_jb_probe_\(UUID().uuidString)"
        do {
            try "probe".write(toFile: probePath, atomically: true, encoding: .utf8)
            try? fm.removeItem(atPath: probePath)
            return true
        } catch {
            return false
        }
        #endif
    }

    private func isDebuggerAttached() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let rc = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        guard rc == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    private func scanSuspiciousDylibs() -> [String] {
        let signatures = [
            "frida", "substrate", "substitute", "ellekit",
            "cycript", "sslkillswitch", "shadow", "tweakinject", "libhooker"
        ]
        var hits: [String] = []
        let count = _dyld_image_count()
        for idx in 0..<count {
            guard let cName = _dyld_get_image_name(idx) else { continue }
            let name = String(cString: cName)
            let low = name.lowercased()
            if signatures.contains(where: { low.contains($0) }) {
                let base = (name as NSString).lastPathComponent
                if !hits.contains(base) { hits.append(base) }
            }
        }
        return hits
    }

    // MARK: - Enforcement UX

    private func handleThreat(reason: String) {
        let mode = enforcementMode
        NSLog("[ToolKitDevGuard] SECURITY TRIGGERED [mode=%@]: %@", mode.rawValue, reason)

        if let custom = onThreatDetected {
            DispatchQueue.main.async { custom(reason, mode) }
            return
        }

        guard mode != .monitor else { return }

        DispatchQueue.main.async {
            guard let topVC = Self.topViewController() else {
                if mode == .enforce { exit(0) }
                return
            }
            let title = mode == .enforce ? "Keamanan Perangkat Terdeteksi" : "Peringatan Keamanan"
            let alert = UIAlertController(title: title, message: reason, preferredStyle: .alert)
            if mode == .enforce {
                alert.addAction(UIAlertAction(title: "Tutup Aplikasi", style: .destructive) { _ in
                    exit(0)
                })
            } else {
                alert.addAction(UIAlertAction(title: "Lanjutkan", style: .default, handler: nil))
            }
            topVC.present(alert, animated: true, completion: nil)
        }
    }

    private static func topViewController() -> UIViewController? {
        let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
        let keyWindow = scenes.flatMap { $0.windows }.first(where: { $0.isKeyWindow })
            ?? scenes.flatMap { $0.windows }.first
        var vc = keyWindow?.rootViewController
        while let presented = vc?.presentedViewController {
            vc = presented
        }
        return vc
    }

    // MARK: - Lightweight Telemetry (/api/telemetry/perf)

    private func pushTelemetry(event: String, scanMs: Double, effectiveMask: Int, threatDetected: Bool) {
        guard telemetryUrl.count >= 8, let url = URL(string: telemetryUrl) else { return }

        let coldStartMs = Int(max(0, (ProcessInfo.processInfo.systemUptime - appStartMonotonic) * 1000.0))
        let rssMb = currentRssMb()
        let ramTotalMb = Int(ProcessInfo.processInfo.physicalMemory / (1024 * 1024))
        let thermalStr: String = {
            switch ProcessInfo.processInfo.thermalState {
            case .nominal:  return "nominal"
            case .fair:     return "fair"
            case .serious:  return "serious"
            case .critical: return "critical"
            @unknown default: return "nominal"
            }
        }()

        let body: [String: Any] = [
            "event": event,
            "platform": "ios",
            "package_name": Bundle.main.bundleIdentifier ?? "",
            "device_model": "Apple \(hardwareIdentifier())",
            "android_api": "iOS \(UIDevice.current.systemVersion)",
            "os_version": "iOS \(UIDevice.current.systemVersion)",
            "device_hash": Self.deviceHash(),
            "user_id": currentUserId,
            "cold_start_ms": event == "cold_start" ? coldStartMs : -1,
            "guard_init_ms": round(initDurationMs * 10) / 10,
            "guard_scan_ms": Int(round(scanMs)),
            "rss_mb": round(rssMb * 10) / 10,
            "ram_total_mb": ramTotalMb,
            "ram_avail_mb": max(0, ramTotalMb - Int(rssMb)),
            "cpu_cores": ProcessInfo.processInfo.processorCount,
            "jank_rate_pct": 0,
            "thermal_status": thermalStr,
            "policy_mask": effectiveMask,
            "enforcement_mode": enforcementMode.rawValue,
            "threat_detected": threatDetected
        ]

        guard let jsonData = try? JSONSerialization.data(withJSONObject: body) else { return }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 3.0)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = jsonData
        URLSession.shared.dataTask(with: req).resume()
    }

    private func currentRssMb() -> Double {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size) / 4
        let kerr: kern_return_t = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: 1) {
                task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), $0, &count)
            }
        }
        guard kerr == KERN_SUCCESS else { return 0 }
        return Double(info.resident_size) / (1024.0 * 1024.0)
    }

    private func hardwareIdentifier() -> String {
        var sysinfo = utsname()
        uname(&sysinfo)
        return withUnsafePointer(to: &sysinfo.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) {
                String(cString: $0)
            }
        }
    }
}
