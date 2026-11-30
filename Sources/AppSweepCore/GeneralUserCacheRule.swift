import Foundation
import CFSafety
#if os(macOS)
import AppKit
#endif

/// General user cache rule covering:
/// 1. Safe, explicitly allowlisted rebuildable Apple user caches (e.g. GeoServices, helpd, appstoreagent, parsecd).
/// 2. Third-party & unattributed user cache directories in ~/Library/Caches not already claimed by a stricter rule.
/// Enforces same-volume current-user ownership, no-symlink target, active process check, and open-file occupancy guard.
public enum GeneralUserCacheRule {
    public static let name = "general-user-cache-v3"

    /// Explicit allowlist of safe, rebuildable Apple user caches.
    /// Sensitive Apple domains (CloudKit, Keychain, TCC, bird/iCloud, Safari history, akd) are NEVER included.
    public static let safeAppleCacheNames: Set<String> = [
        "GeoServices",
        "com.apple.helpd",
        "com.apple.appstoreagent",
        "com.apple.AppleMediaServices",
        "com.apple.parsecd",
        "com.apple.python",
        "com.apple.Preview",
        "com.apple.QuickLook.thumbnailcache",
        "com.apple.Music",
        "com.apple.TV",
        "com.apple.podcasts",
        "com.apple.news",
        "com.apple.stocks",
        "com.apple.weather",
        "com.apple.Maps",
        "com.apple.iBooksX",
        "com.apple.FontRegistry",
        "com.apple.metadata.SpotlightNetHelper",
        "com.apple.touristd",
        "com.apple.proactive.eventtracker",
        "com.apple.e5rt.e5bundlecache",
        "com.apple.campo",
        "com.apple.amsengagementd",
        "com.apple.duetexpertd",
        "com.apple.siri.flowtools",
        "com.apple.remindd",
        "com.apple.feedbacklogger",
        "com.apple.XProtectFramework.plugins.BadGacha"
    ]

    /// Explicitly protected directories in ~/Library/Caches that must never be touched.
    private static let protectedCacheNames: Set<String> = [
        "CloudKit",
        "com.apple.bird",
        "com.apple.icloudd",
        "com.apple.TCC",
        "com.apple.akd",
        "com.apple.HomeKit",
        "com.apple.nsurlsessiond",
        "com.apple.Safari",
        "org.appsweep.app",
        "com.fantasyce.appsweep"
    ]

    static func root(home: String) -> String { home + "/Library/Caches" }

    /// Returns `(domainName, childName?)` for depth-1 (`~/Library/Caches/<domain>`)
    /// or depth-2 granular (`~/Library/Caches/<domain>/<child>`) paths.
    static func components(path: String, home: String) -> (domain: String, child: String?)? {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path), home != "/" else { return nil }
        let base = root(home: home)
        guard path.hasPrefix(base + "/") else { return nil }
        let rel = String(path.dropFirst(base.count + 1))
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 1 || parts.count == 2 else { return nil }
        let domain = parts[0]
        let lowerDomain = domain.lowercased()
        guard !domain.isEmpty, domain != ".", domain != "..", !domain.hasPrefix(".") else { return nil }
        if protectedCacheNames.contains(domain) || lowerDomain.contains("appsweep") || lowerDomain.contains("app-sweep") { return nil }
        if lowerDomain.hasPrefix("com.apple.") || domain == "GeoServices" {
            guard safeAppleCacheNames.contains(domain) else { return nil }
        }
        if parts.count == 2 {
            let child = parts[1]
            guard !child.isEmpty, child != ".", child != "..", !child.hasPrefix(".") else { return nil }
            guard isSafeGranularChild(child, isAppleDomain: safeAppleCacheNames.contains(domain)) else { return nil }
            return (domain, child)
        }
        return (domain, nil)
    }

    /// Strict safety filter when doing file-level granular cleanup inside a partially-busy cache folder:
    /// Never remove active SQLite databases, WAL/SHM journals, plist configs, or lock files while a daemon is alive.
    static func isSafeGranularChild(_ childName: String, isAppleDomain: Bool) -> Bool {
        let lower = childName.lowercased()
        let forbiddenSuffixes = [".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".sqlite3", ".sqlitedb", ".lock", ".pid", ".sock", ".plist"]
        if forbiddenSuffixes.contains(where: { lower.hasSuffix($0) }) { return false }
        if lower.contains("entitlement") || lower.contains("manifest") || lower.contains("account") || lower.contains("cookie") { return false }
        return true
    }

    static func isSafeAppleCache(path: String, home: String) -> Bool {
        guard let comps = components(path: path, home: home) else { return false }
        return safeAppleCacheNames.contains(comps.domain)
    }

    static func matches(path: String, home: String) -> Bool {
        components(path: path, home: home) != nil
    }

    static func ensureStopped(path: String, home: String, processes: [ActivityInspector.Entry]? = nil) throws {
        try ScanCancellation.check()
        guard let comps = components(path: path, home: home) else {
            throw SweepError.denied("通用用户缓存路径不在允许范围内")
        }
        let leaf = comps.domain
        let lowerLeaf = leaf.lowercased()
        // Safe Apple caches (GeoServices, helpd, etc.) are daemon-managed and rebuild seamlessly;
        // BusyInspector still blocks actively open write handles.
        if safeAppleCacheNames.contains(leaf) { return }

        #if os(macOS)
        // 1. Check running GUI apps matching bundle ID or display/bundle name
        for running in NSWorkspace.shared.runningApplications {
            if let bid = running.bundleIdentifier?.lowercased(),
               (bid == lowerLeaf || lowerLeaf.hasPrefix(bid + ".") || bid.hasPrefix(lowerLeaf + ".")) {
                throw SweepError.denied("关联应用（\(running.localizedName ?? bid)）正在运行，请先退出后再清理缓存")
            }
            if let name = running.localizedName?.lowercased(), name.count >= 3,
               (lowerLeaf == name || lowerLeaf == name.replacingOccurrences(of: " ", with: "")) {
                throw SweepError.denied("关联应用（\(running.localizedName ?? name)）正在运行，请先退出后再清理缓存")
            }
        }
        #endif

        // 2. Check CLI/background processes whose executable name matches the cache folder
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let list: [ActivityInspector.Entry]
        if let processes {
            list = processes
        } else {
            let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,command="], timeout: 3)
            list = try ActivityInspector.processes(output, ownPID: ownPID)
        }
        let token = lowerLeaf.split(separator: ".").last.map(String.init) ?? lowerLeaf
        if token.count >= 4 {
            for process in list where process.pid != ownPID {
                try ScanCancellation.check()
                let cmdLower = process.command.lowercased()
                if cmdLower.contains("/" + token + " ") || cmdLower.hasSuffix("/" + token) || cmdLower.contains("/" + token + ".app/") {
                    throw SweepError.denied("关联进程仍在运行，请先退出后再清理 \(leaf) 缓存")
                }
            }
        }
    }

    static func verify(path: String, home: String, reverifyTree: Bool = true) throws -> FileSnapshot {
        guard matches(path: path, home: home) else {
            throw SweepError.denied("不是已登记的通用用户缓存目录")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        let cachesDir = try SafeDirectory(path: root(home: home))
        let cachesID = try cachesDir.ownIdentity
        guard cachesID.owner == as_current_uid(), cachesID.device == homeDevice else {
            throw SweepError.denied("用户缓存根目录所有者或卷未确认")
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("缓存项不是当前用户同卷对象")
        }
        if reverifyTree { try SafeFilesystem.verify(snapshot) }
        return snapshot
    }
}
