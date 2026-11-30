import Foundation
import CFSafety
#if os(macOS)
import AppKit
#endif

/// Generic Electron / Chromium / App Support rebuildable cache rule.
/// Discovers `Cache`, `Caches`, `CachedData`, `GPUCache`, `Code Cache`, `DawnCache`,
/// `DawnGraphiteCache`, `DawnWebGPUCache`, `GrShaderCache`, `ShaderCache`, and `Crashpad`
/// inside `~/Library/Application Support/<AppName>/`, strictly excluding user databases/settings
/// and blocking any app that is currently running.
public enum ElectronAppCacheRule {
    public static let name = "electron-appsupport-cache-v3"

    public static let cacheSubdirNames: Set<String> = [
        "Cache",
        "Caches",
        "CachedData",
        "GPUCache",
        "Code Cache",
        "DawnCache",
        "DawnGraphiteCache",
        "DawnWebGPUCache",
        "GrShaderCache",
        "ShaderCache",
        "Crashpad"
    ]

    private static let excludedAppDirs: Set<String> = [
        "App Sweep",
        "AddressBook",
        "CallHistoryDB",
        "CallHistoryTransactions",
        "CloudDocs",
        "FileProvider",
        "Knowledge",
        "MobileSync",
        "SyncServices",
        "iCloud",
        "com.apple.TCC",
        "com.apple.sharedfilelist"
    ]

    static func supportRoot(home: String) -> String { home + "/Library/Application Support" }

    static func appAndSubdir(path: String, home: String) -> (appDirName: String, subName: String)? {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path), home != "/" else { return nil }
        let root = supportRoot(home: home)
        guard path.hasPrefix(root + "/") else { return nil }
        let rel = String(path.dropFirst(root.count + 1))
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 2 else { return nil }
        let appDir = parts[0], sub = parts[1]
        let lowerApp = appDir.lowercased()
        guard !excludedAppDirs.contains(appDir),
              !lowerApp.hasPrefix("com.apple."),
              !lowerApp.contains("appsweep"),
              !lowerApp.contains("app-sweep"),
              cacheSubdirNames.contains(sub) else { return nil }
        return (appDir, sub)
    }

    static func matches(path: String, home: String) -> Bool {
        appAndSubdir(path: path, home: home) != nil
    }

    static func ensureStopped(path: String, home: String, processes: [ActivityInspector.Entry]? = nil) throws {
        try ScanCancellation.check()
        guard let (appDir, _) = appAndSubdir(path: path, home: home) else {
            throw SweepError.denied("应用支持缓存路径未确认")
        }
        let lowerApp = appDir.lowercased()
        let compactApp = lowerApp.replacingOccurrences(of: " ", with: "")
        #if os(macOS)
        for running in NSWorkspace.shared.runningApplications {
            if let bid = running.bundleIdentifier?.lowercased(),
               (bid == lowerApp || (compactApp.count >= 4 && bid.hasSuffix("." + compactApp))) {
                throw SweepError.denied("\(running.localizedName ?? appDir) 正在运行，请先退出后再清理其应用缓存")
            }
            if let name = running.localizedName?.lowercased() {
                let compactName = name.replacingOccurrences(of: " ", with: "")
                if name == lowerApp || compactName == compactApp {
                    throw SweepError.denied("\(running.localizedName ?? appDir) 正在运行，请先退出后再清理其应用缓存")
                }
            }
        }
        #endif
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let list: [ActivityInspector.Entry]
        if let processes {
            list = processes
        } else {
            let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,command="], timeout: 3)
            list = try ActivityInspector.processes(output, ownPID: ownPID)
        }
        for process in list where process.pid != ownPID {
            try ScanCancellation.check()
            let cmdLower = process.command.lowercased()
            if cmdLower.contains("/" + lowerApp + ".app/") || cmdLower.contains("/application support/" + lowerApp + "/") {
                throw SweepError.denied("\(appDir) 相关进程仍在运行，请先退出后再清理缓存")
            }
        }
    }

    static func verify(path: String, home: String, reverifyTree: Bool = true) throws -> FileSnapshot {
        guard matches(path: path, home: home) else {
            throw SweepError.denied("不是已登记的应用支持缓存子目录")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        let parentPath = URL(fileURLWithPath: path).deletingLastPathComponent().path
        let parentDir = try SafeDirectory(path: parentPath)
        let parentID = try parentDir.ownIdentity
        guard parentID.owner == as_current_uid(), parentID.device == homeDevice else {
            throw SweepError.denied("应用支持目录所有者或卷未确认")
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("应用支持缓存不是当前用户同卷对象")
        }
        if reverifyTree { try SafeFilesystem.verify(snapshot) }
        return snapshot
    }
}
