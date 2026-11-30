import Foundation
import CFSafety
#if os(macOS)
import Darwin
#endif

public struct TrashedAppAlert: Identifiable, Hashable, Sendable {
    public let id: UUID
    public let appName: String
    public let bundleIdentifier: String
    public let trashedAppPath: String
    public let leftoverPaths: [String]
    public let totalBytes: Int64
    public let detectedAt: Date
}

/// Lightweight, zero-polling `~/.Trash` watcher for detecting trashed app bundles.
/// Uses a single kernel `DispatchSourceFileSystemObject` on `~/.Trash` only while App Sweep is open.
///
/// Safety guarantees:
/// - Never deletes anything automatically — only surfaces an actionable alert with exact leftover list.
/// - Ignores `com.apple.*` bundles and ignores any app that still has another installed copy in
///   `/Applications` or `~/Applications` (prevents false alerts during app updates!).
/// - Strictly verifies same-volume current-user ownership before reporting or cleaning leftovers.
public final class TrashSentinelMonitor: @unchecked Sendable {
    private let policy: SafetyPolicy
    private let queue = DispatchQueue(label: "org.appsweep.trash-sentinel", qos: .utility)
    private var fd: Int32 = -1
    private var source: DispatchSourceFileSystemObject?
    private var seenTrashApps = Set<String>()
    private let onAlert: @Sendable (TrashedAppAlert) -> Void

    public init(policy: SafetyPolicy = .current, onAlert: @escaping @Sendable (TrashedAppAlert) -> Void) {
        self.policy = policy
        self.onAlert = onAlert
    }

    deinit { stop() }

    public func start() {
        #if os(macOS)
        queue.async { [weak self] in
            guard let self, self.source == nil else { return }
            let trashPath = self.policy.home + "/.Trash"
            // Snapshot apps already in Trash before monitoring starts so we only alert on NEWLY trashed apps
            self.seenTrashApps = Set(self.currentTrashedAppNames(trashPath: trashPath))
            let descriptor = Darwin.open(trashPath, O_EVTONLY)
            guard descriptor >= 0 else { return }
            self.fd = descriptor
            let src = DispatchSource.makeFileSystemObjectSource(fileDescriptor: descriptor, eventMask: [.write, .rename, .extend], queue: self.queue)
            src.setEventHandler { [weak self] in
                self?.handleTrashChange()
            }
            src.setCancelHandler { [weak self] in
                if let d = self?.fd, d >= 0 { Darwin.close(d); self?.fd = -1 }
            }
            self.source = src
            src.resume()
        }
        #endif
    }

    public func stop() {
        queue.async { [weak self] in
            guard let self else { return }
            self.source?.cancel()
            self.source = nil
        }
    }

    /// Directly inspect a specific `.app` inside `~/.Trash` (also used by unit tests and manual trigger).
    public static func inspectTrashedApp(at appPath: String, policy: SafetyPolicy) -> TrashedAppAlert? {
        let fm = FileManager.default
        guard appPath.hasSuffix(".app"), fm.fileExists(atPath: appPath) else { return nil }
        let plistPath = appPath + "/Contents/Info.plist"
        guard let plist = NSDictionary(contentsOfFile: plistPath),
              let bid = plist["CFBundleIdentifier"] as? String,
              AppInspector.validIdentifier(bid) else { return nil }
        let lowerBID = bid.lowercased()
        guard !lowerBID.hasPrefix("com.apple."), !lowerBID.contains("appsweep") else { return nil }

        // Crucial safety check: if another copy with the same bundle ID is still installed,
        // the user is probably replacing/upgrading an app — DO NOT offer to delete its data!
        if isBundleStillInstalled(bundleID: bid, home: policy.home) { return nil }

        guard let homeDev = try? SafeDirectory(path: policy.home).ownIdentity.device else { return nil }
        let appName = (plist["CFBundleDisplayName"] as? String)
            ?? (plist["CFBundleName"] as? String)
            ?? URL(fileURLWithPath: appPath).deletingPathExtension().lastPathComponent

        let candidatePaths = [
            policy.home + "/Library/Caches/" + bid,
            policy.home + "/Library/Preferences/" + bid + ".plist",
            policy.home + "/Library/Application Support/" + bid,
            policy.home + "/Library/Saved Application State/" + bid + ".savedState",
            policy.home + "/Library/Logs/" + bid,
            policy.home + "/Library/HTTPStorages/" + bid,
            policy.home + "/Library/WebKit/" + bid,
            policy.home + "/Library/Containers/" + bid
        ]

        var found: [String] = []
        var total: Int64 = 0
        for p in candidatePaths {
            guard fm.fileExists(atPath: p) else { continue }
            guard let snap = try? SafeFilesystem.snapshot(p, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true),
                  snap.identity.owner == as_current_uid(),
                  snap.identity.device == homeDev else { continue }
            found.append(p)
            total += snap.bytes
        }
        guard !found.isEmpty else { return nil }
        return TrashedAppAlert(
            id: UUID(),
            appName: appName,
            bundleIdentifier: bid,
            trashedAppPath: appPath,
            leftoverPaths: found,
            totalBytes: total,
            detectedAt: Date()
        )
    }

    private func handleTrashChange() {
        let trashPath = policy.home + "/.Trash"
        let current = Set(currentTrashedAppNames(trashPath: trashPath))
        let added = current.subtracting(seenTrashApps)
        seenTrashApps = current
        for name in added.sorted() {
            let appPath = trashPath + "/" + name
            if let alert = Self.inspectTrashedApp(at: appPath, policy: policy) {
                onAlert(alert)
            }
        }
    }

    private func currentTrashedAppNames(trashPath: String) -> [String] {
        (try? FileManager.default.contentsOfDirectory(atPath: trashPath))?.filter { $0.hasSuffix(".app") } ?? []
    }

    private static func isBundleStillInstalled(bundleID: String, home: String) -> Bool {
        let lowerTarget = bundleID.lowercased()
        let roots = ["/Applications", home + "/Applications"]
        let fm = FileManager.default
        for root in roots {
            guard let items = try? fm.contentsOfDirectory(atPath: root) else { continue }
            for name in items where name.hasSuffix(".app") {
                let p = root + "/" + name + "/Contents/Info.plist"
                if let plist = NSDictionary(contentsOfFile: p),
                   let bid = (plist["CFBundleIdentifier"] as? String)?.lowercased(),
                   bid == lowerTarget {
                    return true
                }
            }
        }
        return false
    }
}
