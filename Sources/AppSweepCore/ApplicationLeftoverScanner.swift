import Foundation
import CFSafety
#if os(macOS)
import CoreServices
import Darwin
#endif

public enum ApplicationInstallSource: String, Codable, Sendable {
    case appStore = "App Store"
    case homebrew = "Homebrew"
    case standalone = "独立安装"
}

public struct EnrichedApplicationInfo: Identifiable, Sendable, Hashable, Codable {
    public var id: String { path }
    public let path: String
    public let name: String
    public let bundleIdentifier: String
    public let version: String?
    public let buildVersion: String?
    public let bytes: Int64
    public let lastUsedAt: Date?
    public let modifiedAt: Date?
    public let installSource: ApplicationInstallSource
    public let signed: Bool
    public let protectedReason: String?

    public var versionSummary: String? {
        switch (version?.trimmingCharacters(in: .whitespacesAndNewlines), buildVersion?.trimmingCharacters(in: .whitespacesAndNewlines)) {
        case let (v?, b?) where !v.isEmpty && !b.isEmpty && v != b:
            return "v\(v) (\(b))"
        case let (v?, _) where !v.isEmpty:
            return "v\(v)"
        case let (_, b?) where !b.isEmpty:
            return "Build \(b)"
        default:
            return nil
        }
    }

    public var isUnusedOver90Days: Bool {
        guard let lastUsedAt else { return false }
        return Date().timeIntervalSince(lastUsedAt) > 90 * 86400
    }
}

public struct OrphanLeftoverItem: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let path: String
    public let locationTitle: String
    public let bytes: Int64
    public let requiresAdmin: Bool
    public let suggestedCommand: String?

    public init(
        id: UUID,
        path: String,
        locationTitle: String,
        bytes: Int64,
        requiresAdmin: Bool = false,
        suggestedCommand: String? = nil
    ) {
        self.id = id
        self.path = path
        self.locationTitle = locationTitle
        self.bytes = bytes
        self.requiresAdmin = requiresAdmin
        self.suggestedCommand = suggestedCommand
    }

    private enum CodingKeys: String, CodingKey {
        case id, path, locationTitle, bytes, requiresAdmin, suggestedCommand
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UUID.self, forKey: .id)
        path = try c.decode(String.self, forKey: .path)
        locationTitle = try c.decode(String.self, forKey: .locationTitle)
        bytes = try c.decode(Int64.self, forKey: .bytes)
        requiresAdmin = try c.decodeIfPresent(Bool.self, forKey: .requiresAdmin) ?? false
        suggestedCommand = try c.decodeIfPresent(String.self, forKey: .suggestedCommand)
    }

    public var isUserDataLocation: Bool {
        if requiresAdmin { return false }
        if path.contains("/Library/Application Support/CrashReporter/") { return false }
        if path.contains("/Library/Application Support/com.apple.sharedfilelist/") { return false }
        if path.hasPrefix("/usr/local/bin/") || path.hasPrefix("/opt/homebrew/bin/") || path.contains("/.local/bin/") { return false }
        if path.hasPrefix("/private/var/db/receipts/") { return false }
        return path.contains("/Library/Application Support/")
            || path.contains("/Library/Preferences/")
            || path.contains("/Library/Containers/")
            || path.contains("/Library/Group Containers/")
            || path.contains("/Library/Application Scripts/")
            || path.contains("/Library/HTTPStorages/")
            || path.contains("/Library/WebKit/")
    }
}

public struct OrphanLeftoverGroup: Identifiable, Sendable, Hashable, Codable {
    public var id: String { bundleIdentifier }
    public let bundleIdentifier: String
    public let displayName: String
    public let items: [OrphanLeftoverItem]
    public var totalBytes: Int64 { items.reduce(0) { $0 + $1.bytes } }

    public init(bundleIdentifier: String, displayName: String, items: [OrphanLeftoverItem]) {
        self.bundleIdentifier = bundleIdentifier
        self.displayName = displayName
        self.items = items
    }
}

public struct AppResetResult: Sendable {
    public let applicationPath: String
    public let applicationName: String
    public let clearedCount: Int
    public let freedBytes: Int64
    public let recoveryBatchID: UUID?
    public let issue: String?
}

/// Powers Applications management enhancements (metadata enrichment, orphan leftovers, app reset):
/// 1. Enriched app catalog (size, last-used date, install source, unused >90d filter)
/// 2. Automatic Orphan Leftovers scanner (remnants of already-uninstalled apps)
/// 3. Application Reset (clears app state/prefs/caches while keeping the .app bundle intact)
public actor ApplicationManagementService {
    private let policy: SafetyPolicy

    public init(policy: SafetyPolicy = .current) {
        self.policy = policy
    }

    public func enrichApplications(_ apps: [ApplicationIdentity]) async -> [EnrichedApplicationInfo] {
        let homebrewApps = Self.homebrewCaskAppNames()
        var results: [EnrichedApplicationInfo] = []
        results.reserveCapacity(apps.count)

        for app in apps where !app.path.isEmpty {
            if Task.isCancelled { break }
            let url = URL(fileURLWithPath: app.path)
            var st = stat()
            let dev: UInt64 = lstat(app.path, &st) == 0 ? UInt64(st.st_dev) : 0
            let bytes = dev > 0 ? DiskTreeScanner.quickPhysicalSize(path: app.path, rootDevice: dev) : 0
            let info = (try? AppInspector.metadata(app.path, component: false).0) ?? [:]
            let version = info["CFBundleShortVersionString"] as? String
            let buildVersion = info["CFBundleVersion"] as? String
            let lastUsed = Self.lastUsedDate(for: app.path)
            let modifiedAt = (try? FileManager.default.attributesOfItem(atPath: app.path)[.modificationDate] as? Date)
            let source: ApplicationInstallSource = {
                if FileManager.default.fileExists(atPath: app.path + "/Contents/_MASReceipt/receipt") { return .appStore }
                if homebrewApps.contains(url.lastPathComponent.lowercased()) { return .homebrew }
                return .standalone
            }()
            results.append(EnrichedApplicationInfo(
                path: app.path,
                name: app.name,
                bundleIdentifier: app.bundleIdentifier,
                version: version,
                buildVersion: buildVersion,
                bytes: bytes,
                lastUsedAt: lastUsed,
                modifiedAt: modifiedAt,
                installSource: source,
                signed: app.signed,
                protectedReason: app.protectedReason
            ))
        }
        return results.sorted { $0.bytes > $1.bytes }
    }

    static func recentDocumentsDirectory(home: String) -> String {
        home + "/Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.ApplicationRecentDocuments"
    }

    static func extractRecentDocumentsBundleID(from filename: String) -> String? {
        guard let dot = filename.lastIndex(of: ".") else { return nil }
        let ext = String(filename[filename.index(after: dot)...]).lowercased()
        guard ext.range(of: #"^sfl[0-9]*$"#, options: .regularExpression) != nil else { return nil }
        let stem = String(filename[..<dot])
        let lowerStem = stem.lowercased()
        guard !lowerStem.hasPrefix("com.apple."),
              !lowerStem.contains("appsweep"),
              !lowerStem.contains("app-sweep"),
              looksLikeThirdPartyBundleID(lowerStem) else { return nil }
        return stem
    }

    /// Scans ~/Library for orphaned reverse-DNS app folders whose owner app is no longer installed.
    public func scanOrphanLeftovers(
        installedApps: [ApplicationIdentity]? = nil,
        cliBinDirectories: [String]? = nil,
        receiptsDirectory: String? = nil
    ) async throws -> [OrphanLeftoverGroup] {
        let apps: [ApplicationIdentity]
        if let installedApps {
            apps = installedApps
        } else {
            apps = (try? AppInspector.inventory(home: policy.home)) ?? []
        }

        // Collect all installed bundle IDs + prefixes (including /System/Applications),
        // excluding support/helper .app bundles left inside ~/Library (e.g. orphaned updaters
        // under ~/Library/Application Support) so they cannot mask an uninstalled parent app.
        let home = policy.home
        let libraryRoot = home + "/Library"
        let activeApps = apps.filter { !$0.path.isEmpty && !SafetyPolicy.contains(libraryRoot, $0.path) }
        var knownIDs = Set(activeApps.map { $0.bundleIdentifier.lowercased() }.filter { !$0.isEmpty })
        for sysDir in ["/System/Applications", "/System/Applications/Utilities", "/Applications/Utilities"] {
            if let names = try? FileManager.default.contentsOfDirectory(atPath: sysDir) {
                for name in names where name.hasSuffix(".app") {
                    if let id = try? AppInspector.metadata(sysDir + "/" + name, component: false).0["CFBundleIdentifier"] as? String {
                        knownIDs.insert(id.lowercased())
                    }
                }
            }
        }
        // Also collect known top-level app names (lowercased), excluding embedded components
        // inside another .app bundle so generic helpers like "Updater.app" never suppress orphans.
        let topLevelApps = activeApps.filter { !$0.path.contains(".app/") }
        let knownNames = Set(topLevelApps.map { $0.name.lowercased() })
        let genericComponentSegments: Set<String> = [
            "updater", "helper", "agent", "menu", "daemon", "service", "launcher",
            "extension", "cli", "helpertool", "renderer", "plugin", "monitor",
            "notifier", "sync", "widget", "client", "worker", "crashpad", "autoupdate"
        ]

        // Always protect core OS, runtime, toolchain, and vendor-shared namespaces
        let protectedPrefixes = [
            "com.apple.", "org.appsweep.", "com.fantasyce.appsweep",
            "group.com.apple.", "group.org.appsweep.", "group.com.fantasyce.appsweep",
            "com.google.keystone", "com.microsoft.autoupdate",
            "org.swift.", "com.openai.codex", "com.anthropic."
        ]

        let locations: [(relative: String, title: String, stripSuffix: String?, optionalSuffix: String?, allowTeamOrGroupPrefix: Bool)] = [
            ("/Library/Application Support", "应用支持数据", nil, nil, false),
            ("/Library/Caches", "应用缓存", nil, nil, false),
            ("/Library/Preferences", "偏好设置", ".plist", nil, false),
            ("/Library/Containers", "沙箱容器", nil, nil, false),
            ("/Library/Group Containers", "应用组容器", nil, nil, true),
            ("/Library/Application Scripts", "应用脚本", nil, nil, true),
            ("/Library/Saved Application State", "窗口恢复状态", ".savedState", nil, false),
            ("/Library/HTTPStorages", "网络存储", nil, ".binarycookies", false),
            ("/Library/Logs", "应用日志", nil, nil, false),
            ("/Library/WebKit", "WebKit 数据", nil, nil, false)
        ]

        guard let homeDev = try? SafeDirectory(path: home).ownIdentity.device else { return [] }
        var grouped: [String: [OrphanLeftoverItem]] = [:]
        var seenPaths = Set<String>()

        func isKnownInstalled(_ lowerID: String) -> Bool {
            if protectedPrefixes.contains(where: { lowerID.hasPrefix($0) }) { return true }
            if knownIDs.contains(lowerID) { return true }
            if knownIDs.contains(where: { lowerID.hasPrefix($0 + ".") || $0.hasPrefix(lowerID + ".") }) { return true }
            if let lastSeg = lowerID.split(separator: ".").last.map(String.init),
               lastSeg.count >= 4,
               !genericComponentSegments.contains(lastSeg),
               knownNames.contains(where: { $0.replacingOccurrences(of: " ", with: "") == lastSeg }) {
                return true
            }
            return false
        }

        for loc in locations {
            try Task.checkCancellation()
            let dir = home + loc.relative
            guard let listed = FastDirectoryReader.list(dir), listed.device == homeDev else { continue }
            for entry in listed.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 {
                let name = entry.name
                guard let rawID = Self.extractOrphanBundleID(
                    from: name,
                    requiredSuffix: loc.stripSuffix,
                    optionalSuffix: loc.optionalSuffix,
                    allowTeamOrGroupPrefix: loc.allowTeamOrGroupPrefix
                ) else { continue }
                let lowerID = rawID.lowercased()
                if isKnownInstalled(lowerID) { continue }
                let fullPath = dir + "/" + name
                if loc.relative != "/Library/Saved Application State", policy.protectedDenial(fullPath) != nil { continue }
                guard seenPaths.insert(fullPath).inserted else { continue }
                let bytes = DiskTreeScanner.quickPhysicalSize(path: fullPath, rootDevice: homeDev)
                grouped[rawID, default: []].append(OrphanLeftoverItem(
                    id: UUID(),
                    path: fullPath,
                    locationTitle: loc.title,
                    bytes: bytes
                ))
            }
        }

        // Scan ~/Library/LaunchAgents for orphaned user agents whose AssociatedBundleIdentifiers
        // (or reverse-DNS Label) belong to an uninstalled app, and trace their ProgramArguments
        // to exclusive ~/Library/Application Support/<AppFolder> directories (e.g. standalone updaters).
        let launchAgentsDir = home + "/Library/LaunchAgents"
        let sharedSupportVendors: Set<String> = [
            "apple", "app sweep", "google", "microsoft", "mozilla", "adobe", "jetbrains",
            "icloud", "crashreporter", "knowledge", "callhistorydb", "dock", "syncservices"
        ]
        if let listedAgents = FastDirectoryReader.list(launchAgentsDir), listedAgents.device == homeDev {
            for entry in listedAgents.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 && entry.name.hasSuffix(".plist") {
                try Task.checkCancellation()
                let plistPath = launchAgentsDir + "/" + entry.name
                guard let data = try? Data(contentsOf: URL(fileURLWithPath: plistPath)),
                      let dict = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any] else { continue }
                let associatedIDs: [String] = {
                    if let s = dict["AssociatedBundleIdentifiers"] as? String { return [s] }
                    if let arr = dict["AssociatedBundleIdentifiers"] as? [String] { return arr }
                    return []
                }()
                let labelID = (dict["Label"] as? String) ?? String(entry.name.dropLast(6))
                let ownerID = associatedIDs.first(where: { Self.looksLikeThirdPartyBundleID($0.lowercased()) })
                    ?? (Self.looksLikeThirdPartyBundleID(labelID.lowercased()) ? labelID : nil)
                guard let ownerID else { continue }
                let lowerOwner = ownerID.lowercased()
                guard !isKnownInstalled(lowerOwner) else { continue }
                // Check ProgramArguments / Program: only treat as orphan if target is absent OR lives inside ~/Library/Application Support
                let program: String? = {
                    if let args = dict["ProgramArguments"] as? [String], let first = args.first { return first }
                    return dict["Program"] as? String
                }()
                let supportPrefix = home + "/Library/Application Support/"
                let pointsIntoSupport = program?.hasPrefix(supportPrefix) == true
                let programExists = program.map { FileManager.default.fileExists(atPath: $0) } ?? false
                // If the LaunchAgent points to an existing binary outside ~/Library/Application Support (e.g. /usr/local/bin), keep it.
                if programExists && !pointsIntoSupport { continue }

                if seenPaths.insert(plistPath).inserted {
                    let bytes = DiskTreeScanner.quickPhysicalSize(path: plistPath, rootDevice: homeDev)
                    grouped[ownerID, default: []].append(OrphanLeftoverItem(
                        id: UUID(),
                        path: plistPath,
                        locationTitle: "孤儿后台启动项",
                        bytes: bytes
                    ))
                }
                if let program, pointsIntoSupport {
                    let rel = String(program.dropFirst(supportPrefix.count))
                    if let topFolder = rel.split(separator: "/").first.map(String.init),
                       !topFolder.isEmpty,
                       !sharedSupportVendors.contains(topFolder.lowercased()) {
                        let supportFolder = supportPrefix + topFolder
                        if policy.protectedDenial(supportFolder) == nil,
                           FileManager.default.fileExists(atPath: supportFolder),
                           seenPaths.insert(supportFolder).inserted {
                            let bytes = DiskTreeScanner.quickPhysicalSize(path: supportFolder, rootDevice: homeDev)
                            grouped[ownerID, default: []].append(OrphanLeftoverItem(
                                id: UUID(),
                                path: supportFolder,
                                locationTitle: "关联支持目录",
                                bytes: bytes
                            ))
                        }
                    }
                }
            }
        }

        // Scan ApplicationRecentDocuments/*.sfl* with case-insensitive bundle ID matching
        let recentDocsDir = Self.recentDocumentsDirectory(home: home)
        if let listedRecents = FastDirectoryReader.list(recentDocsDir), listedRecents.device == homeDev {
            for entry in listedRecents.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 && entry.entry.is_dir == 0 && entry.entry.owner == as_current_uid() {
                try Task.checkCancellation()
                guard let rawID = Self.extractRecentDocumentsBundleID(from: entry.name) else { continue }
                let lowerID = rawID.lowercased()
                if isKnownInstalled(lowerID) { continue }
                let fullPath = recentDocsDir + "/" + entry.name
                guard seenPaths.insert(fullPath).inserted else { continue }
                let bytes = DiskTreeScanner.quickPhysicalSize(path: fullPath, rootDevice: homeDev)
                grouped[rawID, default: []].append(OrphanLeftoverItem(
                    id: UUID(),
                    path: fullPath,
                    locationTitle: "最近文档记录",
                    bytes: bytes
                ))
            }
        }

        // Corroborate non-reverse-DNS ~/Library/Application Support/<AppName> folders using:
        // 1) existing reverse-DNS orphan groups in `grouped`
        // 2) uninstalled .app records in App Sweep's Recovery Vault
        // 3) orphaned CrashReporter <AppName>_<UUID>.plist records
        let installedFolderKeys: Set<String> = Set(topLevelApps.flatMap { app -> [String] in
            var keys = [app.name.lowercased()]
            if !app.path.isEmpty {
                keys.append(URL(fileURLWithPath: app.path).deletingPathExtension().lastPathComponent.lowercased())
                if app.path.hasSuffix(".app") {
                    keys.append(contentsOf: SupportApplicationNameRule.candidateFolderNames(
                        appPath: app.path,
                        appName: app.name,
                        identifier: app.bundleIdentifier
                    ).map { $0.lowercased() })
                }
            }
            if !app.bundleIdentifier.isEmpty {
                keys.append(app.bundleIdentifier.lowercased())
                if let last = app.bundleIdentifier.split(separator: ".").last {
                    keys.append(String(last).lowercased())
                }
            }
            return keys
        }.flatMap { [$0, $0.replacingOccurrences(of: " ", with: "")] })

        let vaultUninstalled = Self.uninstalledAppNamesFromRecoveryVault(home: home)
        var stemToVaultBundleID: [String: String] = [:]
        for (appName, bundleID) in vaultUninstalled {
            let lower = appName.lowercased()
            if stemToVaultBundleID[lower] == nil { stemToVaultBundleID[lower] = bundleID }
        }

        var corroboratedNames: [String: String] = [:] // normalized lowercase name -> canonical ownerID
        func recordCorroborated(_ name: String, ownerID: String) {
            let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !SupportApplicationNameRule.isProtectedOrGenericName(trimmed) else { return }
            let lower = trimmed.lowercased()
            let compact = lower.replacingOccurrences(of: " ", with: "")
            guard !installedFolderKeys.contains(lower), !installedFolderKeys.contains(compact) else { return }
            if corroboratedNames[lower] == nil { corroboratedNames[lower] = ownerID }
            if compact.count >= 4, corroboratedNames[compact] == nil { corroboratedNames[compact] = ownerID }
        }
        for groupID in grouped.keys.sorted() {
            let display = Self.friendlyDisplayName(for: groupID)
            recordCorroborated(display, ownerID: groupID)
            if let last = groupID.split(separator: ".").last.map(String.init),
               last.count >= 3,
               !Self.isGenericOrGeneratedSegment(last) {
                recordCorroborated(last, ownerID: groupID)
            }
        }
        for (appName, bundleID) in vaultUninstalled {
            guard !isKnownInstalled(bundleID.lowercased()) else { continue }
            recordCorroborated(appName, ownerID: bundleID)
        }
        let crashDir = home + "/Library/Application Support/CrashReporter"
        if let listedCrash = FastDirectoryReader.list(crashDir), listedCrash.device == homeDev {
            for entry in listedCrash.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 && entry.name.hasSuffix(".plist") {
                let base = String(entry.name.dropLast(".plist".count))
                guard let sep = base.lastIndex(of: "_"),
                      UUID(uuidString: String(base[base.index(after: sep)...])) != nil else { continue }
                let stem = String(base[..<sep])
                guard stem.count >= 4, !Self.isGenericOrGeneratedSegment(stem) else { continue }
                recordCorroborated(stem, ownerID: "app-name." + stem.lowercased())
            }
        }
        let supportRoot = home + "/Library/Application Support"
        if let listedSupport = FastDirectoryReader.list(supportRoot), listedSupport.device == homeDev {
            for entry in listedSupport.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 && entry.entry.is_dir != 0 {
                try Task.checkCancellation()
                let name = entry.name
                let lower = name.lowercased()
                let compact = lower.replacingOccurrences(of: " ", with: "")
                guard !SupportApplicationNameRule.isProtectedOrGenericName(name),
                      !installedFolderKeys.contains(lower),
                      !installedFolderKeys.contains(compact),
                      let ownerID = corroboratedNames[lower] ?? corroboratedNames[compact],
                      SupportApplicationNameRule.isEligibleFolderName(name, identifier: ownerID),
                      !isKnownInstalled(ownerID.lowercased()) else { continue }
                let fullPath = supportRoot + "/" + name
                guard policy.protectedDenial(fullPath) == nil,
                      seenPaths.insert(fullPath).inserted else { continue }
                let bytes = DiskTreeScanner.quickPhysicalSize(path: fullPath, rootDevice: homeDev)
                grouped[ownerID, default: []].append(OrphanLeftoverItem(
                    id: UUID(),
                    path: fullPath,
                    locationTitle: "应用支持数据",
                    bytes: bytes
                ))
            }
        }

        // Dangling CLI symlinks pointing into missing .app bundles
        for link in CLISymlinkInspector.danglingApplicationSymlinks(home: home, binDirectories: cliBinDirectories) {
            try Task.checkCancellation()
            guard seenPaths.insert(link.path).inserted else { continue }
            let appStem = URL(fileURLWithPath: link.applicationPath).deletingPathExtension().lastPathComponent
            let ownerID = stemToVaultBundleID[appStem.lowercased()] ?? ("cli-symlink." + appStem.lowercased())
            grouped[ownerID, default: []].append(OrphanLeftoverItem(
                id: UUID(),
                path: link.path,
                locationTitle: "失效 CLI 软链接",
                bytes: 0,
                requiresAdmin: !link.isUserWritable,
                suggestedCommand: link.isUserWritable ? nil : link.suggestedCommand
            ))
        }

        // Orphaned exclusive installer .pkg receipts whose .app bundle is absent
        let effectiveReceiptsDir = receiptsDirectory ?? ((try? SystemIdentity.home()) == home ? "/private/var/db/receipts" : nil)
        if let effectiveReceiptsDir {
            for receipt in InstallerReceiptInspector.orphanedApplicationReceipts(receiptsDirectory: effectiveReceiptsDir, home: home) {
                try Task.checkCancellation()
                guard seenPaths.insert(receipt.plistPath).inserted else { continue }
                let appStem = URL(fileURLWithPath: receipt.applicationPath).deletingPathExtension().lastPathComponent
                let ownerID = stemToVaultBundleID[appStem.lowercased()] ?? receipt.packageIdentifier
                var bytes: Int64 = 0
                var st = stat()
                if lstat(receipt.plistPath, &st) == 0 { bytes += Int64(st.st_size) }
                if lstat(receipt.bomPath, &st) == 0 { bytes += Int64(st.st_size) }
                grouped[ownerID, default: []].append(OrphanLeftoverItem(
                    id: UUID(),
                    path: receipt.plistPath,
                    locationTitle: "安装包收据",
                    bytes: bytes,
                    requiresAdmin: true,
                    suggestedCommand: receipt.suggestedCommand
                ))
            }
        }

        return Self.mergeOrphanFamilies(grouped, isKnownInstalled: isKnownInstalled)
    }

    static func isGenericOrGeneratedSegment(_ rawSegment: String) -> Bool {
        let lower = rawSegment.lowercased()
        let genericSegments: Set<String> = [
            "updater", "helper", "agent", "menu", "daemon", "service", "launcher",
            "extension", "cli", "helpertool", "renderer", "plugin", "monitor",
            "notifier", "sync", "widget", "client", "worker", "crashpad", "autoupdate",
            "candidate", "prefs", "preferences", "settings",
            "cache", "caches", "data", "state", "temp", "tmp", "log", "logs",
            "crash", "diagnostic", "diagnostics", "crashreporter", "shipit", "squirrel",
            "loginitem", "loginhelper", "share", "intent", "quicklook", "spotlight"
        ]
        if genericSegments.contains(lower) { return true }
        if lower.count >= 6 && lower.allSatisfy({ $0.isASCII && $0.isHexDigit }) { return true }
        if lower.range(of: #"(?:^|[^0-9])20\d{6}(?:[^0-9]|$)|(?:^|[^0-9])20\d{2}-\d{2}-\d{2}(?:[^0-9]|$)"#, options: .regularExpression) != nil {
            return true
        }
        return false
    }

    static func friendlyDisplayName(for bundleIdentifier: String) -> String {
        let parts = bundleIdentifier.split(separator: ".").map(String.init)
        let candidate: String
        if parts.count >= 4, !isGenericOrGeneratedSegment(parts[3]) {
            candidate = parts[3]
        } else if parts.count >= 3 {
            candidate = parts[2]
        } else {
            candidate = parts.last ?? bundleIdentifier
        }
        guard !candidate.isEmpty else { return bundleIdentifier }
        return candidate.prefix(1).uppercased() + candidate.dropFirst()
    }

    static func mergeOrphanFamilies(
        _ rawGrouped: [String: [OrphanLeftoverItem]],
        isKnownInstalled: (String) -> Bool = { _ in false }
    ) -> [OrphanLeftoverGroup] {
        let sorted = rawGrouped.sorted { lhs, rhs in
            let lCount = lhs.key.split(separator: ".").count
            let rCount = rhs.key.split(separator: ".").count
            if lCount != rCount { return lCount < rCount }
            return lhs.key.lowercased() < rhs.key.lowercased()
        }
        var merged: [String: [OrphanLeftoverItem]] = [:]
        var lowerToCanonical: [String: String] = [:]

        for (rawID, items) in sorted {
            let parts = rawID.split(separator: ".").map(String.init)
            var canonical: String?
            if let existing = lowerToCanonical[rawID.lowercased()] {
                canonical = existing
            } else if parts.count >= 4 {
                for k in 3..<parts.count {
                    let prefixLower = parts[0..<k].joined(separator: ".").lowercased()
                    if let existing = lowerToCanonical[prefixLower] {
                        canonical = existing
                        break
                    }
                }
            }
            if canonical == nil, parts.count >= 4 {
                let root3 = parts[0..<3].joined(separator: ".")
                let lowerRoot3 = root3.lowercased()
                if !isKnownInstalled(lowerRoot3),
                   (parts.count >= 5 || isGenericOrGeneratedSegment(parts[3])) {
                    canonical = lowerToCanonical[lowerRoot3] ?? root3
                    lowerToCanonical[lowerRoot3] = canonical
                }
            }
            let targetKey = canonical ?? rawID
            lowerToCanonical[targetKey.lowercased()] = targetKey
            merged[targetKey, default: []].append(contentsOf: items)
        }

        return merged.map { id, items in
            var seen = Set<String>()
            let unique = items.filter { seen.insert($0.path).inserted }.sorted { $0.bytes > $1.bytes }
            return OrphanLeftoverGroup(
                bundleIdentifier: id,
                displayName: friendlyDisplayName(for: id),
                items: unique
            )
        }
        .sorted { $0.totalBytes > $1.totalBytes }
    }

    public static func crashReporterPlistPaths(forApplicationAt appPath: String, home: String) -> [String] {
        guard !appPath.isEmpty, appPath.hasSuffix(".app") else { return [] }
        let genericNames: Set<String> = [
            "sh", "bash", "zsh", "python", "python3", "node", "npm", "ruby", "perl", "java",
            "helper", "agent", "updater", "launcher", "worker", "service", "daemon", "cli", "app"
        ]
        var knownExecutables = Set<String>()
        func record(_ raw: String?) {
            guard let name = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
                  name.count >= 3,
                  !name.contains("/"),
                  !genericNames.contains(name.lowercased()) else { return }
            knownExecutables.insert(name)
        }

        let fm = FileManager.default
        if let info = try? AppInspector.metadata(appPath, component: false).0 {
            record(info["CFBundleExecutable"] as? String)
        }
        let macOSDir = appPath + "/Contents/MacOS"
        if let names = try? fm.contentsOfDirectory(atPath: macOSDir) {
            for name in names {
                let full = macOSDir + "/" + name
                var st = stat()
                if lstat(full, &st) == 0,
                   (st.st_mode & S_IFMT) == S_IFREG,
                   (st.st_mode & 0o111) != 0 {
                    record(name)
                }
            }
        }
        for subDir in [
            appPath + "/Contents/Helpers",
            appPath + "/Contents/Library/LoginItems",
            appPath + "/Contents/XPCServices"
        ] {
            guard let entries = try? fm.contentsOfDirectory(atPath: subDir) else { continue }
            for entry in entries where entry.hasSuffix(".app") || entry.hasSuffix(".xpc") || entry.hasSuffix(".appex") {
                if let info = try? AppInspector.metadata(subDir + "/" + entry, component: true).0 {
                    record(info["CFBundleExecutable"] as? String)
                }
            }
        }
        guard !knownExecutables.isEmpty else { return [] }
        let crashDir = home + "/Library/Application Support/CrashReporter"
        guard let homeDev = try? SafeDirectory(path: home).ownIdentity.device,
              let listed = FastDirectoryReader.list(crashDir),
              listed.device == homeDev else { return [] }
        var matches: [String] = []
        for entry in listed.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 {
            let name = entry.name
            guard name.hasSuffix(".plist") else { continue }
            let base = String(name.dropLast(".plist".count))
            guard let sep = base.lastIndex(of: "_") else { continue }
            let stem = String(base[..<sep])
            let uuidText = String(base[base.index(after: sep)...])
            guard UUID(uuidString: uuidText) != nil,
                  knownExecutables.contains(stem) else { continue }
            matches.append(crashDir + "/" + name)
        }
        return matches.sorted()
    }

    public func removeLeftoverPaths(
        _ paths: [String],
        disposition: CleanupDisposition = .directDelete,
        cliBinDirectories: [String]? = nil
    ) async throws -> DirectCleanupResult {
        guard policy.executionEnabled else { throw SweepError.denied(policy.limitation ?? "只读模式") }
        let home = policy.home
        let crashReporterParent = home + "/Library/Application Support/CrashReporter"
        let recentDocsParent = Self.recentDocumentsDirectory(home: home)
        let allowedBinDirs = cliBinDirectories ?? ((try? SystemIdentity.home()) == home ? CLISymlinkInspector.defaultBinDirectories(home: home) : [home + "/.local/bin"])
        let allowedParents = [
            home + "/Library/Application Support",
            crashReporterParent,
            recentDocsParent,
            home + "/Library/Caches",
            home + "/Library/Preferences",
            home + "/Library/Containers",
            home + "/Library/Group Containers",
            home + "/Library/Application Scripts",
            home + "/Library/Saved Application State",
            home + "/Library/HTTPStorages",
            home + "/Library/Logs",
            home + "/Library/WebKit",
            home + "/Library/LaunchAgents"
        ]
        var removed: [Candidate] = []
        var failed: [DirectCleanupFailure] = []
        var freedBytes: Int64 = 0

        for path in paths {
            do {
                let parentPath = URL(fileURLWithPath: path).deletingLastPathComponent().path
                if parentPath == "/private/var/db/receipts" {
                    throw SweepError.denied("安装包收据需要管理员权限通过 pkgutil --forget 移除")
                }
                if allowedBinDirs.contains(parentPath) {
                    let id = try CLISymlinkInspector.removeUserWritableSymlink(
                        at: path,
                        expectedApplicationPath: nil,
                        home: home,
                        allowedBinDirectories: allowedBinDirs
                    )
                    removed.append(Candidate(
                        id: UUID(), path: path, category: .cache, bundleIdentifier: nil,
                        evidence: [.init(kind: .validatedRule, detail: "指向已卸载应用的失效 CLI 软链接", verified: true)],
                        rule: "orphan-cli-symlink-v1", identity: id, bytes: 0, retentionReason: nil
                    ))
                    continue
                }
                guard allowedParents.contains(parentPath) else {
                    throw SweepError.denied("残留路径不在允许的 ~/Library 子目录范围内")
                }
                let rawLeaf = URL(fileURLWithPath: path).lastPathComponent
                let leaf = rawLeaf.lowercased()
                guard !leaf.hasPrefix("com.apple."), !leaf.contains("appsweep"), !leaf.contains("app-sweep") else {
                    throw SweepError.denied("Apple 或本应用数据始终受保护")
                }
                if parentPath == recentDocsParent {
                    guard Self.extractRecentDocumentsBundleID(from: rawLeaf) != nil else {
                        throw SweepError.denied("最近文档记录文件名不符合第三方应用 <bundle-id>.sfl* 格式")
                    }
                }
                if parentPath == crashReporterParent {
                    guard leaf.hasSuffix(".plist") else {
                        throw SweepError.denied("CrashReporter 仅允许清理精确匹配的 .plist 记录")
                    }
                    let base = String(rawLeaf.dropLast(".plist".count))
                    guard let sep = base.lastIndex(of: "_"),
                          base[..<sep].count >= 3,
                          UUID(uuidString: String(base[base.index(after: sep)...])) != nil else {
                        throw SweepError.denied("CrashReporter 文件名不符合 <可执行名>_<UUID>.plist 格式")
                    }
                }
                let parent = try SafeDirectory(path: parentPath)
                let id = try parent.identity(URL(fileURLWithPath: path).lastPathComponent)
                guard !id.isLink, id.owner == as_current_uid() else {
                    throw SweepError.denied("残留项为符号链接或不属于当前用户")
                }
                if parentPath == recentDocsParent && id.isDirectory {
                    throw SweepError.denied("最近文档记录不是普通文件")
                }
                let bytes = DiskTreeScanner.quickPhysicalSize(path: path, rootDevice: id.device)
                let url = URL(fileURLWithPath: path)
                #if os(macOS)
                if parentPath == home + "/Library/LaunchAgents" && leaf.hasSuffix(".plist") {
                    _ = try? BoundedProcess.capture("/bin/launchctl", arguments: ["bootout", "gui/\(getuid())", path], timeout: 3, mergeStderr: true)
                }
                #endif
                if disposition == .moveToTrash {
                    #if os(macOS)
                    try FileManager.default.trashItem(at: url, resultingItemURL: nil)
                    #else
                    try FileManager.default.removeItem(at: url)
                    #endif
                } else {
                    try FileManager.default.removeItem(at: url)
                }
                removed.append(Candidate(
                    id: UUID(), path: path, category: .cache, bundleIdentifier: nil,
                    evidence: [.init(kind: .validatedRule, detail: "已卸载应用的孤儿残留目录", verified: true)],
                    rule: "orphan-leftover-v3", identity: id, bytes: bytes, retentionReason: nil
                ))
                freedBytes += bytes
            } catch {
                failed.append(DirectCleanupFailure(id: UUID(), path: path, reason: error.localizedDescription))
            }
        }
        return DirectCleanupResult(
            disposition: disposition,
            removedItems: removed,
            failedItems: failed,
            freedBytes: freedBytes,
            issue: failed.isEmpty ? nil : "有 \(failed.count) 项残留未能清理"
        )
    }

    /// Read-only preview of exclusive remnants that become orphaned immediately after
    /// removing the specified application bundle (including sub-domain plists, Saved
    /// Application State, Group Containers, LaunchAgents, and targeted CrashReporter plists).
    public func previewLeftoversAfterUninstall(
        bundleIdentifier: String,
        applicationPath: String,
        installedApps: [ApplicationIdentity]? = nil,
        includeUserData: Bool = true,
        excludingPaths: Set<String> = [],
        cliBinDirectories: [String]? = nil
    ) async throws -> [OrphanLeftoverItem] {
        let target = bundleIdentifier.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty,
              !target.hasPrefix("com.apple."),
              target != "org.appsweep.app",
              target != "com.fantasyce.appsweep",
              !target.contains("appsweep") else {
            return []
        }
        let allApps = installedApps ?? ((try? AppInspector.inventory(home: policy.home)) ?? [])
        let remainingApps = allApps.filter { $0.path != applicationPath && !$0.path.hasPrefix(applicationPath + "/") }
        let groups = try await scanOrphanLeftovers(installedApps: remainingApps)
        var items = groups
            .filter { group in
                let gid = group.bundleIdentifier.lowercased()
                return gid == target || gid.hasPrefix(target + ".")
            }
            .flatMap(\.items)
        let libraryRoot = policy.home + "/Library"
        let hasAnotherActiveCopy = remainingApps.contains {
            !$0.path.isEmpty && !SafetyPolicy.contains(libraryRoot, $0.path) && $0.bundleIdentifier.lowercased() == target
        }
        if !hasAnotherActiveCopy, let homeDev = try? SafeDirectory(path: policy.home).ownIdentity.device {
            if includeUserData {
                for namedPath in SupportApplicationNameRule.candidatePaths(home: policy.home, appPath: applicationPath, appName: nil, identifier: target) {
                    if !excludingPaths.contains(namedPath),
                       FileManager.default.fileExists(atPath: namedPath),
                       (try? SupportApplicationNameRule.verifyOwner(application: applicationPath, identifier: target, path: namedPath, home: policy.home, inventory: remainingApps)) != nil {
                        let bytes = DiskTreeScanner.quickPhysicalSize(path: namedPath, rootDevice: homeDev)
                        items.append(OrphanLeftoverItem(id: UUID(), path: namedPath, locationTitle: "应用支持数据", bytes: bytes))
                    }
                }
            }
            for crashPath in Self.crashReporterPlistPaths(forApplicationAt: applicationPath, home: policy.home) {
                let bytes = DiskTreeScanner.quickPhysicalSize(path: crashPath, rootDevice: homeDev)
                items.append(OrphanLeftoverItem(id: UUID(), path: crashPath, locationTitle: "崩溃记录", bytes: bytes))
            }
            for link in CLISymlinkInspector.symlinks(forApplicationAt: applicationPath, home: policy.home, binDirectories: cliBinDirectories) where link.isUserWritable {
                items.append(OrphanLeftoverItem(id: UUID(), path: link.path, locationTitle: "失效 CLI 软链接", bytes: 0))
            }
        }
        var seen = Set<String>()
        return items
            .filter { seen.insert($0.path).inserted }
            .filter { !excludingPaths.contains($0.path) }
            .filter { includeUserData || !$0.isUserDataLocation }
            .sorted { $0.bytes > $1.bytes }
    }

    /// Targeted post-uninstall cleanup: removes remaining exclusive orphan leftovers (including
    /// child bundle IDs and TeamID-prefixed Group Containers / Application Scripts) belonging ONLY
    /// to the just-uninstalled application.
    public func removeLeftoversForUninstalledApp(
        bundleIdentifier: String,
        applicationPath: String? = nil,
        installedApps: [ApplicationIdentity]? = nil,
        includeUserData: Bool = true,
        crashReporterPaths: [String] = [],
        cliBinDirectories: [String]? = nil,
        disposition: CleanupDisposition = .moveToTrash
    ) async throws -> DirectCleanupResult {
        let target = bundleIdentifier.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !target.isEmpty,
              !target.hasPrefix("com.apple."),
              target != "org.appsweep.app",
              target != "com.fantasyce.appsweep",
              !target.contains("appsweep") else {
            return DirectCleanupResult(disposition: disposition, removedItems: [], failedItems: [], freedBytes: 0, issue: nil)
        }
        let effectiveApps = installedApps ?? ((try? AppInspector.inventory(home: policy.home)) ?? [])
        let groups = try await scanOrphanLeftovers(installedApps: effectiveApps)
        var matchedPaths = groups
            .filter { group in
                let gid = group.bundleIdentifier.lowercased()
                return gid == target || gid.hasPrefix(target + ".")
            }
            .flatMap(\.items)
            .filter { includeUserData || !$0.isUserDataLocation }
            .map(\.path)
        let libraryRoot = policy.home + "/Library"
        let hasAnotherActiveCopy = effectiveApps.contains {
            !$0.path.isEmpty && !SafetyPolicy.contains(libraryRoot, $0.path) && $0.bundleIdentifier.lowercased() == target
        }
        if !hasAnotherActiveCopy, includeUserData, let applicationPath, !applicationPath.isEmpty {
            let fm = FileManager.default
            for namedPath in SupportApplicationNameRule.candidatePaths(home: policy.home, appPath: applicationPath, appName: nil, identifier: target) where fm.fileExists(atPath: namedPath) {
                if (try? SupportApplicationNameRule.verifyOwner(application: applicationPath, identifier: target, path: namedPath, home: policy.home, inventory: effectiveApps)) != nil {
                    matchedPaths.append(namedPath)
                }
            }
        }
        if !hasAnotherActiveCopy && !crashReporterPaths.isEmpty {
            let fm = FileManager.default
            for crashPath in crashReporterPaths where fm.fileExists(atPath: crashPath) {
                matchedPaths.append(crashPath)
            }
        }
        var userWritableSymlinks: [MatchedCLISymlink] = []
        if !hasAnotherActiveCopy, let applicationPath, !applicationPath.isEmpty {
            userWritableSymlinks = CLISymlinkInspector.symlinks(
                forApplicationAt: applicationPath,
                home: policy.home,
                binDirectories: cliBinDirectories
            ).filter(\.isUserWritable)
        }
        var seen = Set<String>()
        let uniquePaths = matchedPaths.filter { seen.insert($0).inserted }
        var removed: [Candidate] = []
        var failed: [DirectCleanupFailure] = []
        var freedBytes: Int64 = 0
        if !uniquePaths.isEmpty {
            let res = try await removeLeftoverPaths(uniquePaths, disposition: disposition, cliBinDirectories: cliBinDirectories)
            removed.append(contentsOf: res.removedItems)
            failed.append(contentsOf: res.failedItems)
            freedBytes += res.freedBytes
        }
        let allowedBinDirs = cliBinDirectories ?? ((try? SystemIdentity.home()) == policy.home ? CLISymlinkInspector.defaultBinDirectories(home: policy.home) : [policy.home + "/.local/bin"])
        for link in userWritableSymlinks where !seen.contains(link.path) {
            do {
                let id = try CLISymlinkInspector.removeUserWritableSymlink(
                    at: link.path,
                    expectedApplicationPath: applicationPath,
                    home: policy.home,
                    allowedBinDirectories: allowedBinDirs
                )
                removed.append(Candidate(
                    id: UUID(), path: link.path, category: .cache, bundleIdentifier: nil,
                    evidence: [.init(kind: .validatedRule, detail: "指向已卸载应用的 CLI 软链接", verified: true)],
                    rule: "orphan-cli-symlink-v1", identity: id, bytes: 0, retentionReason: nil
                ))
            } catch {
                failed.append(DirectCleanupFailure(id: UUID(), path: link.path, reason: error.localizedDescription))
            }
        }
        return DirectCleanupResult(
            disposition: disposition,
            removedItems: removed,
            failedItems: failed,
            freedBytes: freedBytes,
            issue: failed.isEmpty ? nil : "有 \(failed.count) 项残留未能清理"
        )
    }

    /// Resets a third-party application to its initial state by clearing its caches, preferences,
    /// saved state, and support files while keeping the `.app` bundle completely untouched.
    public func resetApplication(at appPath: String, disposition: CleanupDisposition = .moveToTrash) async throws -> AppResetResult {
        guard policy.executionEnabled else { throw SweepError.denied(policy.limitation ?? "只读模式") }
        let app = try AppInspector.inspect(appPath, verifySignature: false)
        guard !app.bundleIdentifier.lowercased().hasPrefix("com.apple."),
              !app.bundleIdentifier.lowercased().contains("appsweep") else {
            throw SweepError.denied("不能重置 Apple 系统应用或 App Sweep 自身")
        }
        try ActivityInspector.ensureStopped(bundleID: app.bundleIdentifier, applicationPath: appPath, userHome: policy.home)

        let id = app.bundleIdentifier
        let home = policy.home
        let candidatePaths = [
            home + "/Library/Caches/" + id,
            home + "/Library/Preferences/" + id + ".plist",
            home + "/Library/Saved Application State/" + id + ".savedState",
            home + "/Library/Application Support/" + id,
            home + "/Library/HTTPStorages/" + id,
            home + "/Library/WebKit/" + id,
            home + "/Library/Logs/" + id
        ].filter { FileManager.default.fileExists(atPath: $0) }

        guard !candidatePaths.isEmpty else {
            return AppResetResult(applicationPath: appPath, applicationName: app.name, clearedCount: 0, freedBytes: 0, recoveryBatchID: nil, issue: "未发现该应用的可重置配置文件或缓存")
        }

        let result = try await removeLeftoverPaths(candidatePaths, disposition: disposition)
        #if os(macOS)
        // Flush cfprefsd cache for the reset bundle identifier so defaults take effect cleanly
        _ = try? BoundedProcess.capture("/usr/bin/defaults", arguments: ["delete", id], timeout: 5, mergeStderr: true)
        #endif
        return AppResetResult(
            applicationPath: appPath,
            applicationName: app.name,
            clearedCount: result.removedItems.count,
            freedBytes: result.freedBytes,
            recoveryBatchID: nil,
            issue: result.issue
        )
    }

    // MARK: - Helpers

    private static func uninstalledAppNamesFromRecoveryVault(home: String) -> [(name: String, bundleIdentifier: String)] {
        let vaultPath = home + "/Library/Application Support/App Sweep/Recovery"
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: vaultPath) else { return [] }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        var result: [(String, String)] = []
        for name in names.sorted().prefix(200) where UUID(uuidString: name) != nil {
            let manifestPath = vaultPath + "/" + name + "/manifest.json"
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: manifestPath)),
                  let manifest = try? decoder.decode(RecoveryManifest.self, from: data),
                  manifest.status == .isolated || manifest.status == .purged else { continue }
            for entry in manifest.entries where entry.original.category == .application {
                guard let id = entry.original.bundleIdentifier, !id.isEmpty,
                      entry.state == .moved || entry.state == .purged else { continue }
                let stem = URL(fileURLWithPath: entry.original.path).deletingPathExtension().lastPathComponent
                if !stem.isEmpty { result.append((stem, id)) }
                if entry.state == .moved {
                    let storedApp = vaultPath + "/" + name + "/objects/" + entry.id.uuidString
                    if FileManager.default.fileExists(atPath: storedApp) {
                        for candidateName in SupportApplicationNameRule.candidateFolderNames(appPath: storedApp, appName: nil, identifier: id) {
                            result.append((candidateName, id))
                        }
                    }
                }
            }
        }
        return result
    }

    static func extractOrphanBundleID(
        from entryName: String,
        requiredSuffix: String?,
        optionalSuffix: String?,
        allowTeamOrGroupPrefix: Bool
    ) -> String? {
        var candidate = entryName
        if let requiredSuffix {
            guard candidate.hasSuffix(requiredSuffix) else { return nil }
            candidate = String(candidate.dropLast(requiredSuffix.count))
        } else if let optionalSuffix, candidate.hasSuffix(optionalSuffix) {
            candidate = String(candidate.dropLast(optionalSuffix.count))
        }
        if allowTeamOrGroupPrefix {
            if candidate.lowercased().hasPrefix("group.") {
                candidate = String(candidate.dropFirst("group.".count))
            } else if let dot = candidate.firstIndex(of: ".") {
                let prefix = candidate[..<dot]
                if prefix.count == 10 && prefix.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }) {
                    candidate = String(candidate[candidate.index(after: dot)...])
                }
            }
        }
        guard looksLikeThirdPartyBundleID(candidate.lowercased()) else { return nil }
        return candidate
    }

    static func looksLikeThirdPartyBundleID(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 3 else { return false }
        let validTLDs: Set<String> = ["com", "org", "net", "io", "dev", "app", "co", "me", "ai", "cn", "de", "fr", "jp", "uk", "ch", "se", "nl", "ru", "im", "cc", "xyz", "so", "gg"]
        guard let first = parts.first, validTLDs.contains(String(first)) else { return false }
        return parts.allSatisfy { seg in
            !seg.isEmpty && seg.unicodeScalars.allSatisfy { CharacterSet.alphanumerics.contains($0) || "-_".unicodeScalars.contains($0) }
        }
    }

    private static func homebrewCaskAppNames() -> Set<String> {
        var names = Set<String>()
        for caskroom in ["/opt/homebrew/Caskroom", "/usr/local/Caskroom"] {
            guard let casks = try? FileManager.default.contentsOfDirectory(atPath: caskroom) else { continue }
            for cask in casks {
                let caskPath = caskroom + "/" + cask
                guard let versions = try? FileManager.default.contentsOfDirectory(atPath: caskPath) else { continue }
                for ver in versions where !ver.hasPrefix(".") {
                    let verPath = caskPath + "/" + ver
                    if let items = try? FileManager.default.contentsOfDirectory(atPath: verPath) {
                        for item in items where item.hasSuffix(".app") {
                            names.insert(item.lowercased())
                        }
                    }
                }
            }
        }
        return names
    }

    private static func lastUsedDate(for path: String) -> Date? {
        #if os(macOS)
        guard let item = MDItemCreate(kCFAllocatorDefault, path as CFString),
              let raw = MDItemCopyAttribute(item, kMDItemLastUsedDate) else { return nil }
        return raw as? Date
        #else
        return nil
        #endif
    }
}
