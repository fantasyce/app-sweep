import Foundation
import CFSafety
#if os(macOS)
import Security
import Darwin
#endif

public enum MaintenanceTaskID: String, Codable, Sendable, CaseIterable, Identifiable {
    case flushDNS
    case resetQuickLook
    case rebuildLaunchServices
    case clearFontCache
    case thinTimeMachineSnapshots
    case verifySpotlightStatus

    public var id: String { rawValue }
    public var title: String {
        switch self {
        case .flushDNS: "刷新 DNS 缓存"
        case .resetQuickLook: "重置快速查看（QuickLook）缩略图缓存"
        case .rebuildLaunchServices: "重建 LaunchServices（修复打开方式与图标）"
        case .clearFontCache: "清理当前用户字体缓存"
        case .thinTimeMachineSnapshots: "瘦身 Time Machine 本地 APFS 快照"
        case .verifySpotlightStatus: "检查 Spotlight 索引状态"
        }
    }
    public var subtitle: String {
        switch self {
        case .flushDNS: "解决网页解析缓慢、本地 hosts 修改未生效或网络切换异常"
        case .resetQuickLook: "清理 Finder 空格预览缓存，修复缩略图不更新或异常"
        case .rebuildLaunchServices: "消除右键「打开方式」中的重复条目并刷新应用关联图标"
        case .clearFontCache: "修复应用文字乱码或字体列表异常，注销/重启后自动重建"
        case .thinTimeMachineSnapshots: "温和释放本地可清除的 APFS 时间机器快照占用空间（最多 10 GB）"
        case .verifySpotlightStatus: "检查系统主卷 Spotlight 索引健康状态"
        }
    }
    public var recommendedByDefault: Bool {
        switch self {
        case .flushDNS, .resetQuickLook, .rebuildLaunchServices: return true
        case .clearFontCache, .thinTimeMachineSnapshots, .verifySpotlightStatus: return false
        }
    }
}

public struct MaintenanceTaskResult: Identifiable, Sendable, Codable {
    public let id: MaintenanceTaskID
    public let succeeded: Bool
    public let summary: String
    public let durationSeconds: TimeInterval
}

public enum BackgroundItemScope: String, Codable, Sendable {
    case userAgent = "用户代理 (~/Library/LaunchAgents)"
    case globalAgent = "系统代理 (/Library/LaunchAgents)"
    case systemDaemon = "系统守护进程 (/Library/LaunchDaemons)"
}

public struct BackgroundItem: Identifiable, Sendable, Hashable, Codable {
    public var id: String { plistPath }
    public let label: String
    public let plistPath: String
    public let executablePath: String?
    public let scope: BackgroundItemScope
    public let runAtLoad: Bool
    public let keepAlive: Bool
    public let isLoaded: Bool
    public let executableExists: Bool
    public let isSigned: Bool
    public let teamIdentifier: String?
    public var isUserEditable: Bool { scope == .userAgent }
    public var statusSummary: String {
        if !executableExists { return "程序已缺失（失效残留）" }
        if isLoaded { return "运行中 / 已加载" }
        return "已安装（未运行）"
    }
}

public struct LocalSnapshotInfo: Sendable, Codable {
    public let count: Int
    public let names: [String]
}

/// Powers Performance maintenance tasks (DNS, QuickLook, LaunchServices, fonts, snapshots) plus
/// Login Items / LaunchAgents management.
public actor MaintenanceEngine {
    private let policy: SafetyPolicy

    public init(policy: SafetyPolicy = .current) {
        self.policy = policy
    }

    public func listLocalSnapshots() async -> LocalSnapshotInfo {
        #if os(macOS)
        guard let output = try? BoundedProcess.capture("/usr/bin/tmutil", arguments: ["listlocalsnapshots", "/"], timeout: 6, mergeStderr: true),
              output.status == 0 else {
            return LocalSnapshotInfo(count: 0, names: [])
        }
        let names = output.text
            .split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { $0.hasPrefix("com.apple.TimeMachine.") }
        return LocalSnapshotInfo(count: names.count, names: names)
        #else
        return LocalSnapshotInfo(count: 0, names: [])
        #endif
    }

    public func run(tasks: [MaintenanceTaskID]) async -> [MaintenanceTaskResult] {
        var results: [MaintenanceTaskResult] = []
        for task in tasks {
            if Task.isCancelled { break }
            results.append(await executeSingle(task))
        }
        return results
    }

    private func executeSingle(_ task: MaintenanceTaskID) async -> MaintenanceTaskResult {
        let start = ProcessInfo.processInfo.systemUptime
        #if os(macOS)
        do {
            switch task {
            case .flushDNS:
                let r = try BoundedProcess.capture("/usr/bin/dscacheutil", arguments: ["-flushcache"], timeout: 10, mergeStderr: true)
                let ok = r.status == 0
                return .init(id: task, succeeded: ok, summary: ok ? "DNS 目录缓存已刷新" : "刷新失败：\(r.text.prefix(120))", durationSeconds: ProcessInfo.processInfo.systemUptime - start)

            case .resetQuickLook:
                let r1 = try BoundedProcess.capture("/usr/bin/qlmanage", arguments: ["-r"], timeout: 10, mergeStderr: true)
                let r2 = try BoundedProcess.capture("/usr/bin/qlmanage", arguments: ["-r", "cache"], timeout: 10, mergeStderr: true)
                let ok = r1.status == 0 && r2.status == 0
                return .init(id: task, succeeded: ok, summary: ok ? "QuickLook 缩略图与生成器缓存已重置" : "部分完成：\(r2.text.prefix(120))", durationSeconds: ProcessInfo.processInfo.systemUptime - start)

            case .rebuildLaunchServices:
                let lsregister = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
                let r = try BoundedProcess.capture(lsregister, arguments: ["-r", "-domain", "user"], timeout: 25, mergeStderr: true)
                let ok = r.status == 0
                return .init(id: task, succeeded: ok, summary: ok ? "用户域 LaunchServices 注册表已重建" : "重建失败：\(r.text.prefix(120))", durationSeconds: ProcessInfo.processInfo.systemUptime - start)

            case .clearFontCache:
                let r = try BoundedProcess.capture("/usr/bin/atsutil", arguments: ["databases", "-removeUser"], timeout: 10, mergeStderr: true)
                let ok = r.status == 0
                return .init(id: task, succeeded: ok, summary: ok ? "当前用户字体缓存已清理" : "清理失败：\(r.text.prefix(120))", durationSeconds: ProcessInfo.processInfo.systemUptime - start)

            case .thinTimeMachineSnapshots:
                let before = await listLocalSnapshots()
                if before.count == 0 {
                    return .init(id: task, succeeded: true, summary: "当前没有可瘦身的本地 Time Machine 快照", durationSeconds: ProcessInfo.processInfo.systemUptime - start)
                }
                let r = try BoundedProcess.capture("/usr/bin/tmutil", arguments: ["thinlocalsnapshots", "/", "10000000000", "1"], timeout: 30, mergeStderr: true)
                let ok = r.status == 0
                let after = await listLocalSnapshots()
                return .init(id: task, succeeded: ok, summary: ok ? "快照瘦身完成（原 \(before.count) 个 → 现 \(after.count) 个）" : "需要更高权限或快照正忙：\(r.text.prefix(120))", durationSeconds: ProcessInfo.processInfo.systemUptime - start)

            case .verifySpotlightStatus:
                let r = try BoundedProcess.capture("/usr/bin/mdutil", arguments: ["-s", "/"], timeout: 8, mergeStderr: true)
                let summary = r.text.trimmingCharacters(in: .whitespacesAndNewlines).replacingOccurrences(of: "\n", with: " · ")
                return .init(id: task, succeeded: r.status == 0, summary: summary.isEmpty ? "Spotlight 状态已检查" : String(summary.prefix(160)), durationSeconds: ProcessInfo.processInfo.systemUptime - start)
            }
        } catch {
            return .init(id: task, succeeded: false, summary: error.localizedDescription, durationSeconds: ProcessInfo.processInfo.systemUptime - start)
        }
        #else
        return .init(id: task, succeeded: false, summary: "仅支持 macOS 系统维护", durationSeconds: ProcessInfo.processInfo.systemUptime - start)
        #endif
    }

    // MARK: - Background & Login Items

    public func listBackgroundItems() async -> [BackgroundItem] {
        #if os(macOS)
        let uid = getuid()
        let loadedUser = loadedLabels(domain: "gui/\(uid)")
        let loadedSystem = loadedLabels(domain: "system")
        let dirs: [(String, BackgroundItemScope, Set<String>)] = [
            (policy.home + "/Library/LaunchAgents", .userAgent, loadedUser),
            ("/Library/LaunchAgents", .globalAgent, loadedUser),
            ("/Library/LaunchDaemons", .systemDaemon, loadedSystem)
        ]

        var items: [BackgroundItem] = []
        for (dir, scope, loadedSet) in dirs {
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for name in names.sorted() where name.hasSuffix(".plist") {
                let path = dir + "/" + name
                guard let data = FileManager.default.contents(atPath: path),
                      let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { continue }
                let label = (plist["Label"] as? String) ?? String(name.dropLast(6))
                let prog = (plist["Program"] as? String) ?? (plist["ProgramArguments"] as? [String])?.first
                let runAtLoad = (plist["RunAtLoad"] as? Bool) ?? false
                let keepAlive: Bool = {
                    if let b = plist["KeepAlive"] as? Bool { return b }
                    if plist["KeepAlive"] is [String: Any] { return true }
                    return false
                }()
                let exists = prog.map { FileManager.default.fileExists(atPath: $0) } ?? false
                let (signed, team) = prog.map { Self.inspectCodeSignature($0) } ?? (false, nil)
                items.append(BackgroundItem(
                    label: label,
                    plistPath: path,
                    executablePath: prog,
                    scope: scope,
                    runAtLoad: runAtLoad,
                    keepAlive: keepAlive,
                    isLoaded: loadedSet.contains(label),
                    executableExists: exists,
                    isSigned: signed,
                    teamIdentifier: team
                ))
            }
        }
        return items.sorted {
            if $0.executableExists != $1.executableExists { return !$0.executableExists }
            if $0.isLoaded != $1.isLoaded { return $0.isLoaded }
            return $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending
        }
        #else
        return []
        #endif
    }

    public func toggleUserAgent(_ item: BackgroundItem, enable: Bool) async throws {
        #if os(macOS)
        guard item.scope == .userAgent,
              URL(fileURLWithPath: item.plistPath).deletingLastPathComponent().path == policy.home + "/Library/LaunchAgents",
              !item.label.lowercased().hasPrefix("com.apple.") else {
            throw SweepError.denied("仅允许管理当前用户目录中的第三方 LaunchAgent")
        }
        let domain = "gui/\(getuid())"
        let args = enable ? ["bootstrap", domain, item.plistPath] : ["bootout", "\(domain)/\(item.label)"]
        let r = try BoundedProcess.capture("/bin/launchctl", arguments: args, timeout: 8, mergeStderr: true)
        if r.status != 0 && !enable {
            // Fallback to plist path bootout if label-based bootout wasn't active
            _ = try? BoundedProcess.capture("/bin/launchctl", arguments: ["bootout", domain, item.plistPath], timeout: 8, mergeStderr: true)
        } else if r.status != 0 && enable {
            throw SweepError.filesystem("启动后台项失败：\(r.text.prefix(160))")
        }
        #else
        throw SweepError.denied("仅支持 macOS")
        #endif
    }

    public func removeUserAgent(_ item: BackgroundItem, disposition: CleanupDisposition = .moveToTrash) async throws {
        #if os(macOS)
        guard item.scope == .userAgent,
              URL(fileURLWithPath: item.plistPath).deletingLastPathComponent().path == policy.home + "/Library/LaunchAgents",
              !item.label.lowercased().hasPrefix("com.apple.") else {
            throw SweepError.denied("仅允许移除当前用户的第三方 LaunchAgent")
        }
        try? await toggleUserAgent(item, enable: false)
        let url = URL(fileURLWithPath: item.plistPath)
        if disposition == .moveToTrash {
            try FileManager.default.trashItem(at: url, resultingItemURL: nil)
        } else {
            try FileManager.default.removeItem(at: url)
        }
        #else
        throw SweepError.denied("仅支持 macOS")
        #endif
    }

    #if os(macOS)
    private func loadedLabels(domain: String) -> Set<String> {
        guard let result = try? BoundedProcess.capture("/bin/launchctl", arguments: ["print", domain], timeout: 5, mergeStderr: true),
              result.status == 0 else { return [] }
        var labels = Set<String>()
        var inServices = false
        for line in result.text.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed == "services = {" { inServices = true; continue }
            if inServices {
                if trimmed == "}" { break }
                let parts = trimmed.split(whereSeparator: { $0.isWhitespace })
                if let last = parts.last { labels.insert(String(last)) }
            }
        }
        return labels
    }

    static func inspectCodeSignature(_ path: String) -> (signed: Bool, team: String?) {
        guard FileManager.default.fileExists(atPath: path) else { return (false, nil) }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else {
            return (false, nil)
        }
        let valid = SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSBasicValidateOnly), nil) == errSecSuccess
        var infoRef: CFDictionary?
        var team: String?
        if SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
           let info = infoRef as? [String: Any] {
            team = info[kSecCodeInfoTeamIdentifier as String] as? String
        }
        return (valid, team)
    }
    #endif
}
