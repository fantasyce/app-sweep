import Foundation
import CFSafety
#if os(macOS)
import AppKit
import Security
import Darwin
#endif

public enum BrowserPrivacyCategory: String, Codable, Sendable {
    case history = "浏览历史"
    case cookies = "Cookies 与站点数据"
    case downloads = "下载记录"
    case autofill = "表单自动填充"
    case cache = "浏览器缓存"
}

public struct BrowserPrivacyItem: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let browserName: String
    public let bundleIdentifier: String
    public let profileName: String
    public let category: BrowserPrivacyCategory
    public let path: String
    public let bytes: Int64
    public let browserIsRunning: Bool
}

public enum SecurityFindingSeverity: String, Codable, Sendable {
    case ok = "正常"
    case notice = "提示"
    case warning = "需关注"
}

public struct SecurityAuditFinding: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let title: String
    public let path: String
    public let category: String
    public let severity: SecurityFindingSeverity
    public let detail: String
    public let isSigned: Bool
    public let teamIdentifier: String?
}

public struct PrivacyAuditReport: Sendable, Codable {
    public let scannedAt: Date
    public let browserItems: [BrowserPrivacyItem]
    public let recentListPaths: [String]
    public let recentListBytes: Int64
    public let securityFindings: [SecurityAuditFinding]

    public var totalBrowserBytes: Int64 { browserItems.reduce(0) { $0 + $1.bytes } }
    public var warningCount: Int { securityFindings.filter { $0.severity == .warning }.count }
}

/// Powers the Protection module (browser privacy, recent lists, signature & persistence audit):
/// 1. Browser privacy cleanup (Safari, Chrome, Firefox, Arc, Edge, Brave) with active-browser guard
/// 2. System recent documents/items cleanup
/// 3. Persistence & code-signature security audit (LaunchAgents, LaunchDaemons, unsigned/broken apps)
public actor PrivacyAuditEngine {
    private let policy: SafetyPolicy

    public init(policy: SafetyPolicy = .current) {
        self.policy = policy
    }

    public func scanAll() async -> PrivacyAuditReport {
        let browserItems = scanBrowserPrivacy()
        let (recents, recentBytes) = scanRecentLists()
        let findings = await scanSecurityPersistence()
        return PrivacyAuditReport(
            scannedAt: Date(),
            browserItems: browserItems,
            recentListPaths: recents,
            recentListBytes: recentBytes,
            securityFindings: findings
        )
    }

    public func scanBrowserPrivacy() -> [BrowserPrivacyItem] {
        let home = policy.home
        guard let homeDev = try? SafeDirectory(path: home).ownIdentity.device else { return [] }
        var items: [BrowserPrivacyItem] = []

        // 1. Safari
        let safariRunning = Self.isAppRunning(bundleID: "com.apple.Safari")
        let safariBase = home + "/Library/Safari"
        let safariTargets: [(String, BrowserPrivacyCategory)] = [
            (safariBase + "/History.db", .history),
            (safariBase + "/Downloads.plist", .downloads),
            (safariBase + "/RecentlyClosedTabs.plist", .history),
            (home + "/Library/Cookies/Cookies.binarycookies", .cookies)
        ]
        for (path, cat) in safariTargets where FileManager.default.fileExists(atPath: path) {
            let size = DiskTreeScanner.quickPhysicalSize(path: path, rootDevice: homeDev)
            if size > 0 {
                items.append(BrowserPrivacyItem(
                    id: UUID(), browserName: "Safari", bundleIdentifier: "com.apple.Safari",
                    profileName: "默认配置", category: cat, path: path, bytes: size, browserIsRunning: safariRunning
                ))
            }
        }

        // 2. Chromium-family browsers (Chrome, Arc, Edge, Brave)
        let chromiumBrowsers: [(name: String, bundleID: String, baseRel: String)] = [
            ("Google Chrome", "com.google.Chrome", "/Library/Application Support/Google/Chrome"),
            ("Arc", "company.thebrowser.Browser", "/Library/Application Support/Arc/User Data"),
            ("Microsoft Edge", "com.microsoft.edgemac", "/Library/Application Support/Microsoft Edge"),
            ("Brave", "com.brave.Browser", "/Library/Application Support/BraveSoftware/Brave-Browser")
        ]
        for browser in chromiumBrowsers {
            let root = home + browser.baseRel
            guard let profiles = try? FileManager.default.contentsOfDirectory(atPath: root) else { continue }
            let running = Self.isAppRunning(bundleID: browser.bundleID)
            for profile in profiles where profile == "Default" || profile.hasPrefix("Profile ") {
                let pDir = root + "/" + profile
                let targets: [(String, BrowserPrivacyCategory)] = [
                    ("History", .history),
                    ("Cookies", .cookies),
                    ("Web Data", .autofill),
                    ("Visited Links", .history),
                    ("Top Sites", .history)
                ]
                for (file, cat) in targets {
                    let full = pDir + "/" + file
                    guard FileManager.default.fileExists(atPath: full) else { continue }
                    let size = DiskTreeScanner.quickPhysicalSize(path: full, rootDevice: homeDev)
                    if size > 0 {
                        items.append(BrowserPrivacyItem(
                            id: UUID(), browserName: browser.name, bundleIdentifier: browser.bundleID,
                            profileName: profile, category: cat, path: full, bytes: size, browserIsRunning: running
                        ))
                    }
                }
            }
        }

        // 3. Firefox
        let ffRoot = home + "/Library/Application Support/Firefox/Profiles"
        if let profiles = try? FileManager.default.contentsOfDirectory(atPath: ffRoot) {
            let running = Self.isAppRunning(bundleID: "org.mozilla.firefox")
            for profile in profiles where !profile.hasPrefix(".") {
                let pDir = ffRoot + "/" + profile
                let targets: [(String, BrowserPrivacyCategory)] = [
                    ("cookies.sqlite", .cookies),
                    ("formhistory.sqlite", .autofill),
                    ("sessionstore.jsonlz4", .history)
                ]
                for (file, cat) in targets {
                    let full = pDir + "/" + file
                    guard FileManager.default.fileExists(atPath: full) else { continue }
                    let size = DiskTreeScanner.quickPhysicalSize(path: full, rootDevice: homeDev)
                    if size > 0 {
                        items.append(BrowserPrivacyItem(
                            id: UUID(), browserName: "Firefox", bundleIdentifier: "org.mozilla.firefox",
                            profileName: profile, category: cat, path: full, bytes: size, browserIsRunning: running
                        ))
                    }
                }
            }
        }

        return items.sorted { $0.bytes > $1.bytes }
    }

    public func cleanBrowserItems(_ items: [BrowserPrivacyItem]) async throws -> DirectCleanupResult {
        guard policy.executionEnabled else { throw SweepError.denied(policy.limitation ?? "只读模式") }
        var removed: [Candidate] = []
        var failed: [DirectCleanupFailure] = []
        var freedBytes: Int64 = 0

        for item in items {
            do {
                if Self.isAppRunning(bundleID: item.bundleIdentifier) {
                    throw SweepError.denied("\(item.browserName) 正在运行，请先退出浏览器再清理隐私数据")
                }
                guard SafetyPolicy.contains(policy.home + "/Library", item.path) else {
                    throw SweepError.denied("浏览器隐私路径超出用户 Library 范围")
                }
                let url = URL(fileURLWithPath: item.path)
                let parent = try SafeDirectory(path: url.deletingLastPathComponent().path)
                let id = try parent.identity(url.lastPathComponent)
                guard !id.isLink, id.owner == as_current_uid() else {
                    throw SweepError.denied("隐私文件不是当前用户独占文件")
                }
                try FileManager.default.removeItem(at: url)
                // Also remove companion SQLite WAL/SHM sidecars if present
                for suffix in ["-wal", "-shm", "-journal"] {
                    let sidecar = item.path + suffix
                    if FileManager.default.fileExists(atPath: sidecar) {
                        try? FileManager.default.removeItem(atPath: sidecar)
                    }
                }
                removed.append(Candidate(
                    id: item.id, path: item.path, category: .cache, bundleIdentifier: item.bundleIdentifier,
                    evidence: [.init(kind: .validatedRule, detail: "\(item.browserName) \(item.category.rawValue)", verified: true)],
                    rule: "browser-privacy-v3", identity: id, bytes: item.bytes, retentionReason: nil
                ))
                freedBytes += item.bytes
            } catch {
                failed.append(DirectCleanupFailure(id: item.id, path: item.path, reason: error.localizedDescription))
            }
        }
        return DirectCleanupResult(
            disposition: .directDelete,
            removedItems: removed,
            failedItems: failed,
            freedBytes: freedBytes,
            issue: failed.isEmpty ? nil : "有 \(failed.count) 项隐私数据未清理（请确认浏览器已退出）"
        )
    }

    public func clearRecentDocumentLists() async throws -> Int {
        guard policy.executionEnabled else { throw SweepError.denied(policy.limitation ?? "只读模式") }
        let (paths, _) = scanRecentLists()
        var cleared = 0
        for path in paths {
            if (try? FileManager.default.removeItem(atPath: path)) != nil {
                cleared += 1
            }
        }
        return cleared
    }

    private func scanRecentLists() -> ([String], Int64) {
        let dir = policy.home + "/Library/Application Support/com.apple.sharedfilelist"
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir),
              let homeDev = try? SafeDirectory(path: policy.home).ownIdentity.device else { return ([], 0) }
        var paths: [String] = []
        var total: Int64 = 0
        for name in names where name.contains("RecentDocuments") || name.contains("RecentApplications") || name.contains("RecentServers") {
            let full = dir + "/" + name
            let bytes = DiskTreeScanner.quickPhysicalSize(path: full, rootDevice: homeDev)
            if bytes > 0 {
                paths.append(full)
                total += bytes
            }
        }
        return (paths, total)
    }

    /// Clean-room open-source security check: verifies code signatures of persistent launch items
    /// and installed third-party applications, flagging broken, unsigned, or suspicious-path persistence.
    public func scanSecurityPersistence() async -> [SecurityAuditFinding] {
        var findings: [SecurityAuditFinding] = []
        let maintenance = MaintenanceEngine(policy: policy)
        let agents = await maintenance.listBackgroundItems()

        for agent in agents {
            let suspiciousPath = agent.executablePath.map {
                $0.hasPrefix("/tmp/") || $0.hasPrefix("/private/tmp/") || $0.hasPrefix("/Users/Shared/") || $0.contains("/.")
            } ?? false
            let suspiciousScript = Self.inspectSuspiciousLaunchPlist(agent.plistPath)
            if !agent.executableExists {
                findings.append(SecurityAuditFinding(
                    id: UUID(), title: agent.label, path: agent.plistPath,
                    category: "失效后台项", severity: .notice,
                    detail: "声明的程序路径已不存在（\(agent.executablePath ?? "空")），建议清理",
                    isSigned: false, teamIdentifier: nil
                ))
            } else if let scriptReason = suspiciousScript {
                findings.append(SecurityAuditFinding(
                    id: UUID(), title: agent.label, path: agent.plistPath,
                    category: "可疑持久化脚本", severity: .warning,
                    detail: scriptReason,
                    isSigned: agent.isSigned, teamIdentifier: agent.teamIdentifier
                ))
            } else if suspiciousPath || !agent.isSigned {
                findings.append(SecurityAuditFinding(
                    id: UUID(), title: agent.label, path: agent.executablePath ?? agent.plistPath,
                    category: "后台持久化项", severity: .warning,
                    detail: suspiciousPath ? "后台项指向临时或隐藏目录，请核对来源" : "后台程序缺少有效 Apple 代码签名，请确认是否可信",
                    isSigned: agent.isSigned, teamIdentifier: agent.teamIdentifier
                ))
            }
        }

        // Audit user crontab entries (read-only) for unexpected persistent jobs
        findings += Self.scanUserCrontab()

        // Check /Applications for unsigned or broken-signature third-party apps
        if let apps = try? FileManager.default.contentsOfDirectory(atPath: "/Applications") {
            for name in apps where name.hasSuffix(".app") {
                let full = "/Applications/" + name
                #if os(macOS)
                let (signed, team) = MaintenanceEngine.inspectCodeSignature(full)
                if !signed {
                    findings.append(SecurityAuditFinding(
                        id: UUID(), title: String(name.dropLast(4)), path: full,
                        category: "已安装应用签名", severity: .notice,
                        detail: "应用缺少有效签名或签名校验未通过（可能为开源自编译或已修改包）",
                        isSigned: false, teamIdentifier: team
                    ))
                }
                #endif
            }
        }

        return findings.sorted {
            let rank: (SecurityFindingSeverity) -> Int = { $0 == .warning ? 0 : ($0 == .notice ? 1 : 2) }
            return rank($0.severity) < rank($1.severity)
        }
    }

    private static func inspectSuspiciousLaunchPlist(_ plistPath: String) -> String? {
        guard let plist = NSDictionary(contentsOfFile: plistPath) else { return nil }
        let args = (plist["ProgramArguments"] as? [String]) ?? []
        let joined = args.joined(separator: " ").lowercased()
        if joined.contains("curl ") && (joined.contains("| sh") || joined.contains("| bash") || joined.contains("| zsh")) {
            return "启动项包含远程脚本管道执行（curl | sh），存在安全风险，请立即核对"
        }
        if joined.contains("base64 -d") || joined.contains("base64 --decode") {
            return "启动项包含 Base64 解码执行命令，请核实是否为可信脚本"
        }
        if joined.contains("osascript -e") && joined.contains("http") {
            return "启动项包含网络调用的 AppleScript 命令，请确认来源"
        }
        return nil
    }

    private static func scanUserCrontab() -> [SecurityAuditFinding] {
        #if os(macOS)
        guard let output = try? BoundedProcess.capture("/usr/bin/crontab", arguments: ["-l"], timeout: 3, mergeStderr: false),
              output.status == 0 else { return [] }
        var findings: [SecurityAuditFinding] = []
        for raw in output.text.split(separator: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#") else { continue }
            let lower = line.lowercased()
            let highRisk = lower.contains("curl ") || lower.contains("wget ") || lower.contains("base64") || lower.contains("/tmp/")
            findings.append(SecurityAuditFinding(
                id: UUID(),
                title: "Crontab 定时任务",
                path: "/usr/bin/crontab",
                category: "计划任务持久化",
                severity: highRisk ? .warning : .notice,
                detail: String(line.prefix(140)),
                isSigned: !highRisk,
                teamIdentifier: nil
            ))
        }
        return findings
        #else
        return []
        #endif
    }

    private static func isAppRunning(bundleID: String) -> Bool {
        #if os(macOS)
        return !NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).isEmpty
        #else
        return false
        #endif
    }
}
