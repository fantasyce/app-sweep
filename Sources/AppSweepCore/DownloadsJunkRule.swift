import Foundation
import CFSafety

/// Identifies stale disk-image installers (.dmg, .pkg, .iso, .xip) and broken/incomplete
/// browser downloads (.crdownload, .download, .part) in ~/Downloads.
public enum DownloadsJunkRule {
    public static let name = "downloads-stale-installers-v3"
    public static let brokenName = "downloads-broken-fragments-v3"
    public static let rules: Set<String> = [name, brokenName]

    static let installerExtensions: Set<String> = ["dmg", "pkg", "mpkg", "iso", "xip"]
    static let brokenExtensions: Set<String> = ["crdownload", "download", "part"]
    static let installerAgeDays: TimeInterval = 30 * 86400
    static let brokenAgeSeconds: TimeInterval = 24 * 3600

    static func root(home: String) -> String { home + "/Downloads" }

    static func classify(path: String, home: String, modifiedAt: Date, now: Date = Date()) -> (rule: String, title: String)? {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path),
              URL(fileURLWithPath: path).deletingLastPathComponent().path == root(home: home),
              SafetyPolicy(home: home, acceptedPlatform: false).protectedDenial(path) == nil else { return nil }
        let leaf = URL(fileURLWithPath: path).lastPathComponent
        let ext = URL(fileURLWithPath: path).pathExtension.lowercased()
        if brokenExtensions.contains(ext), modifiedAt < now.addingTimeInterval(-brokenAgeSeconds) {
            return (brokenName, "未完成下载 · " + leaf)
        }
        if installerExtensions.contains(ext), modifiedAt < now.addingTimeInterval(-installerAgeDays) {
            return (name, "旧安装包 · " + leaf)
        }
        return nil
    }

    static func matches(path: String, rule: String, home: String) -> Bool {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path),
              URL(fileURLWithPath: path).deletingLastPathComponent().path == root(home: home) else { return false }
        let ext = URL(fileURLWithPath: path).pathExtension.lowercased()
        if rule == brokenName { return brokenExtensions.contains(ext) }
        if rule == name { return installerExtensions.contains(ext) }
        return false
    }

    static func verify(path: String, rule: String, home: String, now: Date = Date()) throws -> FileSnapshot {
        guard matches(path: path, rule: rule, home: home) else {
            throw SweepError.denied("不是已登记的下载清理项目")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        let downloads = try SafeDirectory(path: root(home: home))
        let downloadsID = try downloads.ownIdentity
        guard downloadsID.owner == as_current_uid(), downloadsID.device == homeDevice else {
            throw SweepError.denied("下载目录所有者或卷未确认")
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: false, purpose: .ordinary)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("下载项不是当前用户独占文件")
        }
        let modified = Date(timeIntervalSince1970: Double(snapshot.identity.modifiedSeconds))
        guard let classified = classify(path: path, home: home, modifiedAt: modified, now: now), classified.rule == rule else {
            throw SweepError.denied("下载项修改时间尚未满足清理阈值")
        }
        try SafeFilesystem.verify(snapshot)
        return snapshot
    }
}
