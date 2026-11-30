import Foundation
import CFSafety

/// General user logs rule for ~/Library/Logs.
/// Discovers regular log files and third-party log folders inside ~/Library/Logs
/// (excluding DiagnosticReports handled by structured crash rules and actively open log files).
public enum GeneralUserLogRule {
    public static let name = "general-user-log-v3"

    private static let allowedExtensions: Set<String> = [
        "log", "txt", "out", "err", "old", "gz", "diag", "crash", "ips", "hang", "spin"
    ]

    private static let excludedTopNames: Set<String> = [
        "DiagnosticReports",
        "App Sweep",
        "org.appsweep.app"
    ]

    static func root(home: String) -> String { home + "/Library/Logs" }

    /// Supports depth-1 (`~/Library/Logs/<item>`) and depth-2 granular (`~/Library/Logs/<appDir>/<logFile>`)
    /// so rotated/idle logs inside an active app's log folder can be safely cleaned while open logs remain untouched.
    static func matches(path: String, home: String) -> Bool {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path), home != "/" else { return false }
        let base = root(home: home)
        guard path.hasPrefix(base + "/") else { return false }
        let rel = String(path.dropFirst(base.count + 1))
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 1 || parts.count == 2 else { return false }
        let top = parts[0]
        let lowerTop = top.lowercased()
        guard !top.isEmpty, top != ".", top != "..", !top.hasPrefix("."),
              !excludedTopNames.contains(top),
              !lowerTop.hasPrefix("com.apple."),
              !lowerTop.contains("appsweep"),
              !lowerTop.contains("app-sweep") else { return false }
        if parts.count == 2 {
            let child = parts[1]
            let lowerChild = child.lowercased()
            guard !child.isEmpty, child != ".", child != "..", !child.hasPrefix("."),
                  !lowerChild.hasSuffix(".lock"), !lowerChild.hasSuffix(".pid") else { return false }
        }
        return true
    }

    static func isLogFile(_ name: String) -> Bool {
        let ext = URL(fileURLWithPath: name).pathExtension.lowercased()
        return allowedExtensions.contains(ext) || name.lowercased().contains(".log.")
    }

    static func verify(path: String, home: String, reverifyTree: Bool = true) throws -> FileSnapshot {
        guard matches(path: path, home: home) else {
            throw SweepError.denied("不是已登记的用户日志项")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        let logsDir = try SafeDirectory(path: root(home: home))
        let logsID = try logsDir.ownIdentity
        guard logsID.owner == as_current_uid(), logsID.device == homeDevice else {
            throw SweepError.denied("用户日志目录所有者或卷未确认")
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: false, purpose: .ordinary)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("日志项不是当前用户独占对象")
        }
        if !snapshot.identity.isDirectory {
            guard isLogFile(URL(fileURLWithPath: path).lastPathComponent) else {
                throw SweepError.denied("不是标准日志文件格式")
            }
        }
        if reverifyTree { try SafeFilesystem.verify(snapshot) }
        return snapshot
    }
}
