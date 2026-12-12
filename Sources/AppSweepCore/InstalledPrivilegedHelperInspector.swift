import Foundation

public struct InstalledPrivilegedHelper: Identifiable, Sendable, Equatable {
    public var id: String { label }
    public let label: String
    public let binaryPath: String?
    public let plistPath: String?

    public var existingPaths: [String] {
        [binaryPath, plistPath].compactMap { $0 }
    }

    public init(label: String, binaryPath: String?, plistPath: String?) {
        self.label = label
        self.binaryPath = binaryPath
        self.plistPath = plistPath
    }
}

public struct PrivilegedHelperRemovalResult: Sendable, Equatable {
    public let removedLabels: [String]
    public let remainingHelpers: [InstalledPrivilegedHelper]
    public let cancelledByUser: Bool
}

/// Discovers and removes exclusive `/Library/PrivilegedHelperTools` and `/Library/LaunchDaemons`
/// components declared in an application's `SMPrivilegedExecutables` using on-demand macOS
/// administrator authorization (no persistent root daemon installation required).
public enum InstalledPrivilegedHelperInspector {
    /// Strict allowlist for helper labels so shell arguments can never contain injection characters.
    public static func isSafeRemovableLabel(_ label: String) -> Bool {
        guard label.count >= 3, label.count <= 128, label.contains(".") else { return false }
        let lower = label.lowercased()
        if lower.hasPrefix("com.apple.") || lower.hasPrefix("org.appsweep.") || lower.hasPrefix("com.fantasyce.appsweep") || lower.contains("appsweep") {
            return false
        }
        guard !label.hasPrefix("."), !label.hasSuffix("."), !label.contains("..") else { return false }
        return label.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 48 && scalar.value <= 57) || // 0-9
            (scalar.value >= 65 && scalar.value <= 90) || // A-Z
            (scalar.value >= 97 && scalar.value <= 122) || // a-z
            scalar == "." || scalar == "-" || scalar == "_"
        }
    }

    public static func installedHelpers(for applicationPath: String, libraryRoot: String = "/Library") -> [InstalledPrivilegedHelper] {
        guard let (info, _) = try? AppInspector.metadata(applicationPath, component: false),
              let labels = try? UninstallDependencies.declaredLabels(info: info) else {
            return []
        }
        var results: [InstalledPrivilegedHelper] = []
        for label in labels where isSafeRemovableLabel(label) {
            let binary = libraryRoot + "/PrivilegedHelperTools/" + label
            let plist = libraryRoot + "/LaunchDaemons/" + label + ".plist"
            let hasBinary = (try? SafeFilesystem.presence(binary)) == true
            let hasPlist = (try? SafeFilesystem.presence(plist)) == true
            if hasBinary || hasPlist {
                results.append(InstalledPrivilegedHelper(
                    label: label,
                    binaryPath: hasBinary ? binary : nil,
                    plistPath: hasPlist ? plist : nil
                ))
            }
        }
        return results
    }

    /// Builds the exact fixed-path shell commands for removing validated helper labels.
    /// Exposed internally for unit testing.
    static func removalShellScript(for labels: [String], libraryRoot: String = "/Library") throws -> String {
        guard !labels.isEmpty, labels.count <= 32 else {
            throw SweepError.invalid("没有可移除的系统辅助组件")
        }
        for label in labels {
            guard isSafeRemovableLabel(label) else {
                throw SweepError.denied("系统辅助组件标识不受支持或受保护：" + label)
            }
        }
        var lines: [String] = []
        for label in labels {
            let plist = "\(libraryRoot)/LaunchDaemons/\(label).plist"
            let binary = "\(libraryRoot)/PrivilegedHelperTools/\(label)"
            lines.append("/bin/launchctl bootout system/\(label) 2>/dev/null || true")
            lines.append("/bin/launchctl remove \(label) 2>/dev/null || true")
            lines.append("/bin/rm -f '\(plist)' '\(binary)'")
        }
        return lines.joined(separator: "; ")
    }

    /// Removes the specified privileged helpers using macOS native on-demand administrator authorization
    /// (Touch ID / Admin Password dialog). Never installs any background service.
    public static func removeHelpers(for applicationPath: String, helpers: [InstalledPrivilegedHelper]) async throws -> PrivilegedHelperRemovalResult {
        let labels = helpers.map(\.label)
        let shellScript = try removalShellScript(for: labels)
        #if os(macOS)
        // Escape only double-quotes and backslashes for AppleScript string literal.
        let escaped = shellScript
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appleScript = "do shell script \"\(escaped)\" with administrator privileges"
        let output = try BoundedProcess.capture("/usr/bin/osascript", arguments: ["-e", appleScript], timeout: 120, mergeStderr: true)
        if output.status != 0 {
            let text = output.text.lowercased()
            if text.contains("user canceled") || text.contains("-128") {
                return PrivilegedHelperRemovalResult(
                    removedLabels: [],
                    remainingHelpers: installedHelpers(for: applicationPath),
                    cancelledByUser: true
                )
            }
            throw SweepError.denied("管理员授权未能完成系统组件移除：" + output.text.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        let remaining = installedHelpers(for: applicationPath)
        let remainingLabels = Set(remaining.map(\.label))
        let removed = labels.filter { !remainingLabels.contains($0) }
        return PrivilegedHelperRemovalResult(
            removedLabels: removed,
            remainingHelpers: remaining,
            cancelledByUser: false
        )
        #else
        throw SweepError.denied("当前平台不支持管理员授权移除系统组件")
        #endif
    }
}
