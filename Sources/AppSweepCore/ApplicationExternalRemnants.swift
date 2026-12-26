import Foundation
import CFSafety
#if os(macOS)
import Darwin
#endif

public struct MatchedCLISymlink: Codable, Sendable, Hashable, Identifiable {
    public var id: String { path }
    public let path: String
    public let targetPath: String
    public let applicationPath: String
    public let isUserWritable: Bool
    public let isDangling: Bool

    public var suggestedCommand: String { "sudo rm -f '\(path)'" }

    public init(path: String, targetPath: String, applicationPath: String, isUserWritable: Bool, isDangling: Bool) {
        self.path = path
        self.targetPath = targetPath
        self.applicationPath = applicationPath
        self.isUserWritable = isUserWritable
        self.isDangling = isDangling
    }
}

public struct MatchedInstallerReceipt: Codable, Sendable, Hashable, Identifiable {
    public var id: String { packageIdentifier }
    public let packageIdentifier: String
    public let packageVersion: String?
    public let plistPath: String
    public let bomPath: String
    public let applicationPath: String
    public let isExclusiveToApplication: Bool

    public var suggestedCommand: String { "sudo pkgutil --forget '\(packageIdentifier)'" }

    public init(
        packageIdentifier: String,
        packageVersion: String?,
        plistPath: String,
        bomPath: String,
        applicationPath: String,
        isExclusiveToApplication: Bool
    ) {
        self.packageIdentifier = packageIdentifier
        self.packageVersion = packageVersion
        self.plistPath = plistPath
        self.bomPath = bomPath
        self.applicationPath = applicationPath
        self.isExclusiveToApplication = isExclusiveToApplication
    }
}

/// Discovers CLI symlinks in standard user/Homebrew/local bin directories whose
/// resolved target lives inside a specific or missing `.app` bundle. Never follows
/// symlinks during inspection or removal.
public enum CLISymlinkInspector {
    public static func defaultBinDirectories(home: String) -> [String] {
        ["/usr/local/bin", "/opt/homebrew/bin", home + "/.local/bin"]
    }

    public static func isSafeSymlinkLeaf(_ name: String) -> Bool {
        guard !name.isEmpty, name.utf8.count <= 255, name != ".", name != ".." else { return false }
        let forbidden: Set<Character> = ["/", "\0", "'", "\"", "`", "$", ";", "\n", "\r"]
        return !name.contains(where: { forbidden.contains($0) })
    }

    public static func resolvedTarget(ofSymlinkAt linkPath: String) -> String? {
        guard let raw = try? FileManager.default.destinationOfSymbolicLink(atPath: linkPath),
              !raw.isEmpty, raw.utf8.count <= 4096 else { return nil }
        if raw.hasPrefix("/") {
            return URL(fileURLWithPath: raw).standardizedFileURL.path
        }
        return URL(fileURLWithPath: linkPath)
            .deletingLastPathComponent()
            .appendingPathComponent(raw)
            .standardizedFileURL.path
    }

    private static func normalizedPrivatePrefix(_ path: String) -> String {
        if path.hasPrefix("/private/var/") { return String(path.dropFirst("/private".count)) }
        if path.hasPrefix("/private/tmp/") { return String(path.dropFirst("/private".count)) }
        return path
    }

    static func pathIsInsideApplication(_ candidatePath: String, applicationPath: String) -> Bool {
        let cand = normalizedPrivatePrefix(candidatePath)
        let app = normalizedPrivatePrefix(applicationPath)
        return cand == app || cand.hasPrefix(app + "/")
    }

    static func topLevelApplicationBundle(forPath targetPath: String, home: String) -> String? {
        let normalized = normalizedPrivatePrefix(targetPath)
        let appRoots = ["/Applications", normalizedPrivatePrefix(home) + "/Applications"]
        for root in appRoots {
            let prefix = root + "/"
            guard normalized.hasPrefix(prefix) else { continue }
            let rest = String(normalized.dropFirst(prefix.count))
            guard let first = rest.split(separator: "/").first.map(String.init),
                  first.hasSuffix(".app"),
                  first != ".", first != ".." else { continue }
            let lower = first.lowercased()
            if lower == "app sweep.app" || lower == "appsweep.app" || lower == "safari.app" { return nil }
            return root + "/" + first
        }
        return nil
    }

    public static func isUserWritableSymlink(at linkPath: String, in binDir: String) -> Bool {
        #if os(macOS)
        var linkSt = stat()
        guard lstat(linkPath, &linkSt) == 0, (linkSt.st_mode & S_IFMT) == S_IFLNK else { return false }
        var dirSt = stat()
        guard stat(binDir, &dirSt) == 0, (dirSt.st_mode & S_IFMT) == S_IFDIR else { return false }
        guard access(binDir, W_OK) == 0 else { return false }
        let uid = as_current_uid()
        if linkSt.st_uid == uid { return true }
        return (dirSt.st_mode & S_ISVTX) == 0 && dirSt.st_uid == uid
        #else
        return false
        #endif
    }

    private static func effectiveBinDirectories(home: String, binDirectories: [String]?) -> [String] {
        if let binDirectories { return binDirectories }
        guard (try? SystemIdentity.home()) == home else { return [] }
        return defaultBinDirectories(home: home)
    }

    public static func symlinks(
        forApplicationAt appPath: String,
        home: String,
        binDirectories: [String]? = nil
    ) -> [MatchedCLISymlink] {
        guard !appPath.isEmpty, appPath.hasSuffix(".app") else { return [] }
        let fm = FileManager.default
        let dirs = effectiveBinDirectories(home: home, binDirectories: binDirectories)
        var results: [MatchedCLISymlink] = []
        var seen = Set<String>()
        for binDir in dirs {
            guard let names = try? fm.contentsOfDirectory(atPath: binDir) else { continue }
            for name in names.sorted() where isSafeSymlinkLeaf(name) {
                let linkPath = binDir + "/" + name
                guard seen.insert(linkPath).inserted else { continue }
                var st = stat()
                guard lstat(linkPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK else { continue }
                guard let target = resolvedTarget(ofSymlinkAt: linkPath),
                      pathIsInsideApplication(target, applicationPath: appPath) else { continue }
                results.append(MatchedCLISymlink(
                    path: linkPath,
                    targetPath: target,
                    applicationPath: appPath,
                    isUserWritable: isUserWritableSymlink(at: linkPath, in: binDir),
                    isDangling: !fm.fileExists(atPath: target)
                ))
            }
        }
        return results
    }

    public static func danglingApplicationSymlinks(
        home: String,
        binDirectories: [String]? = nil
    ) -> [MatchedCLISymlink] {
        let fm = FileManager.default
        let dirs = effectiveBinDirectories(home: home, binDirectories: binDirectories)
        var results: [MatchedCLISymlink] = []
        var seen = Set<String>()
        for binDir in dirs {
            guard let names = try? fm.contentsOfDirectory(atPath: binDir) else { continue }
            for name in names.sorted() where isSafeSymlinkLeaf(name) {
                let linkPath = binDir + "/" + name
                guard seen.insert(linkPath).inserted else { continue }
                var st = stat()
                guard lstat(linkPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK else { continue }
                guard let target = resolvedTarget(ofSymlinkAt: linkPath),
                      let bundlePath = topLevelApplicationBundle(forPath: target, home: home),
                      !fm.fileExists(atPath: bundlePath),
                      !fm.fileExists(atPath: target) else { continue }
                results.append(MatchedCLISymlink(
                    path: linkPath,
                    targetPath: target,
                    applicationPath: bundlePath,
                    isUserWritable: isUserWritableSymlink(at: linkPath, in: binDir),
                    isDangling: true
                ))
            }
        }
        return results
    }

    public static func removeUserWritableSymlink(
        at linkPath: String,
        expectedApplicationPath: String?,
        home: String,
        allowedBinDirectories: [String]
    ) throws -> FileIdentity {
        let url = URL(fileURLWithPath: linkPath)
        let binDir = url.deletingLastPathComponent().path
        let leaf = url.lastPathComponent
        guard allowedBinDirectories.contains(binDir), isSafeSymlinkLeaf(leaf) else {
            throw SweepError.denied("CLI 软链接不在允许的目录范围内")
        }
        var st = stat()
        guard lstat(linkPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK else {
            throw SweepError.denied("目标不是符号链接，拒绝移除")
        }
        guard isUserWritableSymlink(at: linkPath, in: binDir) else {
            throw SweepError.denied("该 CLI 软链接需要管理员权限移除：sudo rm -f '\(linkPath)'")
        }
        guard let target = resolvedTarget(ofSymlinkAt: linkPath) else {
            throw SweepError.denied("无法解析 CLI 软链接目标")
        }
        if let expectedApplicationPath {
            guard pathIsInsideApplication(target, applicationPath: expectedApplicationPath) else {
                throw SweepError.denied("CLI 软链接目标与已卸载应用不一致")
            }
        } else {
            guard let bundlePath = topLevelApplicationBundle(forPath: target, home: home),
                  !FileManager.default.fileExists(atPath: bundlePath) else {
                throw SweepError.denied("CLI 软链接指向的应用仍然存在或不受支持")
            }
        }
        let parent = try SafeDirectory(path: binDir)
        let identity = try parent.identity(leaf)
        guard identity.isLink else { throw SweepError.denied("目标不是符号链接") }
        guard unlink(linkPath) == 0 else {
            throw SweepError.filesystem("无法移除 CLI 软链接：\(linkPath)")
        }
        return identity
    }

    public static func privilegedRemovalCommands(
        for links: [MatchedCLISymlink],
        allowedBinDirectories: [String] = ["/usr/local/bin", "/opt/homebrew/bin"]
    ) throws -> [String] {
        var commands: [String] = []
        for link in links {
            let url = URL(fileURLWithPath: link.path)
            let binDir = url.deletingLastPathComponent().path
            let leaf = url.lastPathComponent
            guard allowedBinDirectories.contains(binDir), isSafeSymlinkLeaf(leaf) else {
                throw SweepError.denied("CLI 软链接路径不在允许的提权清理范围内：\(link.path)")
            }
            var st = stat()
            guard lstat(link.path, &st) == 0, (st.st_mode & S_IFMT) == S_IFLNK else { continue }
            guard let target = resolvedTarget(ofSymlinkAt: link.path),
                  pathIsInsideApplication(target, applicationPath: link.applicationPath) else {
                throw SweepError.denied("CLI 软链接目标已发生变化，拒绝提权移除：\(link.path)")
            }
            commands.append("/bin/rm -f '\(link.path)'")
        }
        return commands
    }
}

/// Cross-references macOS Installer receipts (`/private/var/db/receipts/*.plist`
/// and `*.bom`) against installed or uninstalled `.app` bundles. Never modifies
/// receipts without explicit administrator authorization and strict exclusivity.
public enum InstallerReceiptInspector {
    private static let defaultReceiptsDirectory = "/private/var/db/receipts"

    public static func isSafePackageIdentifier(_ id: String) -> Bool {
        guard id.count >= 2, id.count <= 160 else { return false }
        let lower = id.lowercased()
        if lower.hasPrefix("com.apple.") || lower.contains("appsweep") || lower.contains("app-sweep") {
            return false
        }
        guard !id.hasPrefix("."), !id.hasSuffix("."), !id.contains("..") else { return false }
        return id.unicodeScalars.allSatisfy { scalar in
            (scalar.value >= 48 && scalar.value <= 57) || // 0-9
            (scalar.value >= 65 && scalar.value <= 90) || // A-Z
            (scalar.value >= 97 && scalar.value <= 122) || // a-z
            scalar == "." || scalar == "-" || scalar == "_"
        }
    }

    private static func normalizeInstallPrefix(_ raw: String?) -> String {
        guard let raw else { return "/" }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        return trimmed.isEmpty ? "/" : "/" + trimmed
    }

    private static func prefixCouldContain(installPrefix: String, targetPath: String) -> Bool {
        if installPrefix == "/" { return true }
        return targetPath == installPrefix || targetPath.hasPrefix(installPrefix + "/")
    }

    private static func isAppleDoubleEntry(_ path: String) -> Bool {
        URL(fileURLWithPath: path).lastPathComponent.hasPrefix("._")
    }

    private static func isStrictAncestor(_ ancestor: String, of target: String) -> Bool {
        ancestor != target && target.hasPrefix(ancestor + "/")
    }

    private static func bomFilePaths(at bomPath: String) -> [String]? {
        #if os(macOS)
        var st = stat()
        guard lstat(bomPath, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { return nil }
        guard let output = try? BoundedProcess.run("/usr/bin/lsbom", arguments: ["-p", "f", bomPath], timeout: 3) else {
            return nil
        }
        let lines = output.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        return lines.isEmpty ? nil : lines
        #else
        return nil
        #endif
    }

    private static func fullBOMPath(rawEntry: String, installPrefix: String) -> String? {
        var rel = rawEntry.trimmingCharacters(in: .whitespacesAndNewlines)
        if rel == "." || rel.isEmpty { return nil }
        if rel.hasPrefix("./") { rel = String(rel.dropFirst(2)) }
        else if rel.hasPrefix("/") { rel = String(rel.dropFirst(1)) }
        if rel.isEmpty { return nil }
        let joined = installPrefix == "/" ? "/" + rel : installPrefix + "/" + rel
        return URL(fileURLWithPath: joined).standardizedFileURL.path
    }

    private static func readReceiptMetadata(plistPath: String) -> (packageID: String, version: String?, installPrefix: String, bomPath: String)? {
        var st = stat()
        guard lstat(plistPath, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0, st.st_size <= 256 * 1024,
              let data = try? Data(contentsOf: URL(fileURLWithPath: plistPath)),
              let dict = (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any],
              let pkgID = dict["PackageIdentifier"] as? String,
              isSafePackageIdentifier(pkgID) else { return nil }
        let version = dict["PackageVersion"] as? String
        let installPrefix = normalizeInstallPrefix(dict["InstallPrefixPath"] as? String)
        let bomPath = String(plistPath.dropLast(".plist".count)) + ".bom"
        return (pkgID, version, installPrefix, bomPath)
    }

    public static func receipts(
        forApplicationAt appPath: String,
        receiptsDirectory: String = "/private/var/db/receipts",
        cliSymlinks: [MatchedCLISymlink] = []
    ) -> [MatchedInstallerReceipt] {
        guard !appPath.isEmpty, appPath.hasSuffix(".app") else { return [] }
        if receiptsDirectory == defaultReceiptsDirectory && !appPath.hasPrefix("/Applications/") {
            return []
        }
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: receiptsDirectory) else { return [] }
        let allowedSymlinkPaths = Set(cliSymlinks.map(\.path))
        var results: [MatchedInstallerReceipt] = []

        for name in names.sorted().prefix(1000) where name.hasSuffix(".plist") && !name.lowercased().hasPrefix("com.apple.") {
            let plistPath = receiptsDirectory + "/" + name
            guard let meta = readReceiptMetadata(plistPath: plistPath),
                  prefixCouldContain(installPrefix: meta.installPrefix, targetPath: appPath),
                  let rawEntries = bomFilePaths(at: meta.bomPath) else { continue }

            let fullPaths = rawEntries.compactMap { fullBOMPath(rawEntry: $0, installPrefix: meta.installPrefix) }
            let ownsApp = fullPaths.contains { $0 == appPath || $0 == appPath + "/Contents/Info.plist" }
            guard ownsApp else { continue }

            let exclusive = fullPaths.allSatisfy { path in
                if path == appPath || path.hasPrefix(appPath + "/") { return true }
                if isAppleDoubleEntry(path) { return true }
                if isStrictAncestor(path, of: appPath) { return true }
                if allowedSymlinkPaths.contains(path) { return true }
                if path.hasPrefix("/usr/local/bin/") || path.hasPrefix("/opt/homebrew/bin/") {
                    if let target = CLISymlinkInspector.resolvedTarget(ofSymlinkAt: path),
                       CLISymlinkInspector.pathIsInsideApplication(target, applicationPath: appPath) {
                        return true
                    }
                }
                return false
            }

            results.append(MatchedInstallerReceipt(
                packageIdentifier: meta.packageID,
                packageVersion: meta.version,
                plistPath: plistPath,
                bomPath: meta.bomPath,
                applicationPath: appPath,
                isExclusiveToApplication: exclusive
            ))
        }
        return results
    }

    public static func orphanedApplicationReceipts(
        receiptsDirectory: String = "/private/var/db/receipts",
        home: String
    ) -> [MatchedInstallerReceipt] {
        if receiptsDirectory == defaultReceiptsDirectory && (try? SystemIdentity.home()) != home {
            return []
        }
        let fm = FileManager.default
        guard let names = try? fm.contentsOfDirectory(atPath: receiptsDirectory) else { return [] }
        var results: [MatchedInstallerReceipt] = []

        for name in names.sorted().prefix(1000) where name.hasSuffix(".plist") && !name.lowercased().hasPrefix("com.apple.") {
            let plistPath = receiptsDirectory + "/" + name
            guard let meta = readReceiptMetadata(plistPath: plistPath),
                  meta.installPrefix == "/" || meta.installPrefix == "/Applications",
                  let rawEntries = bomFilePaths(at: meta.bomPath) else { continue }

            let fullPaths = rawEntries.compactMap { fullBOMPath(rawEntry: $0, installPrefix: meta.installPrefix) }
            var topLevelApps = Set<String>()
            for path in fullPaths where path.hasPrefix("/Applications/") {
                let rest = String(path.dropFirst("/Applications/".count))
                if let first = rest.split(separator: "/").first.map(String.init),
                   first.hasSuffix(".app"),
                   first != ".", first != ".." {
                    let lower = first.lowercased()
                    if lower != "app sweep.app" && lower != "appsweep.app" && lower != "safari.app" {
                        topLevelApps.insert("/Applications/" + first)
                    }
                }
            }
            guard topLevelApps.count == 1, let appPath = topLevelApps.first else { continue }
            guard !fm.fileExists(atPath: appPath) else { continue }

            let exclusiveOrAbsent = fullPaths.allSatisfy { path in
                if path == appPath || path.hasPrefix(appPath + "/") { return true }
                if isAppleDoubleEntry(path) { return true }
                if isStrictAncestor(path, of: appPath) { return true }
                var st = stat()
                if lstat(path, &st) != 0 { return true } // already removed
                if (st.st_mode & S_IFMT) == S_IFLNK,
                   let target = CLISymlinkInspector.resolvedTarget(ofSymlinkAt: path),
                   CLISymlinkInspector.pathIsInsideApplication(target, applicationPath: appPath) {
                    return true
                }
                return false
            }
            guard exclusiveOrAbsent else { continue }

            results.append(MatchedInstallerReceipt(
                packageIdentifier: meta.packageID,
                packageVersion: meta.version,
                plistPath: plistPath,
                bomPath: meta.bomPath,
                applicationPath: appPath,
                isExclusiveToApplication: true
            ))
        }
        return results
    }

    public static func privilegedForgetCommands(for receipts: [MatchedInstallerReceipt]) throws -> [String] {
        var commands: [String] = []
        for receipt in receipts {
            guard receipt.isExclusiveToApplication else {
                throw SweepError.denied("安装包收据并非当前应用独占，拒绝自动遗忘：\(receipt.packageIdentifier)")
            }
            guard isSafePackageIdentifier(receipt.packageIdentifier) else {
                throw SweepError.denied("安装包收据标识不受支持或受保护：\(receipt.packageIdentifier)")
            }
            commands.append("/usr/sbin/pkgutil --forget '\(receipt.packageIdentifier)'")
        }
        return commands
    }
}
