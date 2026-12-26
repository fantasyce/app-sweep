import Foundation
import CFSafety
#if os(macOS)
import Darwin
#else
import Glibc
#endif

/// Apple's exact per-application support domain, independently combined with
/// signing, exclusive installation and explicit user-data intent by the scanner.
enum SupportDomainRule {
    static let name = "support-exact-domain-v1"
    static func path(home: String, identifier: String) -> String {
        home + "/Library/Application Support/" + identifier
    }
    static func matches(path: String, home: String, identifier: String) -> Bool {
        AppInspector.validIdentifier(identifier) && path == Self.path(home: home, identifier: identifier)
    }
    static func containsProtectedContent(_ entries: [TreeEntry]) -> Bool {
        entries.contains { entry in
            entry.relative.split(separator: "/").contains { component in
                let name = component.lowercased()
                return name == "keychains" || name.hasSuffix(".keychain") || name.hasSuffix(".keychain-db") || name == "com.apple.tcc"
            }
        }
    }
    static func verify(path: String, home: String, identifier: String) throws {
        guard matches(path: path, home: home, identifier: identifier), SafetyPolicy(home: home, acceptedPlatform: false).lexicalDenial(path) == nil else { throw SweepError.denied("不是精确应用域资料目录") }
        let snapshot = try SafeFilesystem.snapshot(path, purpose: .managedData, allowSockets: true)
        guard snapshot.identity.isDirectory, snapshot.identity.owner == as_current_uid(),
              snapshot.tree.allSatisfy({ $0.identity.owner == as_current_uid() }) else { throw SweepError.denied("应用资料目录类型或所有者未确认，已保留") }
        guard !containsProtectedContent(snapshot.tree) else { throw SweepError.denied("应用资料包含钥匙串或安全状态，整项保留") }
        try SafeFilesystem.verify(snapshot)
    }
}

/// Exact application-name directory under `~/Library/Application Support/<AppName>`
/// for signed, uniquely installed third-party apps when no other installed app or
/// shared vendor namespace uses that directory name.
enum SupportApplicationNameRule {
    static let name = "support-app-name-v1"
    private static let protectedOrGenericNames: Set<String> = [
        "apple", "app sweep", "appsweep", "crashreporter", "mobilesync", "icloud",
        "knowledge", "callhistorydb", "callhistorytransactions", "clouddocs", "dock",
        "syncservices", "addressbook", "calendars", "mail", "safari", "finder",
        "spotlight", "cloudkit", "tcc", "animoji", "askpermission", "differentialprivacy",
        "diskimages", "facetime", "fileprovider", "music", "icdd", "homeenergyd",
        "locationaccessstored", "networkserviceproxy", "google", "microsoft", "mozilla",
        "adobe", "jetbrains", "steam", "oracle", "openai", "anthropic", "firefox",
        "chromium", "app", "helper", "updater", "agent", "service", "launcher",
        "client", "server", "plugin", "extension", "data", "cache", "logs", "tmp",
        "temp", "test", "default", "shared", "common", "system", "desktop",
        "documents", "downloads", "library", "cef", "python", "node", "homebrew",
        "macports", "go", "kotlin", "fastmcp", "pyinstaller",
        "electron", "nwjs", "tauri", "flutter", "capacitor", "cordova", "webkit", "chrome"
    ]
    static func isProtectedOrGenericName(_ value: String) -> Bool {
        let lower = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.isEmpty || lower.count < 3 { return true }
        if lower.hasPrefix(".") || lower.hasPrefix("com.apple.") { return true }
        if lower.contains("appsweep") || lower.contains("app-sweep") || lower.contains("app sweep") { return true }
        if lower.hasSuffix(".keychain") || lower.hasSuffix(".keychain-db") || lower == "keychains" { return true }
        return protectedOrGenericNames.contains(lower)
    }
    static func isEligibleFolderName(_ value: String, identifier: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 255,
              !value.contains("/"), !value.contains("\0"),
              value != ".", value != "..",
              value == value.trimmingCharacters(in: .whitespacesAndNewlines),
              !value.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }),
              !isProtectedOrGenericName(value),
              value.caseInsensitiveCompare(identifier) != .orderedSame else { return false }
        if let named = NamedApplicationRule.domain(identifier),
           named.directory.caseInsensitiveCompare(value) == .orderedSame {
            return false
        }
        return true
    }
    private static func localizedBundleNames(appPath: String) -> [String] {
        let resourcesPath = appPath + "/Contents/Resources"
        guard let resourcesDir = try? SafeDirectory(path: resourcesPath),
              let entries = try? FileManager.default.contentsOfDirectory(atPath: resourcesPath) else { return [] }
        var names: [String] = []
        for entry in entries.sorted().filter({ $0.hasSuffix(".lproj") }).prefix(64) {
            guard let id = try? resourcesDir.identity(entry), id.isDirectory, !id.isLink else { continue }
            let stringsPath = resourcesPath + "/" + entry + "/InfoPlist.strings"
            guard let lprojDir = try? SafeDirectory(path: resourcesPath + "/" + entry),
                  let fileID = try? lprojDir.identity("InfoPlist.strings"),
                  !fileID.isLink, fileID.links == 1, fileID.size > 0, fileID.size <= 256 * 1024,
                  let data = try? SafeFilesystem.readMetadata(stringsPath, maximumBytes: 256 * 1024),
                  let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { continue }
            if let display = dict["CFBundleDisplayName"] as? String { names.append(display) }
            if let bundleName = dict["CFBundleName"] as? String { names.append(bundleName) }
        }
        return names
    }
    private static func packageJSONNames(from data: Data) -> [String] {
        guard data.count <= 512 * 1024,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return [] }
        var names: [String] = []
        for key in ["productName", "name", "appname"] {
            if let value = json[key] as? String { names.append(value) }
        }
        return names
    }
    private static func readASARPackageJSON(at asarPath: String) -> Data? {
        guard let url = URL(fileURLWithPath: asarPath) as URL?,
              let parent = try? SafeDirectory(path: url.deletingLastPathComponent().path),
              let fileID = try? parent.identity(url.lastPathComponent),
              !fileID.isLink, fileID.links == 1, (fileID.mode & 0o170000) == 0o100000,
              fileID.size >= 16 else { return nil }
        let fd = url.lastPathComponent.withCString { openat(parent.fd, $0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        guard fd >= 0 else { return nil }
        defer { as_close(fd) }
        func readExact(offset: Int64, length: Int) -> Data? {
            guard offset >= 0, length > 0, offset <= fileID.size, Int64(length) <= fileID.size - offset else { return nil }
            var buf = [UInt8](repeating: 0, count: length)
            var done = 0
            while done < length {
                let n = buf.withUnsafeMutableBytes { ptr -> Int in
                    guard let base = ptr.baseAddress else { return -1 }
                    return pread(fd, base.advanced(by: done), length - done, offset + Int64(done))
                }
                if n < 0 { if errno == EINTR { continue }; return nil }
                if n == 0 { return nil }
                done += n
            }
            return Data(buf)
        }
        // Chromium/Electron ASAR pickle header:
        // [4B size_payload=4][4B header_size][4B header_object_size][4B json_length][json bytes][files...]
        guard let prefix = readExact(offset: 0, length: 16) else { return nil }
        func leUInt32(_ data: Data, at idx: Int) -> UInt32 {
            UInt32(data[idx]) | (UInt32(data[idx + 1]) << 8) | (UInt32(data[idx + 2]) << 16) | (UInt32(data[idx + 3]) << 24)
        }
        let headerSize = Int64(leUInt32(prefix, at: 4))
        let jsonLen = Int64(leUInt32(prefix, at: 12))
        guard headerSize >= 8, jsonLen > 0, jsonLen <= 4 * 1024 * 1024,
              16 + jsonLen <= fileID.size,
              let headerData = readExact(offset: 16, length: Int(jsonLen)),
              let header = try? JSONSerialization.jsonObject(with: headerData) as? [String: Any],
              let files = header["files"] as? [String: Any],
              let pkg = files["package.json"] as? [String: Any] else { return nil }
        if pkg["unpacked"] as? Bool == true { return nil }
        guard let size = (pkg["size"] as? NSNumber)?.int64Value,
              let offsetString = pkg["offset"] as? String,
              let entryOffset = Int64(offsetString),
              size > 0, size <= 512 * 1024, entryOffset >= 0 else { return nil }
        let dataStart = 8 + headerSize
        return readExact(offset: dataStart + entryOffset, length: Int(size))
    }
    private static func electronPackageNames(appPath: String) -> [String] {
        let resourcesPath = appPath + "/Contents/Resources"
        guard (try? SafeDirectory(path: resourcesPath)) != nil else { return [] }
        var names: [String] = []
        for rel in ["app.asar.unpacked/package.json", "app/package.json"] {
            let pkgPath = resourcesPath + "/" + rel
            if let data = try? SafeFilesystem.readMetadata(pkgPath, maximumBytes: 512 * 1024) {
                names.append(contentsOf: packageJSONNames(from: data))
            }
        }
        if let asarData = readASARPackageJSON(at: resourcesPath + "/app.asar") {
            names.append(contentsOf: packageJSONNames(from: asarData))
        }
        return names
    }
    static func candidateFolderNames(appPath: String, appName: String?, identifier: String) -> [String] {
        var raw: [String] = []
        if !appPath.isEmpty {
            raw.append(URL(fileURLWithPath: appPath).deletingPathExtension().lastPathComponent)
            if let info = try? AppInspector.metadata(appPath, component: false).0 {
                if let display = info["CFBundleDisplayName"] as? String { raw.append(display) }
                if let bundleName = info["CFBundleName"] as? String { raw.append(bundleName) }
            }
            raw.append(contentsOf: localizedBundleNames(appPath: appPath))
            raw.append(contentsOf: electronPackageNames(appPath: appPath))
        }
        if let appName { raw.append(appName) }
        var seen = Set<String>()
        var result: [String] = []
        for candidate in raw {
            let trimmed = candidate.trimmingCharacters(in: .whitespacesAndNewlines)
            guard isEligibleFolderName(trimmed, identifier: identifier) else { continue }
            if seen.insert(trimmed.lowercased()).inserted {
                result.append(trimmed)
            }
        }
        return result
    }
    static func isPermittedInternalLink(relative: String, rootPath: String) -> Bool {
        if ["SingletonLock", "SingletonCookie", "SingletonSocket"].contains(relative) {
            return true
        }
        let linkPath = rootPath + "/" + relative
        guard let dest = try? FileManager.default.destinationOfSymbolicLink(atPath: linkPath),
              dest.utf8.count <= 4096 else { return false }
        let resolved: String
        if dest.hasPrefix("/") {
            resolved = URL(fileURLWithPath: dest).standardizedFileURL.path
        } else {
            resolved = URL(fileURLWithPath: linkPath).deletingLastPathComponent().appendingPathComponent(dest).standardizedFileURL.path
        }
        return SafetyPolicy.contains(rootPath, resolved)
    }
    static func candidatePaths(home: String, appPath: String, appName: String?, identifier: String) -> [String] {
        candidateFolderNames(appPath: appPath, appName: appName, identifier: identifier).map {
            home + "/Library/Application Support/" + $0
        }
    }
    static func structuralMatch(path: String, home: String) -> Bool {
        guard XcodeRule.canonical(path),
              URL(fileURLWithPath: path).deletingLastPathComponent().path == home + "/Library/Application Support" else { return false }
        let leaf = URL(fileURLWithPath: path).lastPathComponent
        return !isProtectedOrGenericName(leaf)
            && !leaf.contains("/") && !leaf.contains("\0")
            && SafetyPolicy(home: home, acceptedPlatform: false).protectedDenial(path) == nil
    }
    static func matches(path: String, home: String, identifier: String) -> Bool {
        guard AppInspector.validIdentifier(identifier), structuralMatch(path: path, home: home) else { return false }
        let leaf = URL(fileURLWithPath: path).lastPathComponent
        return isEligibleFolderName(leaf, identifier: identifier)
    }
    static func verifyOwner(application: String, identifier: String, path: String, home: String, inventory: [ApplicationIdentity], signaturePath: String? = nil) throws {
        guard !identifier.lowercased().hasPrefix("com.apple."),
              !identifier.lowercased().contains("appsweep"),
              matches(path: path, home: home, identifier: identifier) else {
            throw SweepError.denied("不是受支持的应用名称资料目录")
        }
        let leaf = URL(fileURLWithPath: path).lastPathComponent
        let allowedNames = Set(candidateFolderNames(appPath: signaturePath ?? application, appName: nil, identifier: identifier).map { $0.lowercased() })
        guard allowedNames.contains(leaf.lowercased()) else {
            throw SweepError.denied("目录名称与当前应用主体声明不一致，保留")
        }
        let source = signaturePath ?? application
        let conflicts = inventory.contains { other in
            guard other.path != source,
                  other.path != application,
                  !SafetyPolicy.contains(source, other.path),
                  !SafetyPolicy.contains(application, other.path) else { return false }
            if other.bundleIdentifier.isEmpty { return true }
            let otherStem = other.path.isEmpty ? "" : URL(fileURLWithPath: other.path).deletingPathExtension().lastPathComponent
            if other.name.caseInsensitiveCompare(leaf) == .orderedSame
                || (!otherStem.isEmpty && otherStem.caseInsensitiveCompare(leaf) == .orderedSame)
                || other.bundleIdentifier.caseInsensitiveCompare(leaf) == .orderedSame {
                return true
            }
            if !other.path.isEmpty && other.path.hasSuffix(".app") {
                let peerNames = candidateFolderNames(appPath: other.path, appName: other.name, identifier: other.bundleIdentifier)
                if peerNames.contains(where: { $0.caseInsensitiveCompare(leaf) == .orderedSame }) {
                    return true
                }
            }
            return false
        }
        guard !conflicts else {
            throw SweepError.denied("其他已安装或未确认应用可能共享同名资料目录，保留")
        }
        try ChromiumCacheRule.exclusive(leaf, app: source, inventory: inventory)
    }
    static func verify(path: String, home: String, identifier: String) throws {
        guard matches(path: path, home: home, identifier: identifier),
              SafetyPolicy(home: home, acceptedPlatform: false).lexicalDenial(path) == nil else {
            throw SweepError.denied("不是精确应用名称资料目录")
        }
        let parent = try SafeDirectory(path: URL(fileURLWithPath: path).deletingLastPathComponent().path)
        guard as_unshared_node_descriptor(parent.fd, as_current_uid()) == 1 else {
            throw SweepError.denied("应用资料父目录存在共享写入权限，保留")
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: true, purpose: .managedData, allowSockets: true)
        guard snapshot.identity.isDirectory,
              snapshot.identity.owner == as_current_uid(),
              snapshot.tree.allSatisfy({ $0.identity.owner == as_current_uid() }) else {
            throw SweepError.denied("应用名称资料目录类型或所有者未确认，已保留")
        }
        guard snapshot.tree.allSatisfy({ !$0.identity.isLink || isPermittedInternalLink(relative: $0.relative, rootPath: path) }) else {
            throw SweepError.denied("应用名称资料包含指向外部的符号链接，保留")
        }
        guard !SupportDomainRule.containsProtectedContent(snapshot.tree) else {
            throw SweepError.denied("应用名称资料包含钥匙串或安全状态，整项保留")
        }
        try SafeFilesystem.verify(snapshot)
    }
}
