import Foundation
import CFSafety

public enum SystemExtensionKind: String, CaseIterable, Codable, Sendable, Identifiable {
    case browserExtension = "浏览器扩展"
    case quickLook = "QuickLook 预览插件"
    case spotlight = "Spotlight 索引插件"
    case preferencePane = "系统设置面板"
    case appExtension = "应用扩展 (PlugInKit)"
    case audioInternetPlugin = "音频与网页插件"

    public var id: String { rawValue }
}

public struct SystemExtensionItem: Identifiable, Hashable, Codable, Sendable {
    public let id: String
    public let name: String
    public let kind: SystemExtensionKind
    public let hostName: String
    public let version: String
    public let path: String
    public let bytes: Int64
    public let userOwned: Bool
    public let canRemove: Bool
    public let detail: String
}

/// Unified macOS Extensions Manager (browser extensions, QuickLook, Spotlight, PlugInKit):
/// Discovers browser extensions (Chrome/Edge/Brave/Arc), QuickLook generators,
/// Spotlight importers, Preference Panes, App Extensions (`pluginkit`), and Audio/Internet plugins.
///
/// Safety guarantees:
/// - System-level `/Library` & `/System` extensions are strictly read-only (`canRemove = false`).
/// - Only current-user, same-volume, non-symlink extensions inside `~/Library` can be removed,
///   and removal defaults to Trash (undoable) so users can recover any accidentally removed plugin.
public actor ExtensionsManager {
    private let policy: SafetyPolicy

    public init(policy: SafetyPolicy = .current) {
        self.policy = policy
    }

    public func listAll() async -> [SystemExtensionItem] {
        let home = policy.home
        guard let homeDev = try? SafeDirectory(path: home).ownIdentity.device else { return [] }
        var items: [SystemExtensionItem] = []

        items += scanChromiumExtensions(home: home, homeDev: homeDev)
        items += scanBundlePlugins(dir: home + "/Library/QuickLook", kind: .quickLook, host: "用户目录", userOwned: true, homeDev: homeDev, requiredExtensions: ["qlgenerator"])
        items += scanBundlePlugins(dir: "/Library/QuickLook", kind: .quickLook, host: "系统目录", userOwned: false, homeDev: homeDev, requiredExtensions: ["qlgenerator"])
        items += scanBundlePlugins(dir: home + "/Library/Spotlight", kind: .spotlight, host: "用户目录", userOwned: true, homeDev: homeDev, requiredExtensions: ["mdimporter"])
        items += scanBundlePlugins(dir: "/Library/Spotlight", kind: .spotlight, host: "系统目录", userOwned: false, homeDev: homeDev, requiredExtensions: ["mdimporter"])
        items += scanBundlePlugins(dir: home + "/Library/PreferencePanes", kind: .preferencePane, host: "用户目录", userOwned: true, homeDev: homeDev, requiredExtensions: ["prefpane"])
        items += scanBundlePlugins(dir: "/Library/PreferencePanes", kind: .preferencePane, host: "系统目录", userOwned: false, homeDev: homeDev, requiredExtensions: ["prefpane"])
        items += scanBundlePlugins(dir: home + "/Library/Internet Plug-Ins", kind: .audioInternetPlugin, host: "用户目录", userOwned: true, homeDev: homeDev, requiredExtensions: ["plugin", "webplugin", "bundle"])
        items += scanBundlePlugins(dir: home + "/Library/Audio/Plug-Ins/Components", kind: .audioInternetPlugin, host: "Audio Units", userOwned: true, homeDev: homeDev, requiredExtensions: ["component"])
        items += scanBundlePlugins(dir: home + "/Library/Audio/Plug-Ins/VST3", kind: .audioInternetPlugin, host: "VST3", userOwned: true, homeDev: homeDev, requiredExtensions: ["vst3"])
        items += scanPlugInKitExtensions()

        return items.sorted {
            if $0.kind.rawValue != $1.kind.rawValue { return $0.kind.rawValue < $1.kind.rawValue }
            return $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending
        }
    }

    /// Safely moves a user-owned extension inside `~/Library` to Trash (undoable).
    /// Strictly refuses `/System`, `/Library`, symlinks, or paths outside verified user extension roots.
    public func removeExtension(_ item: SystemExtensionItem) throws {
        guard item.userOwned, item.canRemove else {
            throw SweepError.denied("系统级或应用内嵌扩展受保护，仅支持在 Finder 中查看或由宿主应用管理")
        }
        let home = policy.home
        let allowedRoots = [
            home + "/Library/QuickLook/",
            home + "/Library/Spotlight/",
            home + "/Library/PreferencePanes/",
            home + "/Library/Internet Plug-Ins/",
            home + "/Library/Audio/Plug-Ins/",
            home + "/Library/Application Support/Google/Chrome/",
            home + "/Library/Application Support/Microsoft Edge/",
            home + "/Library/Application Support/BraveSoftware/Brave-Browser/",
            home + "/Library/Application Support/Arc/User Data/"
        ]
        guard XcodeRule.canonical(item.path),
              allowedRoots.contains(where: { item.path.hasPrefix($0) }) else {
            throw SweepError.denied("扩展路径不在允许的用户扩展目录内")
        }
        let homeDev = try SafeDirectory(path: home).ownIdentity.device
        let snap = try SafeFilesystem.snapshot(item.path, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true)
        guard snap.identity.owner == as_current_uid(), snap.identity.device == homeDev else {
            throw SweepError.denied("扩展对象不属于当前用户或跨卷，已拒绝移除")
        }
        try BusyInspector.ensureUnused(snap)
        #if os(macOS)
        try FileManager.default.trashItem(at: URL(fileURLWithPath: item.path), resultingItemURL: nil)
        #else
        try FileManager.default.removeItem(atPath: item.path)
        #endif
    }

    private func scanChromiumExtensions(home: String, homeDev: UInt64) -> [SystemExtensionItem] {
        let browsers: [(name: String, rel: String)] = [
            ("Google Chrome", "/Library/Application Support/Google/Chrome"),
            ("Arc", "/Library/Application Support/Arc/User Data"),
            ("Microsoft Edge", "/Library/Application Support/Microsoft Edge"),
            ("Brave", "/Library/Application Support/BraveSoftware/Brave-Browser")
        ]
        let fm = FileManager.default
        var results: [SystemExtensionItem] = []

        for browser in browsers {
            let root = home + browser.rel
            guard let profiles = try? fm.contentsOfDirectory(atPath: root) else { continue }
            for profile in profiles where profile == "Default" || profile.hasPrefix("Profile ") {
                let extRoot = root + "/" + profile + "/Extensions"
                guard let extIDs = try? fm.contentsOfDirectory(atPath: extRoot) else { continue }
                for extID in extIDs.sorted() where !extID.hasPrefix(".") && extID != "Temp" {
                    let extPath = extRoot + "/" + extID
                    guard let versions = try? fm.contentsOfDirectory(atPath: extPath) else { continue }
                    guard let latestVer = versions.filter({ !$0.hasPrefix(".") }).sorted().last else { continue }
                    let manifestPath = extPath + "/" + latestVer + "/manifest.json"
                    var displayName = extID
                    var version = latestVer
                    var desc = "浏览器扩展 (\(extID))"
                    if let data = try? Data(contentsOf: URL(fileURLWithPath: manifestPath)),
                       let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                        if let rawName = json["name"] as? String {
                            displayName = resolveLocalizedManifestString(rawName, versionDir: extPath + "/" + latestVer)
                        }
                        if let v = json["version"] as? String { version = v }
                        if let rawDesc = json["description"] as? String {
                            let resolved = resolveLocalizedManifestString(rawDesc, versionDir: extPath + "/" + latestVer)
                            if !resolved.isEmpty { desc = String(resolved.prefix(120)) }
                        }
                    }
                    let size = DiskTreeScanner.quickPhysicalSize(path: extPath, rootDevice: homeDev)
                    results.append(SystemExtensionItem(
                        id: "browser:\(browser.name):\(profile):\(extID)",
                        name: displayName,
                        kind: .browserExtension,
                        hostName: "\(browser.name) (\(profile))",
                        version: version,
                        path: extPath,
                        bytes: size,
                        userOwned: true,
                        canRemove: true,
                        detail: desc
                    ))
                }
            }
        }
        return results
    }

    private func resolveLocalizedManifestString(_ value: String, versionDir: String) -> String {
        guard value.hasPrefix("__MSG_") && value.hasSuffix("__") else { return value }
        let key = String(value.dropFirst(6).dropLast(2))
        let locales = ["zh_CN", "zh", "en", "en_US"]
        for loc in locales {
            let msgFile = versionDir + "/_locales/" + loc + "/messages.json"
            if let data = try? Data(contentsOf: URL(fileURLWithPath: msgFile)),
               let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                if let entry = (json[key] ?? json[key.lowercased()]) as? [String: Any],
                   let msg = entry["message"] as? String, !msg.isEmpty {
                    return msg
                }
            }
        }
        return value
    }

    private func scanBundlePlugins(dir: String, kind: SystemExtensionKind, host: String, userOwned: Bool, homeDev: UInt64, requiredExtensions: Set<String>) -> [SystemExtensionItem] {
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(atPath: dir) else { return [] }
        var results: [SystemExtensionItem] = []
        for entry in entries.sorted() where !entry.hasPrefix(".") {
            let ext = URL(fileURLWithPath: entry).pathExtension.lowercased()
            guard requiredExtensions.contains(ext) else { continue }
            let path = dir + "/" + entry
            let plistPath = path + "/Contents/Info.plist"
            var name = URL(fileURLWithPath: entry).deletingPathExtension().lastPathComponent
            var version = "—"
            if let plist = NSDictionary(contentsOfFile: plistPath) {
                if let disp = (plist["CFBundleDisplayName"] as? String) ?? (plist["CFBundleName"] as? String), !disp.isEmpty {
                    name = disp
                }
                if let v = (plist["CFBundleShortVersionString"] as? String) ?? (plist["CFBundleVersion"] as? String), !v.isEmpty {
                    version = v
                }
            }
            let size = userOwned ? DiskTreeScanner.quickPhysicalSize(path: path, rootDevice: homeDev) : 0
            results.append(SystemExtensionItem(
                id: "\(kind.rawValue):\(path)",
                name: name,
                kind: kind,
                hostName: host,
                version: version,
                path: path,
                bytes: size,
                userOwned: userOwned,
                canRemove: userOwned,
                detail: userOwned ? "用户安装的扩展（支持安全移入废纸篓）" : "系统目录扩展（只读查看）"
            ))
        }
        return results
    }

    private func scanPlugInKitExtensions() -> [SystemExtensionItem] {
        #if os(macOS)
        guard let output = try? BoundedProcess.run("/usr/bin/pluginkit", arguments: ["-m", "-v"], timeout: 5) else { return [] }
        var results: [SystemExtensionItem] = []
        var seen = Set<String>()
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, trimmed.contains(".appex") else { continue }
            // Skip core Apple system extensions to keep the list actionable for third-party extensions
            if trimmed.contains("com.apple.") || trimmed.contains("/System/") { continue }
            let parts = trimmed.split(separator: "\t").map { String($0).trimmingCharacters(in: .whitespaces) }
            guard let first = parts.first else { continue }
            let enabled = first.hasPrefix("+")
            let rawID = first.trimmingCharacters(in: CharacterSet(charactersIn: "+-! "))
            let bid = rawID.split(separator: "(").first.map(String.init)?.trimmingCharacters(in: .whitespaces) ?? rawID
            let version = rawID.split(separator: "(").dropFirst().first?.trimmingCharacters(in: CharacterSet(charactersIn: ") ")) ?? "—"
            let path = parts.first(where: { $0.hasPrefix("/") }) ?? ""
            guard !bid.isEmpty, !path.isEmpty, seen.insert(bid).inserted else { continue }
            let name = URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            let host = path.components(separatedBy: ".app/").first.map { URL(fileURLWithPath: $0).lastPathComponent } ?? "第三方应用"
            results.append(SystemExtensionItem(
                id: "appex:\(bid)",
                name: name,
                kind: .appExtension,
                hostName: host,
                version: version,
                path: path,
                bytes: 0,
                userOwned: false,
                canRemove: false,
                detail: (enabled ? "已启用" : "未启用") + " · \(bid)"
            ))
        }
        return results
        #else
        return []
        #endif
    }
}
