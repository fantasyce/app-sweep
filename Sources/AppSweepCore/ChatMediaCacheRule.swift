import Foundation
import CFSafety
#if os(macOS)
import AppKit
#endif

/// Ultra-conservative rebuildable cache & temp cleaner for major messaging and media apps
/// (WeChat, QQ, Feishu/Lark, DingTalk, WeCom, Telegram, Slack, Discord, Notion, Spotify, Zoom).
///
/// Safety Constitution:
/// - ONLY targets explicitly allowlisted rebuildable cache/temp/log/thumbnail directories.
/// - NEVER touches chat databases (`Message/`, `DB/`, `nt_db/`, `postbox/db/`), account credentials,
///   backups, favorites, stickers, or user-received documents (`FileStorage/File/`).
/// - ALWAYS verifies the app is stopped (`ensureStopped`) and has zero open file handles (`BusyInspector`).
public enum ChatMediaCacheRule {
    public static let name = "chat-media-cache-v3"

    public struct AppSpec: Sendable {
        public let id: String
        public let title: String
        public let bundleIDs: [String]
        public let processTokens: [String]
        public let description: String
    }

    public static let specs: [AppSpec] = [
        AppSpec(
            id: "wechat",
            title: "微信临时缓存",
            bundleIDs: ["com.tencent.xinWeChat"],
            processTokens: ["wechat", "xinwechat"],
            description: "微信可重建临时缓存与日志（严格保留聊天记录、数据库与已接收文件）"
        ),
        AppSpec(
            id: "qq",
            title: "QQ 临时缓存",
            bundleIDs: ["com.tencent.qq"],
            processTokens: ["qq.app", "/qq"],
            description: "QQ 可重建临时缓存与日志（严格保留聊天记录与 nt_db 数据库）"
        ),
        AppSpec(
            id: "wecom",
            title: "企业微信缓存",
            bundleIDs: ["com.tencent.WeWorkMac"],
            processTokens: ["wework", "企业微信"],
            description: "企业微信可重建缓存与日志（保留消息与文档）"
        ),
        AppSpec(
            id: "feishu",
            title: "飞书 / Lark 缓存",
            bundleIDs: ["com.electron.lark", "com.bytedance.lark", "com.electron.lark.iron"],
            processTokens: ["lark", "feishu", "飞书"],
            description: "飞书可重建渲染缓存与日志（保留账号与本地消息）"
        ),
        AppSpec(
            id: "dingtalk",
            title: "钉钉缓存",
            bundleIDs: ["com.alibaba.DingTalkMac"],
            processTokens: ["dingtalk", "钉钉"],
            description: "钉钉可重建缓存与日志（保留聊天记录与配置）"
        ),
        AppSpec(
            id: "telegram",
            title: "Telegram 媒体缓存",
            bundleIDs: ["ru.keepcoder.Telegram", "org.telegram.desktop"],
            processTokens: ["telegram"],
            description: "Telegram 云端可重新拉取的媒体缓存（严格保留本地数据库与登录态）"
        ),
        AppSpec(
            id: "slack",
            title: "Slack 缓存",
            bundleIDs: ["com.tinyspeck.slackmacgap"],
            processTokens: ["slack"],
            description: "Slack 浏览器引擎与图片缓存"
        ),
        AppSpec(
            id: "discord",
            title: "Discord 缓存",
            bundleIDs: ["com.hnc.Discord"],
            processTokens: ["discord"],
            description: "Discord 渲染与媒体缓存"
        ),
        AppSpec(
            id: "notion",
            title: "Notion 缓存",
            bundleIDs: ["notion.id"],
            processTokens: ["notion"],
            description: "Notion 渲染与代码缓存（保留离线工作区数据）"
        ),
        AppSpec(
            id: "spotify",
            title: "Spotify 音频与界面缓存",
            bundleIDs: ["com.spotify.client"],
            processTokens: ["spotify"],
            description: "Spotify 流媒体临时缓存"
        ),
        AppSpec(
            id: "zoom",
            title: "Zoom 缓存与日志",
            bundleIDs: ["us.zoom.xos"],
            processTokens: ["zoom.us"],
            description: "Zoom 临时日志与缓存"
        )
    ]

    /// Explicitly forbidden directory names that must NEVER be matched even if nested under a cache root.
    private static let forbiddenSegments: Set<String> = [
        "message", "messages", "db", "nt_db", "backup", "backups",
        "favorites", "keyvalue", "account", "accounts", "sticker",
        "stickers", "filestorage", "indexeddb", "local storage", "databases", "session storage"
    ]

    /// Enumerates exact, safe target directories that currently exist on disk for `home`.
    public static func discoverTargets(home: String) -> [(path: String, spec: AppSpec, label: String)] {
        guard XcodeRule.canonical(home), home != "/" else { return [] }
        let fm = FileManager.default
        var results: [(String, AppSpec, String)] = []
        let byID = Dictionary(uniqueKeysWithValues: specs.map { ($0.id, $0) })

        func addIfExists(_ path: String, specID: String, label: String) {
            guard let spec = byID[specID], fm.fileExists(atPath: path) else { return }
            guard matches(path: path, home: home) != nil else { return }
            results.append((path, spec, label))
        }

        // 1. WeChat (Container Caches + per-account Temp / Log / Avatar only — NEVER Message/DB/FileStorage/Backup)
        let wechatContainer = home + "/Library/Containers/com.tencent.xinWeChat/Data/Library"
        if let cacheItems = try? fm.contentsOfDirectory(atPath: wechatContainer + "/Caches") {
            for item in cacheItems.sorted() where !item.hasPrefix(".") {
                addIfExists(wechatContainer + "/Caches/" + item, specID: "wechat", label: "微信缓存 · " + item)
            }
        }
        let wechatSupport = wechatContainer + "/Application Support/com.tencent.xinWeChat"
        if let versions = try? fm.contentsOfDirectory(atPath: wechatSupport) {
            for ver in versions.sorted() where !ver.hasPrefix(".") {
                let verPath = wechatSupport + "/" + ver
                guard let accounts = try? fm.contentsOfDirectory(atPath: verPath) else { continue }
                for acc in accounts.sorted() where acc.count >= 16 && !acc.hasPrefix(".") {
                    for sub in ["Temp", "Log", "Avatar"] {
                        addIfExists(verPath + "/" + acc + "/" + sub, specID: "wechat", label: "微信 · " + sub)
                    }
                }
            }
        }

        // 2. QQ (Container Caches + Logs + nt_temp only — NEVER nt_db)
        let qqContainer = home + "/Library/Containers/com.tencent.qq/Data/Library"
        if let items = try? fm.contentsOfDirectory(atPath: qqContainer + "/Caches") {
            for item in items.sorted() where !item.hasPrefix(".") {
                addIfExists(qqContainer + "/Caches/" + item, specID: "qq", label: "QQ 缓存 · " + item)
            }
        }
        if let items = try? fm.contentsOfDirectory(atPath: qqContainer + "/Logs") {
            for item in items.sorted() where !item.hasPrefix(".") {
                addIfExists(qqContainer + "/Logs/" + item, specID: "qq", label: "QQ 日志 · " + item)
            }
        }
        let qqSupport = qqContainer + "/Application Support/QQ"
        if let qqDirs = try? fm.contentsOfDirectory(atPath: qqSupport) {
            for dir in qqDirs.sorted() where dir.hasPrefix("nt_qq_") {
                addIfExists(qqSupport + "/" + dir + "/nt_temp", specID: "qq", label: "QQ 临时目录 · " + dir)
            }
        }

        // 3. WeCom (Enterprise WeChat)
        let wecomContainer = home + "/Library/Containers/com.tencent.WeWorkMac/Data/Library"
        for folder in ["Caches", "Logs"] {
            if let items = try? fm.contentsOfDirectory(atPath: wecomContainer + "/" + folder) {
                for item in items.sorted() where !item.hasPrefix(".") {
                    addIfExists(wecomContainer + "/" + folder + "/" + item, specID: "wecom", label: "企业微信 · " + item)
                }
            }
        }

        // 4. Feishu / Lark
        let larkSupport = home + "/Library/Application Support/LarkShell"
        for sub in ["Cache", "GPUCache", "Code Cache", "DawnGraphiteCache", "DawnWebGPUCache", "Crashpad", "logs"] {
            addIfExists(larkSupport + "/" + sub, specID: "feishu", label: "飞书 · " + sub)
        }
        if let caches = try? fm.contentsOfDirectory(atPath: home + "/Library/Caches") {
            for name in caches.sorted() where name.lowercased().hasPrefix("com.electron.lark") || name.lowercased().hasPrefix("com.bytedance.lark") {
                addIfExists(home + "/Library/Caches/" + name, specID: "feishu", label: "飞书缓存 · " + name)
            }
        }

        // 5. DingTalk
        addIfExists(home + "/Library/Caches/com.alibaba.DingTalkMac", specID: "dingtalk", label: "钉钉缓存")
        let dingSupport = home + "/Library/Application Support/DingTalkMac"
        for sub in ["Cache", "GPUCache", "Code Cache", "Logs"] {
            addIfExists(dingSupport + "/" + sub, specID: "dingtalk", label: "钉钉 · " + sub)
        }

        // 6. Telegram (re-downloadable media-cache only, NEVER db)
        let tgGroup = home + "/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram"
        if let entries = try? fm.contentsOfDirectory(atPath: tgGroup) {
            for entry in entries.sorted() where entry.hasPrefix("account-") {
                addIfExists(tgGroup + "/" + entry + "/postbox/media-cache", specID: "telegram", label: "Telegram 媒体缓存 · " + entry)
            }
        }
        let tgContainerCaches = home + "/Library/Containers/ru.keepcoder.Telegram/Data/Library/Caches"
        if let items = try? fm.contentsOfDirectory(atPath: tgContainerCaches) {
            for item in items.sorted() where !item.hasPrefix(".") {
                addIfExists(tgContainerCaches + "/" + item, specID: "telegram", label: "Telegram 缓存 · " + item)
            }
        }

        // 7. Spotify / Zoom container & dedicated cache locations
        addIfExists(home + "/Library/Caches/com.spotify.client/Data", specID: "spotify", label: "Spotify 流媒体缓存")
        addIfExists(home + "/Library/Logs/zoom.us", specID: "zoom", label: "Zoom 会议日志")

        return results
    }

    /// Strict lexical validation used both at scan time and re-verified at execution time.
    public static func matches(path: String, home: String) -> AppSpec? {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path), home != "/",
              path.hasPrefix(home + "/Library/") else { return nil }
        let rel = String(path.dropFirst((home + "/Library/").count))
        let parts = rel.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard !parts.isEmpty else { return nil }
        for seg in parts {
            if seg.isEmpty || seg == "." || seg == ".." || seg.hasPrefix(".") { return nil }
            if forbiddenSegments.contains(seg.lowercased()) { return nil }
        }
        let byID = Dictionary(uniqueKeysWithValues: specs.map { ($0.id, $0) })

        // WeChat
        if rel.hasPrefix("Containers/com.tencent.xinWeChat/Data/Library/Caches/") && parts.count == 6 {
            return byID["wechat"]
        }
        if rel.hasPrefix("Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/") && parts.count == 9 {
            if ["Temp", "Log", "Avatar"].contains(parts[8]) { return byID["wechat"] }
        }
        // QQ
        if (rel.hasPrefix("Containers/com.tencent.qq/Data/Library/Caches/") || rel.hasPrefix("Containers/com.tencent.qq/Data/Library/Logs/")) && parts.count == 6 {
            return byID["qq"]
        }
        if rel.hasPrefix("Containers/com.tencent.qq/Data/Library/Application Support/QQ/") && parts.count == 8 {
            if parts[6].hasPrefix("nt_qq_") && parts[7] == "nt_temp" { return byID["qq"] }
        }
        // WeCom
        if (rel.hasPrefix("Containers/com.tencent.WeWorkMac/Data/Library/Caches/") || rel.hasPrefix("Containers/com.tencent.WeWorkMac/Data/Library/Logs/")) && parts.count == 6 {
            return byID["wecom"]
        }
        // Feishu / Lark
        if rel.hasPrefix("Application Support/LarkShell/") && parts.count == 3 {
            if ["Cache", "GPUCache", "Code Cache", "DawnGraphiteCache", "DawnWebGPUCache", "Crashpad", "logs"].contains(parts[2]) {
                return byID["feishu"]
            }
        }
        if rel.hasPrefix("Caches/") && parts.count == 2 {
            let low = parts[1].lowercased()
            if low.hasPrefix("com.electron.lark") || low.hasPrefix("com.bytedance.lark") { return byID["feishu"] }
            if parts[1] == "com.alibaba.DingTalkMac" { return byID["dingtalk"] }
        }
        // DingTalk
        if rel.hasPrefix("Application Support/DingTalkMac/") && parts.count == 3 {
            if ["Cache", "GPUCache", "Code Cache", "Logs"].contains(parts[2]) { return byID["dingtalk"] }
        }
        // Telegram
        if rel.hasPrefix("Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/") && parts.count == 5 {
            if parts[2].hasPrefix("account-") && parts[3] == "postbox" && parts[4] == "media-cache" {
                return byID["telegram"]
            }
        }
        if rel.hasPrefix("Containers/ru.keepcoder.Telegram/Data/Library/Caches/") && parts.count == 6 {
            return byID["telegram"]
        }
        // Spotify & Zoom
        if rel == "Caches/com.spotify.client/Data" { return byID["spotify"] }
        if rel == "Logs/zoom.us" { return byID["zoom"] }

        return nil
    }

    static func ensureStopped(path: String, home: String, processes: [ActivityInspector.Entry]? = nil) throws {
        try ScanCancellation.check()
        guard let spec = matches(path: path, home: home) else {
            throw SweepError.denied("通讯/媒体缓存路径不在允许白名单内")
        }
        let targetBids = Set(spec.bundleIDs.map { $0.lowercased() })
        #if os(macOS)
        for running in NSWorkspace.shared.runningApplications {
            if let bid = running.bundleIdentifier?.lowercased(), targetBids.contains(bid) {
                throw SweepError.denied("\(running.localizedName ?? spec.title) 正在运行，请先退出后再清理缓存")
            }
        }
        #endif
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let list: [ActivityInspector.Entry]
        if let processes {
            list = processes
        } else {
            let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,command="], timeout: 3)
            list = try ActivityInspector.processes(output, ownPID: ownPID)
        }
        for process in list where process.pid != ownPID {
            try ScanCancellation.check()
            let cmd = process.command.lowercased()
            for token in spec.processTokens where cmd.contains("/" + token) || cmd.contains(token + ".app/") {
                throw SweepError.denied("\(spec.title) 关联进程仍在运行，请先退出后再清理")
            }
        }
    }

    static func verify(path: String, home: String, reverifyTree: Bool = true) throws -> FileSnapshot {
        guard matches(path: path, home: home) != nil else {
            throw SweepError.denied("不是已登记的通讯/媒体可重建缓存目录")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("缓存项不是当前用户同卷对象")
        }
        if reverifyTree { try SafeFilesystem.verify(snapshot) }
        return snapshot
    }
}
