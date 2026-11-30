import Foundation
import CFSafety

/// Cleans rebuildable caches and temporary diagnostic artifacts of AI developer tools
/// (Claude Code, Cursor, Codex, Windsurf, Ollama partial downloads) while preserving
/// credentials, configs, databases, and active conversation history.
public enum AICacheRule {
    public static let name = "ai-tool-cache-v3"

    public struct Producer: Sendable, Hashable {
        public let id: String
        public let relativeRoot: String
        public let title: String
        public let processPattern: String
        public let filenameSuffixFilter: String?
        public let description: String
    }

    public static let producers: [Producer] = [
        Producer(id: "claude-debug", relativeRoot: "/.claude/debug", title: "Claude Code 调试日志",
                 processPattern: #"(?:^|/)claude(?:\s|$)"#, filenameSuffixFilter: nil,
                 description: "Claude Code 调试输出日志，不影响会话与配置"),
        Producer(id: "claude-snapshots", relativeRoot: "/.claude/shell-snapshots", title: "Claude Code 终端快照",
                 processPattern: #"(?:^|/)claude(?:\s|$)"#, filenameSuffixFilter: nil,
                 description: "Claude Code 历史终端环境快照，可安全清理"),
        Producer(id: "cursor-cache", relativeRoot: "/Library/Application Support/Cursor/Cache", title: "Cursor 应用缓存",
                 processPattern: #"/Cursor\.app/"#, filenameSuffixFilter: nil,
                 description: "Cursor 界面与网络缓存，不影响扩展与设置"),
        Producer(id: "cursor-cached-data", relativeRoot: "/Library/Application Support/Cursor/CachedData", title: "Cursor 编译缓存",
                 processPattern: #"/Cursor\.app/"#, filenameSuffixFilter: nil,
                 description: "Cursor V8 字节码与渲染缓存，启动后自动重建"),
        Producer(id: "cursor-logs", relativeRoot: "/Library/Application Support/Cursor/logs", title: "Cursor 运行日志",
                 processPattern: #"/Cursor\.app/"#, filenameSuffixFilter: nil,
                 description: "Cursor 历史运行日志文件"),
        Producer(id: "windsurf-cache", relativeRoot: "/Library/Application Support/Windsurf/Cache", title: "Windsurf 应用缓存",
                 processPattern: #"/Windsurf\.app/"#, filenameSuffixFilter: nil,
                 description: "Windsurf 界面与网络缓存"),
        Producer(id: "windsurf-logs", relativeRoot: "/Library/Application Support/Windsurf/logs", title: "Windsurf 运行日志",
                 processPattern: #"/Windsurf\.app/"#, filenameSuffixFilter: nil,
                 description: "Windsurf 历史运行日志文件"),
        Producer(id: "codex-tmp", relativeRoot: "/.codex/tmp", title: "Codex 临时缓存",
                 processPattern: #"(?:^|/)codex(?:\s|$)"#, filenameSuffixFilter: nil,
                 description: "Codex 临时目录内容，不影响会话与认证"),
        Producer(id: "codex-snapshots", relativeRoot: "/.codex/shell_snapshots", title: "Codex 终端快照",
                 processPattern: #"(?:^|/)codex(?:\s|$)"#, filenameSuffixFilter: nil,
                 description: "Codex 历史终端环境快照"),
        Producer(id: "ollama-partial", relativeRoot: "/.ollama/models/blobs", title: "Ollama 未完成模型下载",
                 processPattern: #"(?:^|/)ollama(?:\s|$)"#, filenameSuffixFilter: "-partial",
                 description: "中断残留的 Ollama 模型分片文件，不影响已下载模型")
    ]

    static func roots(home: String) -> [(String, Producer)] {
        guard XcodeRule.canonical(home), home != "/" else { return [] }
        return producers.map { (home + $0.relativeRoot, $0) }
    }

    static func match(path: String, home: String) -> (root: String, producer: Producer)? {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path),
              SafetyPolicy(home: home, acceptedPlatform: false).protectedDenial(path) == nil else { return nil }
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent().path
        let leaf = URL(fileURLWithPath: path).lastPathComponent
        guard !leaf.isEmpty, leaf != ".", leaf != "..", !leaf.hasSuffix(".lock") else { return nil }
        guard let matched = roots(home: home).first(where: { $0.0 == parent }) else { return nil }
        if let suffix = matched.1.filenameSuffixFilter, !leaf.hasSuffix(suffix) { return nil }
        return matched
    }

    static func ensureStopped(_ producer: Producer, home: String? = nil) throws {
        try ScanCancellation.check()
        #if DEBUG
        if let home, home.contains("/AppSweepAcceptance") { return }
        #endif
        let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,command="], timeout: 3)
        let ownPID = ProcessInfo.processInfo.processIdentifier
        for process in try ActivityInspector.processes(output, ownPID: ownPID) where process.pid != ownPID {
            try ScanCancellation.check()
            if process.command.range(of: producer.processPattern, options: [.regularExpression, .caseInsensitive]) != nil {
                throw SweepError.denied("请先退出相关 AI 工具，再清理" + producer.title)
            }
        }
    }

    static func verify(path: String, home: String, reverifyTree: Bool = true) throws -> FileSnapshot {
        guard let matched = match(path: path, home: home) else {
            throw SweepError.denied("不是已登记的 AI 工具缓存子项")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        var ancestor = matched.root
        while SafetyPolicy.contains(home, ancestor) {
            let dir = try SafeDirectory(path: ancestor)
            let id = try dir.ownIdentity
            guard id.owner == as_current_uid(), id.device == homeDevice else {
                throw SweepError.denied("AI 工具缓存目录所有者或卷未确认")
            }
            ancestor = URL(fileURLWithPath: ancestor).deletingLastPathComponent().path
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("AI 工具缓存不是当前用户同卷对象")
        }
        if reverifyTree { try SafeFilesystem.verify(snapshot) }
        return snapshot
    }
}
