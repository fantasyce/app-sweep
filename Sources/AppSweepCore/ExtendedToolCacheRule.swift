import Foundation
import CFSafety

/// Extended developer toolchain caches (Cargo, Go, SwiftPM, Gradle, CocoaPods,
/// Yarn, Bun, uv, node-gyp, JetBrains, Playwright, pnpm store).
/// Enforces canonical paths, same-volume user ownership, and active-process checks.
public enum ExtendedToolCacheRule {
    public static let name = "development-extended-tool-cache-v3"

    public struct Producer: Sendable, Hashable {
        public let id: String
        public let relativeRoot: String
        public let title: String
        public let processPattern: String
        public let manualOnly: Bool
        public let description: String
    }

    public static let producers: [Producer] = [
        Producer(id: "cargo-cache", relativeRoot: "/.cargo/registry/cache", title: "Cargo 下载缓存",
                 processPattern: #"(?:^|/)(?:cargo|rustc)(?:\s|$)"#, manualOnly: false,
                 description: "Rust crate 压缩包下载缓存，构建时可自动重新下载"),
        Producer(id: "cargo-git", relativeRoot: "/.cargo/git/checkouts", title: "Cargo Git 检出缓存",
                 processPattern: #"(?:^|/)(?:cargo|rustc|git)(?:\s|$)"#, manualOnly: false,
                 description: "Rust Git 依赖检出缓存，构建时可自动重新拉取"),
        Producer(id: "go-mod", relativeRoot: "/go/pkg/mod/cache", title: "Go 模块下载缓存",
                 processPattern: #"(?:^|/)(?:go|gopls)(?:\s|$)"#, manualOnly: false,
                 description: "Go 模块下载缓存，编译时可自动恢复"),
        Producer(id: "swiftpm", relativeRoot: "/Library/Caches/org.swift.swiftpm", title: "SwiftPM 依赖缓存",
                 processPattern: #"(?:^|/)(?:swift|swift-build|swift-package|swift-test|xcodebuild)(?:\s|$)"#, manualOnly: false,
                 description: "Swift Package Manager 依赖缓存，构建时可重新拉取"),
        Producer(id: "gradle", relativeRoot: "/.gradle/caches", title: "Gradle 构建缓存",
                 processPattern: #"(?:^|/)(?:gradle|gradlew|GradleDaemon)(?:\s|$)"#, manualOnly: false,
                 description: "Gradle 依赖与转换缓存，构建时可自动重建"),
        Producer(id: "cocoapods", relativeRoot: "/Library/Caches/CocoaPods", title: "CocoaPods 缓存",
                 processPattern: #"(?:^|/)pod(?:\s|$)"#, manualOnly: false,
                 description: "CocoaPods PodSpec 与源码压缩缓存"),
        Producer(id: "yarn", relativeRoot: "/Library/Caches/Yarn", title: "Yarn 包缓存",
                 processPattern: #"(?:^|/)(?:yarn|yarnpkg)(?:\s|$)"#, manualOnly: false,
                 description: "Yarn 离线包下载缓存"),
        Producer(id: "bun", relativeRoot: "/.bun/install/cache", title: "Bun 包缓存",
                 processPattern: #"(?:^|/)bun(?:\s|$)"#, manualOnly: false,
                 description: "Bun 依赖安装缓存"),
        Producer(id: "node-gyp", relativeRoot: "/Library/Caches/node-gyp", title: "node-gyp 头文件缓存",
                 processPattern: #"(?:^|/)(?:node-gyp|npm|pnpm|yarn)(?:\s|$)"#, manualOnly: false,
                 description: "Node 原生模块编译头文件缓存"),
        Producer(id: "uv", relativeRoot: "/.cache/uv", title: "uv Python 缓存",
                 processPattern: #"(?:^|/)uv(?:\s|$)"#, manualOnly: false,
                 description: "uv Python 包与 wheel 缓存，下次安装自动重建"),
        Producer(id: "jetbrains", relativeRoot: "/Library/Caches/JetBrains", title: "JetBrains IDE 缓存",
                 processPattern: #"(?:^|/)(?:idea|pycharm|webstorm|goland|clion|rider|datagrip|phpstorm|rubymine|fleet|JetBrains)(?:\s|$)"#, manualOnly: false,
                 description: "JetBrains IDE 索引与临时缓存，重启后自动重建"),
        Producer(id: "homebrew-api", relativeRoot: "/Library/Caches/Homebrew/api", title: "Homebrew API 索引缓存",
                 processPattern: #"(?:^|/)(?:brew|brew\.rb)(?:\s|$)|/Homebrew/Library/Homebrew/"#, manualOnly: false,
                 description: "Homebrew 公式与 Cask API 索引缓存，下次执行 brew 自动重建"),
        Producer(id: "playwright", relativeRoot: "/Library/Caches/ms-playwright", title: "Playwright 浏览器下载",
                 processPattern: #"(?:^|/)(?:playwright|chromium|firefox|webkit)(?:\s|$)"#, manualOnly: true,
                 description: "Playwright 自动化测试浏览器内核，清理后需重新 npx playwright install")
    ]

    public static let darwinClangProducer = Producer(
        id: "darwin-clang-module-cache",
        relativeRoot: "/clang/ModuleCache",
        title: "Clang / Swift 编译器模块缓存",
        processPattern: #"(?:^|/)(?:xcodebuild|XCBBuildService|clang(?:\+\+)?|swiftc|swift-frontend|ld)(?:\s|$)"#,
        manualOnly: false,
        description: "macOS Darwin 会话级 Clang/Swift 预编译模块缓存（.pcm/.swiftmodule），下次编译自动重建"
    )

    static func roots(home: String, darwinCacheRoot: String? = nil) -> [(String, Producer)] {
        guard XcodeRule.canonical(home), home != "/" else { return [] }
        var list = producers.map { (home + $0.relativeRoot, $0) }
        if let darwin = darwinCacheRoot, XcodeRule.canonical(darwin) {
            list.append((darwin + darwinClangProducer.relativeRoot, darwinClangProducer))
        }
        return list
    }

    static func match(path: String, home: String, darwinCacheRoot: String? = nil) -> (root: String, producer: Producer)? {
        guard XcodeRule.canonical(home), XcodeRule.canonical(path) else { return nil }
        let parent = URL(fileURLWithPath: path).deletingLastPathComponent().path
        let leaf = URL(fileURLWithPath: path).lastPathComponent
        guard !leaf.isEmpty, leaf != ".", leaf != "..", !leaf.hasSuffix(".lock"), !leaf.hasSuffix(".timestamp") else { return nil }
        guard let found = roots(home: home, darwinCacheRoot: darwinCacheRoot).first(where: { $0.0 == parent }) else { return nil }
        if found.1.id != darwinClangProducer.id {
            guard SafetyPolicy(home: home, acceptedPlatform: false).protectedDenial(path) == nil else { return nil }
        }
        return found
    }

    static func ensureStopped(_ producer: Producer) throws {
        try ScanCancellation.check()
        let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,command="], timeout: 3)
        let ownPID = ProcessInfo.processInfo.processIdentifier
        for process in try ActivityInspector.processes(output, ownPID: ownPID) where process.pid != ownPID {
            try ScanCancellation.check()
            if process.command.range(of: producer.processPattern, options: [.regularExpression, .caseInsensitive]) != nil {
                throw SweepError.denied("请先退出相关开发工具，再清理" + producer.title)
            }
        }
    }

    static func verify(path: String, home: String, darwinCacheRoot: String? = nil, reverifyTree: Bool = true) throws -> FileSnapshot {
        guard let matched = match(path: path, home: home, darwinCacheRoot: darwinCacheRoot) else {
            throw SweepError.denied("不是已登记的扩展开发工具缓存子项")
        }
        let homeDevice = try SafeDirectory(path: home).ownIdentity.device
        let anchor = (matched.producer.id == darwinClangProducer.id ? darwinCacheRoot : home) ?? home
        var ancestor = matched.root
        while SafetyPolicy.contains(anchor, ancestor) {
            let dir = try SafeDirectory(path: ancestor)
            let id = try dir.ownIdentity
            guard id.owner == as_current_uid(), id.device == homeDevice else {
                throw SweepError.denied("开发缓存祖先目录的所有者或卷未确认")
            }
            ancestor = URL(fileURLWithPath: ancestor).deletingLastPathComponent().path
        }
        let snapshot = try SafeFilesystem.snapshot(path, allowInternalLinks: true, purpose: .managedData, allowInternalHardLinks: true)
        guard snapshot.identity.owner == as_current_uid(), snapshot.identity.device == homeDevice else {
            throw SweepError.denied("开发缓存不是当前用户同卷对象")
        }
        if reverifyTree { try SafeFilesystem.verify(snapshot) }
        return snapshot
    }
}
