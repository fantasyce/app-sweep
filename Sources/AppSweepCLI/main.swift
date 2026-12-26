import Foundation
import AppSweepCore
#if os(Linux)
import Glibc
#else
import Darwin
#endif

@main
struct AppSweepCommand {
    static func main() async {
        do { try await run(Array(CommandLine.arguments.dropFirst())) }
        catch let error as SystemCLIUsageError { FileHandle.standardError.write(Data(("未完成：" + error.localizedDescription + "\n").utf8)); exit(64) }
        catch { FileHandle.standardError.write(Data(("未完成：" + error.localizedDescription + "\n").utf8)); exit(1) }
    }
    static func emit<T: Encodable>(_ value: T) throws {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.prettyPrinted, .sortedKeys]; encoder.dateEncodingStrategy = .iso8601
        FileHandle.standardOutput.write(try encoder.encode(value)); print("")
    }
    static func option(_ name: String, in args: [String]) -> String? {
        guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }; return args[i + 1]
    }
    static func humanBytes(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    static func run(_ args: [String]) async throws {
        let engine = SweepEngine()
        let command = args.first ?? "help"
        let jsonMode = args.contains("--json")

        switch command {
        #if os(macOS)
        case "_native-preference-export":
            guard args.count == 2 else { throw SweepError.invalid("原生偏好读取只接受一个精确应用域") }
            print(try NativePreferenceExport.encodedDomain(args[1]))
        #endif
        case "--version", "version":
            print("App Sweep 3.6.0")
        case "help", "--help", "-h":
            print("""
            App Sweep 3.6.0 — 原生 macOS 安全清理、空间分析与维护套件（Human GUI + 100% Agent CLI）

            智能体检与垃圾清理（默认 --dry-run 只读预览，支持 --json 结构化输出）：
              smart-care [--dry-run | --yes] [--trash] [--json]          一键全面体检 / 执行推荐清理与维护
              clean [--dry-run | --yes] [--trash] [--json]               智能扫描并释放缓存、日志、开发与 AI 缓存
              purge [--root PATH] [--days 14] [--dry-run | --yes] [--json] 清理闲置项目构建产物
              duplicates [--root PATH] [--min-mb 1] [--yes] [--json]     查找或清理重复文件（保留首份）
              similar-images [--root PATH] [--threshold 0.45] [--yes] [--json] 查找或清理相似图片（保留最佳）
              large-files [--root PATH] [--min-mb 50] [--delete PATH --yes] [--json] 扫描或删除指定大文件
              analyze [PATH] [--top 20] [--json]                         高速空间透镜分析（默认主目录）

            应用管理与完整卸载：
              apps [--all] [--json]                                      列出已安装应用（含版本、副本、运行与系统组件状态）
              stop-app --app PATH [--remove-helpers] [--yes] [--json]    检查或关停应用进程及 /Library 系统组件
              uninstall-app --app PATH [--keep-user-data] [--stop-processes] [--remove-helpers] [--yes] [--json]
                                                                         一键彻底卸载并同步清理独占残留（移入恢复区可撤销）
              slim --app PATH [--kind languages|architectures] [--keep zh-Hans,en] [--yes] [--json]
                                                                         应用多语言/多架构精简瘦身（可撤销）
              leftovers [--dry-run | --yes] [--trash] [--json]           自动扫描或清理已卸载应用孤儿残留
              reset --app PATH [--yes] [--trash] [--json]                重置应用设置与缓存（保留 .app 本体）

            性能维护、扩展、隐私与恢复：
              status [--json]                                            实时硬件状态（磁盘/内存/CPU/高负载进程）
              optimize [--list | --all | --dns --quicklook --ls --fonts --snapshots] [--json]
                                                                         执行 macOS 系统维护任务
              launch-agents [--enable LABEL | --disable LABEL | --remove LABEL --yes] [--json]
                                                                         检查、启停或移除用户后台启动项
              extensions [--remove PATH --yes] [--json]                  列出或移除用户级浏览器/系统扩展
              privacy [--yes] [--browser] [--recent] [--json]            隐私与安全自检 / 清理浏览器与最近记录
              recovery | restore --batch UUID | purge-batch --batch UUID | recovery-purge-all --yes [--json]
                                                                         恢复区批次查询、撤销与清空
              ignore-list | ignore-add [--path PATH | --category CATEGORY] | ignore-remove [--path PATH | --category CATEGORY]
                                                                         管理保留列表（支持路径或类别）

            精细审计与兼容命令：
              scan --app PATH | scan-junk | scan-known --bundle-id ID | apply --app PATH | system-status
            """)
        case let name where name.hasPrefix("system-"):
            try await runSystem(args)

        // MARK: - v3.x CLI commands

        case "clean":
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let disposition: CleanupDisposition = args.contains("--trash") ? .moveToTrash : .directDelete
            let report = try await engine.scanJunk()
            let recIDs = report.recommendedSelectionIDs()
            let items = report.candidates.filter { recIDs.contains($0.id) && $0.isTierADirectEligible }
            let totalBytes = items.reduce(Int64(0)) { $0 + max(0, $1.bytes) }
            if dryRun {
                if jsonMode { try emit(items); return }
                print("App Sweep 清理预览（--dry-run，未删除任何文件）")
                if items.isEmpty {
                    print("未发现推荐可清理垃圾，无需操作。")
                    return
                }
                print("共发现 \(items.count) 项推荐可清理垃圾，总计 \(humanBytes(totalBytes))：\n")
                for item in items.sorted(by: { $0.bytes > $1.bytes }).prefix(30) {
                    let label = item.displayName ?? URL(fileURLWithPath: item.path).lastPathComponent
                    print("  \(humanBytes(item.bytes).padding(toLength: 10, withPad: " ", startingAt: 0))  [\(item.category.title)] \(label)")
                    print("              \(item.path)")
                }
                if items.count > 30 { print("  … 其余 \(items.count - 30) 项省略") }
                print("\n提示：追加 --yes 立即\(disposition == .moveToTrash ? "移至废纸篓" : "直接删除释放空间")。")
                return
            }
            guard !items.isEmpty else { print("未发现需要清理的推荐项目。"); return }
            let plan = try await engine.makePlan(reportID: report.id, selected: Set(items.map(\.id)), includeUserData: false)
            let result = try await engine.executeDirect(planID: plan.id, disposition: disposition)
            if jsonMode { try emit(result); return }
            print("✓ 清理完成：已清理 \(result.removedItems.count) 项，释放 \(humanBytes(result.freedBytes))")
            if !result.failedItems.isEmpty {
                print("⚠ 已跳过 \(result.failedItems.count) 项（可能被进程占用或状态已改变）")
            }

        case "purge":
            // Preserve legacy `purge --batch UUID` compatibility!
            if option("--batch", in: args) != nil {
                guard let raw = option("--batch", in: args), let id = UUID(uuidString: raw) else { throw SweepError.invalid("缺少有效 --batch UUID") }
                print("永久清空后不能撤销。输入“永久清空 \(id.uuidString)”确认：")
                try await emit(engine.purge(batchID: id, confirmation: readLine() ?? ""))
                return
            }
            let scanner = ClutterScanner()
            let customRoot = option("--root", in: args)
            let days = Int(option("--days", in: args) ?? "14") ?? 14
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let disposition: CleanupDisposition = args.contains("--trash") ? .moveToTrash : .directDelete
            let allArtifacts = try await scanner.scanProjectArtifacts(roots: customRoot.map { [$0] })
            let targets = allArtifacts.filter { $0.inactiveDays >= days }
            let total = targets.reduce(Int64(0)) { $0 + $1.bytes }
            if dryRun {
                if jsonMode { try emit(targets); return }
                print("App Sweep 项目产物预览（闲置 >= \(days) 天，未删除任何文件）")
                if targets.isEmpty {
                    print("未发现满足条件的项目构建产物，无需操作。")
                    return
                }
                print("共发现 \(targets.count) 个可重建产物目录，总计 \(humanBytes(total))：\n")
                for item in targets.prefix(30) {
                    print("  \(humanBytes(item.bytes).padding(toLength: 10, withPad: " ", startingAt: 0))  \(item.projectName)/\(item.artifactName)  (\(item.kind) · 闲置 \(item.inactiveDays) 天)")
                    print("              \(item.artifactPath)")
                }
                print("\n提示：追加 --yes 立即清理释放空间。")
                return
            }
            guard !targets.isEmpty else { print("未发现满足条件的项目构建产物。"); return }
            let result = try await scanner.clean(paths: targets.map(\.artifactPath), disposition: disposition)
            if jsonMode { try emit(result); return }
            print("✓ 项目产物清理完成：删除 \(result.removedItems.count) 个目录，释放 \(humanBytes(result.freedBytes))")

        case "purge-batch":
            guard let raw = option("--batch", in: args), let id = UUID(uuidString: raw) else { throw SweepError.invalid("缺少有效 --batch UUID") }
            print("永久清空后不能撤销。输入“永久清空 \(id.uuidString)”确认：")
            try await emit(engine.purge(batchID: id, confirmation: readLine() ?? ""))

        case "analyze":
            let positional = args.dropFirst().first { !$0.hasPrefix("--") }
            let target = option("--path", in: args) ?? positional ?? NSHomeDirectory()
            let topN = Int(option("--top", in: args) ?? "20") ?? 20
            let scanner = DiskTreeScanner()
            let node = try await scanner.scan(root: target, maxDepth: 3, maxChildrenPerNode: max(topN, 40))
            if jsonMode { try emit(node); return }
            print("空间透镜分析：\(node.path)")
            print("总占用：\(humanBytes(node.bytes)) · 共 \(node.fileCount) 个文件\n")
            let total = max(Int64(1), node.bytes)
            for child in node.children.prefix(topN) {
                let pct = Double(child.bytes) / Double(total) * 100.0
                let barLen = max(1, Int(pct / 5.0))
                let bar = String(repeating: "█", count: min(20, barLen)).padding(toLength: 20, withPad: "░", startingAt: 0)
                let icon = child.isDirectory ? "📁" : "📄"
                print(String(format: "  %@ %5.1f%%  %@  %@ %@", bar, pct, humanBytes(child.bytes).padding(toLength: 10, withPad: " ", startingAt: 0), icon, child.name))
            }

        case "optimize":
            let maint = MaintenanceEngine()
            if args.contains("--list") || args.count == 1 {
                print("可用维护任务：")
                for task in MaintenanceTaskID.allCases {
                    print("  • \(task.rawValue.padding(toLength: 26, withPad: " ", startingAt: 0)) \(task.title)")
                }
                print("\n运行示例：app-sweep optimize --all  或  app-sweep optimize --dns --quicklook --ls")
                return
            }
            var chosen: [MaintenanceTaskID] = []
            if args.contains("--all") {
                chosen = MaintenanceTaskID.allCases.filter(\.recommendedByDefault)
            } else {
                if args.contains("--dns") { chosen.append(.flushDNS) }
                if args.contains("--quicklook") { chosen.append(.resetQuickLook) }
                if args.contains("--ls") { chosen.append(.rebuildLaunchServices) }
                if args.contains("--fonts") { chosen.append(.clearFontCache) }
                if args.contains("--snapshots") { chosen.append(.thinTimeMachineSnapshots) }
                if args.contains("--spotlight") { chosen.append(.verifySpotlightStatus) }
            }
            guard !chosen.isEmpty else { throw SweepError.invalid("请指定 --all 或具体维护标志（--dns/--quicklook/--ls/--fonts/--snapshots）") }
            let results = await maint.run(tasks: chosen)
            if jsonMode { try emit(results); return }
            for r in results {
                print("  \(r.succeeded ? "✓" : "✗") \(r.id.title)：\(r.summary)")
            }

        case "status":
            let monitor = SystemTelemetryMonitor()
            _ = await monitor.sample(includeTopProcesses: false)
            try? await Task.sleep(nanoseconds: 300_000_000)
            let snap = await monitor.sample(includeTopProcesses: true)
            if jsonMode { try emit(snap); return }
            print("App Sweep 实时系统状态")
            print("  储存空间：可用 \(humanBytes(snap.diskAvailableBytes)) / 共 \(humanBytes(snap.diskTotalBytes))（废纸篓 \(humanBytes(snap.trashBytes))）")
            print(String(format: "  内存占用：%@ / %@ (%.0f%%)", humanBytes(Int64(snap.memoryUsedBytes)), humanBytes(Int64(snap.memoryTotalBytes)), snap.memoryUsedRatio * 100))
            print(String(format: "  CPU 负载：%.1f%%", snap.cpuUsagePercent))
            if let bat = snap.batteryPercent {
                print("  电池电量：\(bat)%\(snap.batteryCharging ? "（充电中）" : "")")
            }
            if !snap.topProcesses.isEmpty {
                print("\n高负载进程：")
                for p in snap.topProcesses.prefix(5) {
                    print(String(format: "  PID %-6d  CPU %5.1f%%  MEM %4.1f%%  %@", p.pid, p.cpuPercent, p.memoryPercent, p.name))
                }
            }

        case "leftovers":
            let manager = ApplicationManagementService()
            let groups = try await manager.scanOrphanLeftovers()
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let total = groups.reduce(Int64(0)) { $0 + $1.totalBytes }
            if dryRun {
                if jsonMode { try emit(groups); return }
                if groups.isEmpty {
                    print("未发现已卸载应用的孤儿残留，无需清理。")
                    return
                }
                print("已卸载应用孤儿残留预览（共 \(groups.count) 组 · \(humanBytes(total))）：\n")
                for g in groups.prefix(30) {
                    print("  \(humanBytes(g.totalBytes).padding(toLength: 10, withPad: " ", startingAt: 0))  \(g.displayName) (\(g.bundleIdentifier)) · \(g.items.count) 处")
                    for item in g.items where item.requiresAdmin {
                        let cmd = item.suggestedCommand.map { " → \($0)" } ?? ""
                        print("              [需管理员] \(item.locationTitle)：\(item.path)\(cmd)")
                    }
                }
                print("\n提示：追加 --yes 清理全部用户可写孤儿残留。")
                return
            }
            let allItems = groups.flatMap(\.items)
            let removablePaths = allItems.filter { !$0.requiresAdmin }.map(\.path)
            let adminItems = allItems.filter(\.requiresAdmin)
            let res = try await manager.removeLeftoverPaths(removablePaths, disposition: args.contains("--trash") ? .moveToTrash : .directDelete)
            if jsonMode { try emit(res); return }
            print("✓ 孤儿残留已清理 \(res.removedItems.count) 项，释放 \(humanBytes(res.freedBytes))")
            for item in adminItems {
                let cmd = item.suggestedCommand.map { " → \($0)" } ?? ""
                print("  ℹ [需管理员] \(item.locationTitle)：\(item.path)\(cmd)")
            }

        case "reset":
            guard let path = option("--app", in: args) else { throw SweepError.invalid("缺少 --app PATH") }
            guard args.contains("--yes") else {
                print("预览：将重置 \(path) 的偏好设置、缓存和支持文件，保留 .app 本体。追加 --yes 确认执行。")
                return
            }
            let manager = ApplicationManagementService()
            let res = try await manager.resetApplication(at: path, disposition: args.contains("--trash") ? .moveToTrash : .directDelete)
            print("✓ 已重置 \(res.applicationName)：清理 \(res.clearedCount) 项，释放 \(humanBytes(res.freedBytes))")

        case "privacy":
            let privacy = PrivacyAuditEngine()
            let report = await privacy.scanAll()
            if args.contains("--yes") {
                let doBrowser = args.contains("--browser") || !args.contains("--recent")
                let doRecent = args.contains("--recent") || !args.contains("--browser")
                var removedBrowser = 0
                var freedBrowser: Int64 = 0
                var issue: String?
                if doBrowser {
                    let safeItems = report.browserItems.filter { !$0.browserIsRunning }
                    if !safeItems.isEmpty {
                        let res = try await privacy.cleanBrowserItems(safeItems)
                        removedBrowser = res.removedItems.count
                        freedBrowser = res.freedBytes
                        issue = res.issue
                    }
                }
                let clearedRecent = doRecent ? (try await privacy.clearRecentDocumentLists()) : 0
                let out = CLIPrivacyCleanResult(
                    removedBrowserItems: removedBrowser,
                    freedBrowserBytes: freedBrowser,
                    clearedRecentLists: clearedRecent,
                    issue: issue
                )
                if jsonMode { try emit(out); return }
                print("✓ 隐私清理完成：清理浏览器记录 \(removedBrowser) 项（\(humanBytes(freedBrowser))），清除系统最近列表 \(clearedRecent) 项")
                return
            }
            if jsonMode { try emit(report); return }
            print("App Sweep 隐私与安全自检")
            print("  浏览器隐私记录：\(report.browserItems.count) 项（\(humanBytes(report.totalBrowserBytes))）")
            print("  系统最近使用记录：\(report.recentListPaths.count) 项（\(humanBytes(report.recentListBytes))）")
            print("  签名与启动项审计：\(report.securityFindings.count) 条提示（其中 \(report.warningCount) 条需关注）")
            for f in report.securityFindings.prefix(15) {
                print("    [\(f.severity.rawValue)] \(f.title) — \(f.detail)")
            }
            if !report.browserItems.isEmpty || !report.recentListPaths.isEmpty {
                print("\n提示：追加 --yes [--browser] [--recent] 清理未运行浏览器的隐私记录与最近列表。")
            }

        case "extensions":
            let manager = ExtensionsManager()
            let items = await manager.listAll()
            if let removePath = option("--remove", in: args) {
                guard args.contains("--yes") else { throw SweepError.invalid("移除扩展必须同时追加 --yes") }
                guard let target = items.first(where: { $0.path == removePath }) else { throw SweepError.invalid("未找到指定路径的扩展：\(removePath)") }
                try await manager.removeExtension(target)
                if jsonMode { try emit(["removed": target.path, "name": target.name]); return }
                print("✓ 已将用户扩展移至废纸篓：\(target.name) (\(target.path))")
                return
            }
            if jsonMode { try emit(items); return }
            print("App Sweep 系统与浏览器扩展清单（共 \(items.count) 项）：\n")
            for ext in items.prefix(50) {
                let tag = ext.canRemove ? "用户可控" : "系统只读"
                let sz = ext.bytes > 0 ? " · \(humanBytes(ext.bytes))" : ""
                print("  [\(ext.kind.rawValue)] \(ext.name) (v\(ext.version) · \(ext.hostName) · \(tag)\(sz))")
            }
            if items.count > 50 { print("  … 其余 \(items.count - 50) 项省略（使用 --json 查看全部）") }

        // MARK: - Legacy / Audit commands (preserved for full compatibility)

        case "ignore-list":
            guard args.count == 1 else { throw SweepError.invalid("忽略设置用法：ignore-list") }
            try await emit(engine.cleanupIgnores())
        case "ignore-add", "ignore-remove":
            guard args.count == 3, ["--path","--category"].contains(args[1]) else { throw SweepError.invalid("忽略设置用法：\(command) --path PATH 或 --category CATEGORY") }
            let category = args[1] == "--category" ? CandidateCategory(rawValue:args[2]) : nil
            if args[1] == "--category" {
                guard let category, CleanupIgnoreList.supportedCategories.contains(category) else { throw SweepError.invalid("忽略分类必须为 cache、log、development、userData 或 deviceBackup") }
            }
            let current = try await engine.cleanupIgnores()
            if let category { try await emit(engine.setCleanupCategoryIgnored(category,ignored:command == "ignore-add",expectedRevision:current.revision)) }
            else if command == "ignore-add" { try await emit(engine.addCleanupIgnore(path:args[2],expectedRevision:current.revision)) }
            else { try await emit(engine.removeCleanupIgnore(path:args[2],expectedRevision:current.revision)) }
        case "scan-junk": try await emit(engine.scanJunk())
        case "scan", "uninstall", "backup", "audit-full":
            let positional = args.count > 1 && !args[1].hasPrefix("--") ? args[1] : nil
            guard let path = option("--app", in: args) ?? positional else { throw SweepError.invalid("缺少 --app") }
            if command != "scan" { FileHandle.standardError.write(Data("旧入口仅提供范围受限的只读预览，执行参数和输出路径参数不会执行。\n".utf8)) }
            try await emit(engine.scanApplication(path))
        case "scan-known", "uninstall-known", "audit-full-known":
            let positional = args.count > 1 && !args[1].hasPrefix("--") ? args[1] : nil
            guard let identifier = option("--bundle-id", in: args) ?? positional else { throw SweepError.invalid("缺少 --bundle-id") }
            try await emit(engine.scanKnown(bundleIdentifier: identifier, displayName: option("--name", in: args) ?? identifier))
        case "apply":
            guard let path = option("--app", in: args) else { throw SweepError.invalid("缺少 --app") }
            let report = try await engine.scanApplication(path)
            let includeData = args.contains("--include-user-data")
            let ids = Set(report.selectableCandidates(includeUserData:includeData).filter(\.executionAllowed).map(\.id))
            let plan = try await engine.makePlan(reportID: report.id, selected: ids, includeUserData: includeData)
            try emit(plan)
            if let limitation = report.platformLimitation { throw SweepError.denied(limitation) }
            let confirmation=plan.preferenceCount > 0 ? "确认处理" : "移入恢复区"
            print(plan.preferenceCount > 0 ? "文件将移入恢复区；选中的设置域会独立备份后通过 macOS 清除，可在恢复区撤销。输入“确认处理”继续：" : "这些文件将移入专用恢复区，尚未释放空间。输入“移入恢复区”继续：")
            guard readLine() == confirmation else { throw SweepError.denied("已取消") }
            try await emit(engine.execute(planID: plan.id))
        case "recovery": try await emit(engine.recoveryBatches())
        case "restore":
            guard let raw = option("--batch", in: args), let id = UUID(uuidString: raw) else { throw SweepError.denied("旧报告恢复已停用；只能恢复已登记的 --batch UUID") }
            try await emit(engine.restore(batchID: id))
        case "preview-report":
            guard let path = option("--report", in: args) else { throw SweepError.invalid("缺少 --report") }
            let data = try SweepEngine.previewLegacyReport(path)
            FileHandle.standardOutput.write(data); print("\n只读预览：报告中的路径和自由文本不具有执行权限。")
        case "trash-path": throw SweepError.denied("trash-path 已停用，不能直接提交路径删除")
        default:
            if try await runAgentCommand(command, args: args, engine: engine, jsonMode: jsonMode) { return }
            throw SweepError.invalid("未知命令；使用 --help 查看安全接口")
        }
    }
}
