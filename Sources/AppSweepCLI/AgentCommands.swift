import Foundation
import AppSweepCore

// MARK: - Structured JSON payloads for Agent / CLI automation

struct CLISmartCareSummary: Codable {
    let scannedAt: Date
    let recommendedCleanupCount: Int
    let recommendedCleanupBytes: Int64
    let projectArtifactCount: Int
    let projectArtifactBytes: Int64
    let orphanLeftoverGroupCount: Int
    let orphanLeftoverBytes: Int64
    let staleBackgroundItemCount: Int
    let recommendedMaintenanceTasks: [String]
    let privacyBrowserBytes: Int64
    let privacyWarningCount: Int
    let localSnapshotCount: Int
    let totalReclaimableBytes: Int64
    let issues: [String]
}

struct CLISmartCareExecution: Codable {
    let cleanedItemsCount: Int
    let freedBytes: Int64
    let maintenanceSucceeded: Int
    let maintenanceFailed: Int
    let issues: [String]
}

struct CLIAppEntry: Codable {
    let name: String
    let path: String
    let bundleIdentifier: String
    let version: String?
    let buildVersion: String?
    let bytes: Int64
    let installSource: String
    let isInStandardApplicationsFolder: Bool
    let compactLocationLabel: String
    let visibleByDefault: Bool
    let requiresPrerequisiteReview: Bool
    let protectedReason: String?
    let runningProcessCount: Int
    let installedSystemHelperCount: Int
}

struct CLIAppBlockersReport: Codable {
    let applicationPath: String
    let bundleIdentifier: String
    let runningProcesses: [CLIRunningProcess]
    let installedSystemHelpers: [CLIInstalledHelper]
}

struct CLIRunningProcess: Codable {
    let pid: Int32
    let name: String
    let executablePath: String
    let isEmbeddedComponent: Bool
}

struct CLIInstalledHelper: Codable {
    let label: String
    let existingPaths: [String]
}

struct CLIStopAppResult: Codable {
    let applicationPath: String
    let bundleIdentifier: String
    let terminatedProcessCount: Int
    let stoppedLaunchdLabels: [String]
    let remainingProcessCount: Int
    let removedSystemHelperLabels: [String]
    let remainingSystemHelperLabels: [String]
    let cancelledByUser: Bool
}

struct CLIUninstallAdvisory: Codable {
    let kind: String
    let title: String
    let path: String
    let detail: String
    let suggestedCommand: String?
}

struct CLIUninstallResult: Codable {
    let applicationPath: String
    let bundleIdentifier: String
    let status: String
    let recoveryBatchID: UUID?
    let isolatedBytes: Int64
    let isolatedItemCount: Int
    let sweptLeftoverCount: Int
    let sweptLeftoverBytes: Int64
    let issue: String?
    let advisories: [CLIUninstallAdvisory]?
}

struct CLIPrivacyCleanResult: Codable {
    let removedBrowserItems: Int
    let freedBrowserBytes: Int64
    let clearedRecentLists: Int
    let issue: String?
}

struct CLISlimReviewSummary: Codable {
    let applicationPath: String
    let kind: String
    let estimatedReductionBytes: Int64
    let availableLanguages: [String]
    let executionAvailable: Bool
    let retainedReasons: [String]
    let reviewID: UUID
}

struct CLIRecoveryPurgeAllResult: Codable {
    let purgedBatchCount: Int
    let failedBatchCount: Int
    let freedBytes: Int64
}

extension AppSweepCommand {
    static func runAgentCommand(_ command: String, args: [String], engine: SweepEngine, jsonMode: Bool) async throws -> Bool {
        switch command {
        case "smart-care":
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let disposition: CleanupDisposition = args.contains("--trash") ? .moveToTrash : .directDelete
            let coordinator = SmartCareCoordinator()
            let report = await coordinator.scan()
            if dryRun {
                let artifactBytes = report.projectArtifacts.reduce(Int64(0)) { $0 + $1.bytes }
                let leftoverBytes = report.orphanLeftovers.reduce(Int64(0)) { $0 + $1.totalBytes }
                let summary = CLISmartCareSummary(
                    scannedAt: report.scannedAt,
                    recommendedCleanupCount: report.recommendedCleanupIDs.count,
                    recommendedCleanupBytes: report.recommendedCleanupBytes,
                    projectArtifactCount: report.projectArtifacts.count,
                    projectArtifactBytes: artifactBytes,
                    orphanLeftoverGroupCount: report.orphanLeftovers.count,
                    orphanLeftoverBytes: leftoverBytes,
                    staleBackgroundItemCount: report.staleBackgroundItems.count,
                    recommendedMaintenanceTasks: report.recommendedMaintenance.map(\.rawValue),
                    privacyBrowserBytes: report.privacyReport.totalBrowserBytes,
                    privacyWarningCount: report.privacyReport.warningCount,
                    localSnapshotCount: report.localSnapshots.count,
                    totalReclaimableBytes: report.totalReclaimableBytes,
                    issues: report.issues
                )
                if jsonMode { try emit(summary); return true }
                print("App Sweep 智能体检预览（--dry-run，未修改任何文件）")
                print("  系统与开发垃圾：\(summary.recommendedCleanupCount) 项（\(humanBytes(summary.recommendedCleanupBytes))）")
                print("  闲置项目产物：\(summary.projectArtifactCount) 个目录（\(humanBytes(summary.projectArtifactBytes))）")
                print("  孤儿应用残留：\(summary.orphanLeftoverGroupCount) 组（\(humanBytes(summary.orphanLeftoverBytes))）")
                print("  失效后台项：\(summary.staleBackgroundItemCount) 项 · 隐私安全提示：\(summary.privacyWarningCount) 条")
                print("  可释放总计：\(humanBytes(summary.totalReclaimableBytes))")
                if summary.totalReclaimableBytes > 0 || !summary.recommendedMaintenanceTasks.isEmpty {
                    print("\n提示：追加 --yes 一键执行推荐优化与清理。")
                }
                return true
            }
            let exec = await coordinator.runRecommended(from: report, disposition: disposition)
            let out = CLISmartCareExecution(
                cleanedItemsCount: exec.cleanedItemsCount,
                freedBytes: exec.freedBytes,
                maintenanceSucceeded: exec.maintenanceResults.filter(\.succeeded).count,
                maintenanceFailed: exec.maintenanceResults.filter { !$0.succeeded }.count,
                issues: exec.issues
            )
            if jsonMode { try emit(out); return true }
            print("✓ 智能体检一键清理完成：清理 \(out.cleanedItemsCount) 项，释放 \(humanBytes(out.freedBytes))（维护任务成功 \(out.maintenanceSucceeded) 项）")
            return true

        case "apps":
            let showAll = args.contains("--all")
            let catalog = try await engine.applicationCatalog()
            let visible = showAll ? catalog.applications : catalog.applications.filter(\.isVisibleByDefaultInCatalog)
            let manager = ApplicationManagementService()
            let enriched = await manager.enrichApplications(visible)
            let enrichedMap = Dictionary(uniqueKeysWithValues: enriched.map { ($0.path, $0) })
            let entries: [CLIAppEntry] = visible.map { app in
                let info = enrichedMap[app.path]
                let procs = ActivityInspector.runningProcesses(bundleID: app.bundleIdentifier, applicationPath: app.path)
                let helpers = InstalledPrivilegedHelperInspector.installedHelpers(for: app.path)
                return CLIAppEntry(
                    name: app.name,
                    path: app.path,
                    bundleIdentifier: app.bundleIdentifier,
                    version: info?.version,
                    buildVersion: info?.buildVersion,
                    bytes: info?.bytes ?? 0,
                    installSource: info?.installSource.rawValue ?? "独立安装",
                    isInStandardApplicationsFolder: app.isInStandardApplicationsFolder,
                    compactLocationLabel: app.compactLocationLabel,
                    visibleByDefault: app.isVisibleByDefaultInCatalog,
                    requiresPrerequisiteReview: app.requiresPrerequisiteReview,
                    protectedReason: app.protectedReason,
                    runningProcessCount: procs.count,
                    installedSystemHelperCount: helpers.count
                )
            }
            if jsonMode { try emit(entries); return true }
            print("App Sweep 已安装应用清单（共 \(entries.count) 个）：\n")
            for e in entries {
                let ver = e.version.map { " v\($0)" } ?? ""
                let flags = [
                    e.runningProcessCount > 0 ? "运行中(\(e.runningProcessCount))" : nil,
                    e.installedSystemHelperCount > 0 ? "系统组件(\(e.installedSystemHelperCount))" : nil,
                    !e.isInStandardApplicationsFolder ? "副本:\(e.compactLocationLabel)" : nil
                ].compactMap { $0 }.joined(separator: " · ")
                let flagText = flags.isEmpty ? "" : "  [\(flags)]"
                print("  \(humanBytes(e.bytes).padding(toLength: 10, withPad: " ", startingAt: 0))  \(e.name)\(ver) (\(e.bundleIdentifier))\(flagText)")
                print("              \(e.path)")
            }
            return true

        case "stop-app":
            guard let path = option("--app", in: args) else { throw SweepError.invalid("缺少 --app PATH") }
            let catalog = try await engine.applicationCatalog()
            let appID = catalog.applications.first(where: { $0.path == path })?.bundleIdentifier
                ?? (NSDictionary(contentsOfFile: path + "/Contents/Info.plist")?["CFBundleIdentifier"] as? String)
                ?? ""
            guard !appID.isEmpty else { throw SweepError.invalid("无法读取应用 Bundle Identifier：\(path)") }
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let procs = ActivityInspector.runningProcesses(bundleID: appID, applicationPath: path)
            let helpers = InstalledPrivilegedHelperInspector.installedHelpers(for: path)
            if dryRun {
                let report = CLIAppBlockersReport(
                    applicationPath: path,
                    bundleIdentifier: appID,
                    runningProcesses: procs.map { .init(pid: $0.pid, name: $0.name, executablePath: $0.executablePath, isEmbeddedComponent: $0.isEmbeddedComponent) },
                    installedSystemHelpers: helpers.map { .init(label: $0.label, existingPaths: $0.existingPaths) }
                )
                if jsonMode { try emit(report); return true }
                print("应用占用检查：\(path) (\(appID))")
                print("  运行中进程：\(procs.count) 个" + (procs.isEmpty ? "" : "（" + procs.map { "\($0.name) (PID \($0.pid))" }.joined(separator: "、") + "）"))
                print("  /Library 系统组件：\(helpers.count) 个" + (helpers.isEmpty ? "" : "（" + helpers.map(\.label).joined(separator: "、") + "）"))
                if !procs.isEmpty || !helpers.isEmpty {
                    print("\n提示：追加 --yes 关停进程；如需移除系统组件请同时追加 --remove-helpers。")
                }
                return true
            }
            let procRes = try await ActivityInspector.terminateProcesses(for: appID, applicationPath: path, force: true)
            var removedHelpers: [String] = []
            var remainingHelpers = helpers.map(\.label)
            var cancelled = false
            if args.contains("--remove-helpers"), !helpers.isEmpty {
                let helperRes = try await InstalledPrivilegedHelperInspector.removeHelpers(for: path, helpers: helpers)
                removedHelpers = helperRes.removedLabels
                remainingHelpers = helperRes.remainingHelpers.map(\.label)
                cancelled = helperRes.cancelledByUser
            }
            let out = CLIStopAppResult(
                applicationPath: path,
                bundleIdentifier: appID,
                terminatedProcessCount: procRes.terminatedCount,
                stoppedLaunchdLabels: procRes.stoppedLaunchdLabels,
                remainingProcessCount: procRes.remainingProcesses.count,
                removedSystemHelperLabels: removedHelpers,
                remainingSystemHelperLabels: remainingHelpers,
                cancelledByUser: cancelled
            )
            if jsonMode { try emit(out); return true }
            print("✓ 已关停 \(out.terminatedProcessCount) 个进程，移除 \(out.removedSystemHelperLabels.count) 个系统组件（剩余进程 \(out.remainingProcessCount)，剩余系统组件 \(out.remainingSystemHelperLabels.count)）")
            return true

        case "uninstall-app":
            guard let path = option("--app", in: args) else { throw SweepError.invalid("缺少 --app PATH") }
            let includeData = !args.contains("--keep-user-data")
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let appID = (NSDictionary(contentsOfFile: path + "/Contents/Info.plist")?["CFBundleIdentifier"] as? String) ?? ""
            let userHome = FileManager.default.homeDirectoryForCurrentUser.path
            let crashPaths = ApplicationManagementService.crashReporterPlistPaths(forApplicationAt: path, home: userHome)
            let preCapturedSymlinks = CLISymlinkInspector.symlinks(forApplicationAt: path, home: userHome)
            let preCapturedReceipts = InstallerReceiptInspector.receipts(forApplicationAt: path, cliSymlinks: preCapturedSymlinks)
            if !dryRun {
                if args.contains("--stop-processes"), !appID.isEmpty {
                    _ = try await ActivityInspector.terminateProcesses(for: appID, applicationPath: path, force: true)
                }
                if args.contains("--remove-helpers") {
                    let helpers = InstalledPrivilegedHelperInspector.installedHelpers(for: path)
                    if !helpers.isEmpty {
                        let helperRes = try await InstalledPrivilegedHelperInspector.removeHelpers(for: path, helpers: helpers)
                        if helperRes.cancelledByUser { throw SweepError.denied("已取消管理员授权，卸载终止") }
                    }
                }
            }
            let report = try await engine.scanApplication(path)
            let selectable = report.selectableCandidates(includeUserData: includeData).filter(\.executionAllowed)
            if dryRun {
                if jsonMode { try emit(report); return true }
                let total = selectable.reduce(Int64(0)) { $0 + $1.bytes }
                let procs = ActivityInspector.runningProcesses(bundleID: appID, applicationPath: path)
                let helpers = InstalledPrivilegedHelperInspector.installedHelpers(for: path)
                print("应用卸载预览（--dry-run）：\(path)")
                print("  可卸载项：\(selectable.count) 项（\(humanBytes(total))），保留项：\(report.candidates.count - selectable.count) 项")
                if !appID.isEmpty {
                    let mgmt = ApplicationManagementService()
                    let previewExtras = (try? await mgmt.previewLeftoversAfterUninstall(
                        bundleIdentifier: appID,
                        applicationPath: path,
                        includeUserData: includeData,
                        excludingPaths: Set(selectable.map(\.path))
                    )) ?? []
                    if !previewExtras.isEmpty {
                        let extraBytes = previewExtras.reduce(Int64(0)) { $0 + $1.bytes }
                        print("  卸载后同步清理独占残留：\(previewExtras.count) 项（\(humanBytes(extraBytes))）")
                    }
                }
                if !procs.isEmpty { print("  ⚠ 运行中进程：\(procs.count) 个（执行时可追加 --stop-processes）") }
                if !helpers.isEmpty { print("  ⚠ 系统组件：\(helpers.map(\.label).joined(separator: "、"))（执行时可追加 --remove-helpers）") }
                for ref in report.candidates where ref.rule == "uninstall-related-reference-v1" && ref.category == .protected {
                    if let reason = ref.retentionReason {
                        print("  ℹ \(ref.displayName ?? ref.path)：\(reason)")
                    }
                }
                print("\n提示：默认彻底卸载（含用户数据与独占残留）；追加 --yes [--keep-user-data] [--stop-processes] [--remove-helpers] 执行卸载。")
                return true
            }
            guard !selectable.isEmpty else {
                let firstReason = report.candidates.first(where: { $0.category == .application })?.retentionReason ?? "没有可卸载项"
                let procHint = (!appID.isEmpty && !ActivityInspector.runningProcesses(bundleID: appID, applicationPath: path).isEmpty)
                    ? "（可追加 --stop-processes 自动关停后卸载）"
                    : ""
                throw SweepError.denied("当前无法卸载：\(firstReason)\(procHint)")
            }
            let plan = try await engine.makePlan(reportID: report.id, selected: Set(selectable.map(\.id)), includeUserData: includeData)
            let exec = try await engine.execute(planID: plan.id)
            var sweptCount = 0
            var sweptBytes: Int64 = 0
            var leftoverIssue: String?
            var advisories: [CLIUninstallAdvisory] = []
            if exec.status == .isolated, !appID.isEmpty {
                let mgmt = ApplicationManagementService()
                let disp: CleanupDisposition = args.contains("--direct") ? .directDelete : .moveToTrash
                do {
                    let extra = try await mgmt.removeLeftoversForUninstalledApp(
                        bundleIdentifier: appID,
                        applicationPath: path,
                        includeUserData: includeData,
                        crashReporterPaths: crashPaths,
                        disposition: disp
                    )
                    sweptCount = extra.removedItems.count
                    sweptBytes = extra.freedBytes
                    leftoverIssue = extra.issue
                } catch {
                    leftoverIssue = "部分独占残留未能同步清理：" + error.localizedDescription
                }
                var remainingRootLinks = preCapturedSymlinks.filter { !$0.isUserWritable }
                var remainingReceipts = preCapturedReceipts
                if args.contains("--remove-helpers"), (!remainingRootLinks.isEmpty || remainingReceipts.contains(where: \.isExclusiveToApplication)) {
                    do {
                        let privRes = try await InstalledPrivilegedHelperInspector.removePrivilegedRemnants(
                            symlinks: remainingRootLinks,
                            receipts: remainingReceipts.filter(\.isExclusiveToApplication)
                        )
                        if !privRes.cancelledByUser {
                            let removedSet = Set(privRes.removedSymlinkPaths)
                            let forgottenSet = Set(privRes.forgottenReceiptIDs)
                            remainingRootLinks.removeAll { removedSet.contains($0.path) }
                            remainingReceipts.removeAll { forgottenSet.contains($0.packageIdentifier) }
                            sweptCount += removedSet.count + forgottenSet.count
                        } else {
                            advisories.append(.init(
                                kind: "admin-cancelled",
                                title: "管理员权限清理已取消",
                                path: path,
                                detail: "已取消管理员授权，系统级软链接或安装包收据仍保留，可按下方建议命令手动清理。",
                                suggestedCommand: nil
                            ))
                        }
                    } catch {
                        leftoverIssue = [leftoverIssue, "系统级残留未能移除：" + error.localizedDescription].compactMap { $0 }.joined(separator: "；")
                    }
                }
                for link in remainingRootLinks {
                    advisories.append(.init(
                        kind: "cli-symlink",
                        title: "失效 CLI 软链接（需管理员）",
                        path: link.path,
                        detail: "指向已卸载应用 \(link.targetPath)，所在目录需要管理员权限",
                        suggestedCommand: link.suggestedCommand
                    ))
                }
                for receipt in remainingReceipts {
                    let exclusivity = receipt.isExclusiveToApplication ? "仅包含此应用" : "含其他共享组件，建议手动核对"
                    advisories.append(.init(
                        kind: "pkg-receipt",
                        title: "安装包收据 · \(receipt.packageIdentifier)",
                        path: receipt.plistPath,
                        detail: "macOS Installer 收据（\(exclusivity)）",
                        suggestedCommand: receipt.suggestedCommand
                    ))
                }
                for ref in report.candidates where ref.rule == "uninstall-related-reference-v1" && ref.category == .protected {
                    let alreadyAdded = advisories.contains { $0.path == ref.path }
                    if !alreadyAdded, let reason = ref.retentionReason {
                        advisories.append(.init(
                            kind: "related-reference",
                            title: ref.displayName ?? ref.path,
                            path: ref.path,
                            detail: reason,
                            suggestedCommand: nil
                        ))
                    }
                }
            }
            let finalIssue = [exec.issue, leftoverIssue].compactMap { $0 }.joined(separator: "；")
            let out = CLIUninstallResult(
                applicationPath: path,
                bundleIdentifier: appID,
                status: exec.status.rawValue,
                recoveryBatchID: exec.status == .isolated ? exec.id : nil,
                isolatedBytes: exec.isolatedBytes,
                isolatedItemCount: plan.items.count,
                sweptLeftoverCount: sweptCount,
                sweptLeftoverBytes: sweptBytes,
                issue: finalIssue.isEmpty ? nil : finalIssue,
                advisories: advisories.isEmpty ? nil : advisories
            )
            if jsonMode { try emit(out); return true }
            print("✓ 卸载完成（\(out.status)）：已移入恢复区 \(out.isolatedItemCount) 项（\(humanBytes(out.isolatedBytes))），同步清理子组件/独占残留 \(out.sweptLeftoverCount) 项（\(humanBytes(out.sweptLeftoverBytes))）")
            if let issue = out.issue { print("  ⚠ \(issue)") }
            for advisory in advisories {
                let cmd = advisory.suggestedCommand.map { "  → \($0)" } ?? ""
                print("  ℹ \(advisory.title)：\(advisory.detail)\(cmd)")
            }
            if let bid = out.recoveryBatchID { print("  恢复批次 ID：\(bid.uuidString)") }
            return true

        case "slim":
            guard let path = option("--app", in: args) else { throw SweepError.invalid("缺少 --app PATH") }
            let kindRaw = option("--kind", in: args) ?? "languages"
            let kind: ApplicationOptimizationKind = (kindRaw == "architectures" || kindRaw == "arch") ? .architectures : .languages
            let keepLangs = (option("--keep", in: args) ?? "zh-Hans,en").split(separator: ",").map(String.init)
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let coordinator = ApplicationOptimizationCoordinator()
            let review = try await coordinator.review(applicationPath: path, kind: kind, retainingLanguages: keepLangs)
            if dryRun {
                try? await coordinator.close()
                let summary = CLISlimReviewSummary(
                    applicationPath: path,
                    kind: kindRaw,
                    estimatedReductionBytes: review.estimatedReductionBytes,
                    availableLanguages: review.availableLanguages,
                    executionAvailable: review.executionAvailable,
                    retainedReasons: review.retainedReasons,
                    reviewID: review.id
                )
                if jsonMode { try emit(summary); return true }
                print("应用瘦身预览（\(kindRaw)）：\(path)")
                print("  预计释放：\(humanBytes(review.estimatedReductionBytes)) · 可执行：\(review.executionAvailable ? "是" : "否")")
                if !review.retainedReasons.isEmpty { print("  保留原因：\(review.retainedReasons.joined(separator: "；"))") }
                if review.executionAvailable && review.estimatedReductionBytes > 0 { print("\n提示：追加 --yes 执行精简瘦身（自动备份至恢复区，可撤销）。") }
                return true
            }
            let batch = try await coordinator.execute(reviewID: review.id)
            try? await coordinator.close()
            if jsonMode {
                let payload = ["batchID": batch.id.uuidString, "status": batch.status.rawValue, "storedBytes": String(batch.storedBytes ?? 0)]
                try emit(payload); return true
            }
            print("✓ 应用瘦身完成：批次 \(batch.id.uuidString)（状态：\(batch.status.rawValue)）")
            return true

        case "duplicates":
            let scanner = ClutterScanner()
            let customRoot = option("--root", in: args)
            let minMB = Int64(option("--min-mb", in: args) ?? "1") ?? 1
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let disposition: CleanupDisposition = args.contains("--trash") ? .moveToTrash : .directDelete
            let groups = try await scanner.scanDuplicates(roots: customRoot.map { [$0] }, minBytes: max(1, minMB) * 1_048_576)
            if dryRun {
                if jsonMode { try emit(groups); return true }
                let total = groups.reduce(Int64(0)) { $0 + $1.reclaimableBytes }
                if groups.isEmpty { print("未发现重复文件，无需操作。"); return true }
                print("重复文件预览（共 \(groups.count) 组 · 可释放 \(humanBytes(total))）：\n")
                for g in groups.prefix(25) {
                    print("  \(humanBytes(g.reclaimableBytes).padding(toLength: 10, withPad: " ", startingAt: 0))  \(g.items.count) 份副本 · \(g.items.first?.name ?? "")")
                }
                print("\n提示：追加 --yes 仅删除每组冗余副本（自动保留每组首份文件）。")
                return true
            }
            let redundant = groups.flatMap { $0.items.dropFirst().map(\.path) }
            guard !redundant.isEmpty else { print("未发现可删除的冗余副本。"); return true }
            let res = try await scanner.clean(paths: redundant, disposition: disposition)
            if jsonMode { try emit(res); return true }
            print("✓ 已清理 \(res.removedItems.count) 份重复副本，释放 \(humanBytes(res.freedBytes))")
            return true

        case "similar-images":
            let scanner = ClutterScanner()
            let customRoot = option("--root", in: args)
            let threshold = Float(option("--threshold", in: args) ?? "0.45") ?? 0.45
            let dryRun = args.contains("--dry-run") || !args.contains("--yes")
            let disposition: CleanupDisposition = args.contains("--direct") ? .directDelete : .moveToTrash
            let groups = try await scanner.scanSimilarImages(roots: customRoot.map { [$0] }, distanceThreshold: threshold)
            if dryRun {
                if jsonMode { try emit(groups); return true }
                let total = groups.reduce(Int64(0)) { $0 + $1.reclaimableBytes }
                if groups.isEmpty { print("未发现相似图片，无需操作。"); return true }
                print("相似图片预览（共 \(groups.count) 组 · 可释放 \(humanBytes(total))）：\n")
                for g in groups.prefix(25) {
                    let best = g.items.first(where: \.isBestKeep)?.name ?? g.items.first?.name ?? ""
                    print("  \(humanBytes(g.reclaimableBytes).padding(toLength: 10, withPad: " ", startingAt: 0))  \(g.items.count) 张相似 · 建议保留 \(best)")
                }
                print("\n提示：追加 --yes 将非最佳照片移至废纸篓。")
                return true
            }
            let nonBest = groups.flatMap { $0.items.filter { !$0.isBestKeep }.map(\.path) }
            guard !nonBest.isEmpty else { print("未发现可清理的相似照片。"); return true }
            let res = try await scanner.clean(paths: nonBest, disposition: disposition)
            if jsonMode { try emit(res); return true }
            print("✓ 已清理 \(res.removedItems.count) 张相似照片，释放 \(humanBytes(res.freedBytes))")
            return true

        case "large-files":
            let scanner = ClutterScanner()
            let customRoot = option("--root", in: args)
            let minMB = Int64(option("--min-mb", in: args) ?? "50") ?? 50
            let files = try await scanner.scanLargeOldFiles(roots: customRoot.map { [$0] }, minBytes: max(1, minMB) * 1_048_576)
            if let targetPath = option("--delete", in: args) {
                guard args.contains("--yes") else { throw SweepError.invalid("删除大文件必须同时指定 --delete PATH --yes") }
                guard files.contains(where: { $0.path == targetPath }) else { throw SweepError.denied("指定路径不在扫描允许的用户大文件范围内") }
                let disp: CleanupDisposition = args.contains("--direct") ? .directDelete : .moveToTrash
                let res = try await scanner.clean(paths: [targetPath], disposition: disp)
                if jsonMode { try emit(res); return true }
                print("✓ 已清理 \(res.removedItems.count) 个大文件，释放 \(humanBytes(res.freedBytes))")
                return true
            }
            if jsonMode { try emit(files); return true }
            if files.isEmpty { print("未发现 >= \(minMB) MB 的大文件。"); return true }
            print("大文件与旧文件清单（>= \(minMB) MB，共 \(files.count) 个）：\n")
            for f in files.prefix(30) {
                print("  \(humanBytes(f.bytes).padding(toLength: 10, withPad: " ", startingAt: 0))  [\(f.kind.rawValue)] \(f.name)（\(f.daysSinceAccess) 天未访问）")
                print("              \(f.path)")
            }
            return true

        case "launch-agents":
            let maint = MaintenanceEngine()
            let items = await maint.listBackgroundItems()
            if let label = option("--enable", in: args) ?? option("--disable", in: args) {
                let enable = option("--enable", in: args) != nil
                guard let target = items.first(where: { $0.label == label }) else { throw SweepError.invalid("未找到启动项：\(label)") }
                try await maint.toggleUserAgent(target, enable: enable)
                if jsonMode { try emit(["label": label, "enabled": enable ? "true" : "false"]); return true }
                print("✓ 已\(enable ? "启用" : "停用")用户启动项：\(label)")
                return true
            }
            if let label = option("--remove", in: args) {
                guard args.contains("--yes") else { throw SweepError.invalid("移除用户启动项必须追加 --yes") }
                guard let target = items.first(where: { $0.label == label }) else { throw SweepError.invalid("未找到启动项：\(label)") }
                try await maint.removeUserAgent(target, disposition: args.contains("--direct") ? .directDelete : .moveToTrash)
                if jsonMode { try emit(["removed": label]); return true }
                print("✓ 已移除用户启动项：\(label)")
                return true
            }
            if jsonMode { try emit(items); return true }
            print("后台启动项清单（共 \(items.count) 项）：\n")
            for item in items {
                let state = item.isLoaded ? "运行/已加载" : "未加载"
                let stale = item.executableExists ? "" : " · ⚠ 程序缺失"
                print("  [\(item.scope.rawValue)] \(item.label) (\(state)\(stale))")
            }
            return true

        case "recovery-purge-all":
            guard args.contains("--yes") else {
                throw SweepError.invalid("永久清空恢复区不可撤销；请追加 --yes 确认。")
            }
            let batches = try await engine.recoveryBatches()
            var purged = 0
            var failed = 0
            var freed: Int64 = 0
            for b in batches {
                do {
                    _ = try await engine.purge(batchID: b.id, confirmation: "永久清空 \(b.id.uuidString)")
                    purged += 1
                    freed += b.isolatedBytes
                } catch {
                    failed += 1
                }
            }
            let out = CLIRecoveryPurgeAllResult(purgedBatchCount: purged, failedBatchCount: failed, freedBytes: freed)
            if jsonMode { try emit(out); return true }
            print("✓ 已永久清空 \(purged) 个恢复批次（释放 \(humanBytes(freed))，失败 \(failed) 个）")
            return true

        default:
            return false
        }
    }
}
