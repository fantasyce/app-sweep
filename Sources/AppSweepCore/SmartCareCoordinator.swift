import Foundation

public struct SmartCareReport: Sendable {
    public let scannedAt: Date
    public let cleanupOverview: CleanupOverview?
    public let recommendedCleanupIDs: Set<UUID>
    public let recommendedCleanupBytes: Int64
    public let projectArtifacts: [ProjectArtifactItem]
    public let orphanLeftovers: [OrphanLeftoverGroup]
    public let staleBackgroundItems: [BackgroundItem]
    public let recommendedMaintenance: [MaintenanceTaskID]
    public let privacyReport: PrivacyAuditReport
    public let localSnapshots: LocalSnapshotInfo
    public let issues: [String]

    public var totalReclaimableBytes: Int64 {
        recommendedCleanupBytes +
        projectArtifacts.filter(\.recommendedByDefault).reduce(0) { $0 + $1.bytes } +
        orphanLeftovers.reduce(0) { $0 + $1.totalBytes }
    }
}

public struct SmartCareExecutionSummary: Sendable {
    public let freedBytes: Int64
    public let cleanedItemsCount: Int
    public let maintenanceResults: [MaintenanceTaskResult]
    public let issues: [String]
}

/// Orchestrates Smart Care: one-click parallel health scan across
/// Cleanup, Project Clutter, Performance Maintenance, Protection/Privacy, and Orphan Leftovers.
#if os(macOS)
public actor SmartCareCoordinator {
    private let policy: SafetyPolicy
    private let cleanupCoordinator: CleanupCoordinator
    private let clutterScanner: ClutterScanner
    private let maintenanceEngine: MaintenanceEngine
    private let appManager: ApplicationManagementService
    private let privacyEngine: PrivacyAuditEngine

    public init(
        policy: SafetyPolicy = .current,
        cleanupCoordinator: CleanupCoordinator = CleanupCoordinator()
    ) {
        self.policy = policy
        self.cleanupCoordinator = cleanupCoordinator
        self.clutterScanner = ClutterScanner(policy: policy)
        self.maintenanceEngine = MaintenanceEngine(policy: policy)
        self.appManager = ApplicationManagementService(policy: policy)
        self.privacyEngine = PrivacyAuditEngine(policy: policy)
    }

    public func scan(progress: (@Sendable (String) -> Void)? = nil) async -> SmartCareReport {
        progress?("正在并行体检系统垃圾、项目产物、启动项、隐私与残留…")

        async let cleanupTask: (CleanupOverview?, String?) = {
            do {
                let ov = try await self.cleanupCoordinator.scanJunk(maximumDuration: 45)
                return (ov, nil)
            } catch {
                return (nil, "系统垃圾扫描：" + error.localizedDescription)
            }
        }()

        async let artifactsTask: ([ProjectArtifactItem], String?) = {
            do { return (try await self.clutterScanner.scanProjectArtifacts(), nil) }
            catch { return ([], "项目产物扫描：" + error.localizedDescription) }
        }()

        async let leftoversTask: ([OrphanLeftoverGroup], String?) = {
            do { return (try await self.appManager.scanOrphanLeftovers(), nil) }
            catch { return ([], "应用残留扫描：" + error.localizedDescription) }
        }()

        async let bgTask = maintenanceEngine.listBackgroundItems()
        async let snapTask = maintenanceEngine.listLocalSnapshots()
        async let privacyTask = privacyEngine.scanAll()

        let (overview, cleanupIssue) = await cleanupTask
        let (artifacts, artifactIssue) = await artifactsTask
        let (leftovers, leftoverIssue) = await leftoversTask
        let bgItems = await bgTask
        let snapshots = await snapTask
        let privacy = await privacyTask

        var issues: [String] = []
        if let cleanupIssue { issues.append(cleanupIssue) }
        if let artifactIssue { issues.append(artifactIssue) }
        if let leftoverIssue { issues.append(leftoverIssue) }

        let recIDs = overview?.recommendedSelectionIDs() ?? []
        let recBytes: Int64 = overview?.candidates
            .filter { recIDs.contains($0.id) }
            .reduce(0) { $0 + max(0, $1.bytes) } ?? 0

        let staleBG = bgItems.filter { !$0.executableExists }
        let recMaint = MaintenanceTaskID.allCases.filter(\.recommendedByDefault)

        progress?("智能体检完成")
        return SmartCareReport(
            scannedAt: Date(),
            cleanupOverview: overview,
            recommendedCleanupIDs: recIDs,
            recommendedCleanupBytes: recBytes,
            projectArtifacts: artifacts,
            orphanLeftovers: leftovers,
            staleBackgroundItems: staleBG,
            recommendedMaintenance: recMaint,
            privacyReport: privacy,
            localSnapshots: snapshots,
            issues: issues
        )
    }

    public func runRecommended(
        from report: SmartCareReport,
        includeCleanup: Bool = true,
        includeProjectArtifacts: Bool = true,
        includeOrphanLeftovers: Bool = true,
        includeMaintenance: Bool = true,
        disposition: CleanupDisposition = .directDelete
    ) async -> SmartCareExecutionSummary {
        var freedBytes: Int64 = 0
        var count = 0
        var maintResults: [MaintenanceTaskResult] = []
        var issues: [String] = []

        if includeCleanup, let overview = report.cleanupOverview, !report.recommendedCleanupIDs.isEmpty {
            do {
                let res = try await cleanupCoordinator.executeSmart(
                    overviewID: overview.id,
                    selected: report.recommendedCleanupIDs,
                    includeUserData: false,
                    tierADisposition: disposition
                )
                freedBytes += res.freedBytes
                count += res.removedCount + res.isolatedCount
                if let i = res.issue { issues.append(i) }
            } catch {
                issues.append("系统清理：" + error.localizedDescription)
            }
        }

        if includeProjectArtifacts {
            let paths = report.projectArtifacts.filter(\.recommendedByDefault).map(\.artifactPath)
            if !paths.isEmpty {
                do {
                    let res = try await clutterScanner.clean(paths: paths, disposition: disposition)
                    freedBytes += res.freedBytes
                    count += res.removedItems.count
                    if let i = res.issue { issues.append(i) }
                } catch {
                    issues.append("项目产物清理：" + error.localizedDescription)
                }
            }
        }

        if includeOrphanLeftovers {
            let allItems = report.orphanLeftovers.flatMap(\.items)
            let paths = allItems.filter { !$0.requiresAdmin }.map(\.path)
            let adminCount = allItems.filter(\.requiresAdmin).count
            if !paths.isEmpty {
                do {
                    let res = try await appManager.removeLeftoverPaths(paths, disposition: disposition)
                    freedBytes += res.freedBytes
                    count += res.removedItems.count
                    if let i = res.issue { issues.append(i) }
                } catch {
                    issues.append("孤儿残留清理：" + error.localizedDescription)
                }
            }
            if adminCount > 0 {
                issues.append("另有 \(adminCount) 项系统级残留需管理员权限（可执行 `app-sweep leftovers --dry-run` 查看建议命令）")
            }
        }

        if includeMaintenance && !report.recommendedMaintenance.isEmpty {
            maintResults = await maintenanceEngine.run(tasks: report.recommendedMaintenance)
        }

        return SmartCareExecutionSummary(
            freedBytes: freedBytes,
            cleanedItemsCount: count,
            maintenanceResults: maintResults,
            issues: issues
        )
    }
}
#endif
