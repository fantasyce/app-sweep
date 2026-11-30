import SwiftUI
import AppSweepCore

@MainActor
struct SmartCareView: View {
    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @State private var includeCleanup = true
    @State private var includeArtifacts = true
    @State private var includeLeftovers = true
    @State private var includeMaintenance = true
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    var body: some View {
        ZStack {
            if let summary = store.smartCareExecutionSummary {
                executionHero(summary)
                    .transition(.asymmetric(insertion: .opacity.combined(with: .scale(scale: 0.96)), removal: .opacity))
            } else if let report = store.smartCareReport {
                reportDashboard(report)
                    .transition(.asymmetric(insertion: .opacity.combined(with: .offset(y: 12)), removal: .opacity))
            } else {
                landingHero
                    .transition(.opacity.combined(with: .scale(scale: 0.98)))
            }
        }
        .animation(.spring(response: 0.42, dampingFraction: 0.86), value: store.smartCareExecutionSummary != nil)
        .animation(.spring(response: 0.42, dampingFraction: 0.86), value: store.smartCareReport != nil)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    // MARK: - Calm Architectural Landing / Scanning Hero

    private var landingHero: some View {
        VStack(spacing: 22) {
            Spacer()

            OrbitalSweepScanner(
                active: store.smartCareBusy,
                cleaningMode: false,
                size: 162,
                accent: palette.accent
            )

            VStack(spacing: 8) {
                Text(store.smartCareBusy ? "正在全面体检您的 Mac…" : "一键智能体检")
                    .font(SketchFont.body(28, weight: .semibold))
                    .foregroundColor(palette.ink)

                Text(store.smartCareBusy
                     ? (store.smartCareStatus.isEmpty ? "正在并行分析系统缓存、项目产物、残留与启动项…" : store.smartCareStatus)
                     : "一次性并行检查系统与开发缓存、过期项目产物、孤儿残留、系统维护与本地隐私安全。")
                    .font(SketchFont.body(13.5))
                    .foregroundColor(palette.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 480)
                    .animation(.easeInOut(duration: 0.2), value: store.smartCareStatus)
            }

            Button {
                store.runSmartCareScan()
            } label: {
                HStack(spacing: 8) {
                    if store.smartCareBusy {
                        ProgressView().controlSize(.small).tint(palette.onAccent)
                        Text("正在扫描…")
                    } else {
                        Image(systemName: "play.fill").font(.system(size: 11))
                        Text("开始全面体检")
                    }
                }
                .padding(.horizontal, 12)
            }
            .buttonStyle(PaperButton())
            .disabled(store.smartCareBusy || store.busy)
            .keyboardShortcut(.defaultAction)

            // 4-Pillar Calm Capability Strip
            HStack(spacing: 12) {
                pillarChip(icon: "internaldrive", label: "系统与开发清理", active: store.smartCareBusy)
                pillarChip(icon: "square.stack.3d.up", label: "项目产物瘦身", active: store.smartCareBusy)
                pillarChip(icon: "bolt.circle", label: "性能与维护", active: store.smartCareBusy)
                pillarChip(icon: "shield.lefthalf.filled", label: "隐私与安全", active: store.smartCareBusy)
            }
            .padding(.top, 10)

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func pillarChip(icon: String, label: String, active: Bool) -> some View {
        HStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(palette.accent)
            Text(label)
                .font(SketchFont.body(12, weight: .medium))
                .foregroundColor(palette.secondary)
        }
        .padding(.horizontal, 12).padding(.vertical, 7)
        .background(palette.surface.opacity(0.85))
        .overlay(
            Capsule().stroke(active ? palette.accent.opacity(0.35) : palette.line, lineWidth: 1)
        )
        .clipShape(Capsule())
    }

    // MARK: - 5-Pillar Staggered Bento Report Dashboard

    private func reportDashboard(_ report: SmartCareReport) -> some View {
        let artifactRecommended = report.projectArtifacts.filter(\.recommendedByDefault)
        let artifactBytes = artifactRecommended.reduce(Int64(0)) { $0 + $1.bytes }
        let leftoverBytes = report.orphanLeftovers.reduce(Int64(0)) { $0 + $1.totalBytes }
        let selectedBytes: Int64 =
            (includeCleanup ? report.recommendedCleanupBytes : 0) +
            (includeArtifacts ? artifactBytes : 0) +
            (includeLeftovers ? leftoverBytes : 0)

        return VStack(alignment: .leading, spacing: 14) {
            // Top Executive Metric Banner
            HStack(alignment: .center, spacing: 16) {
                OrbitalSweepScanner(
                    active: store.smartCareBusy,
                    cleaningMode: true,
                    size: 62,
                    accent: palette.accent
                )
                VStack(alignment: .leading, spacing: 3) {
                    Text(store.smartCareBusy ? "正在执行安全清理与维护…" : "共发现可安全释放 \(byteText(report.totalReclaimableBytes))")
                        .font(SketchFont.body(21, weight: .semibold))
                        .foregroundColor(palette.ink)
                    Text(store.smartCareBusy
                         ? store.smartCareStatus
                         : "已按安全级别自动勾选可再生垃圾，高风险项、聊天数据库与个人资料严格保留。")
                        .font(SketchFont.body(12.5))
                        .foregroundColor(palette.secondary)
                }
                Spacer()
                Button("重新体检") { store.runSmartCareScan() }
                    .buttonStyle(StudioSecondaryButton(compact: true))
                    .disabled(store.smartCareBusy)
            }
            .padding(.horizontal, 18).padding(.vertical, 14)
            .studioCard(cornerRadius: 14, highlighted: true)
            .staggeredCard(0)

            ScrollView {
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
                    smartCard(
                        icon: "internaldrive",
                        title: "系统、通讯与开发清理",
                        metric: byteText(report.recommendedCleanupBytes),
                        subtitle: "\(report.recommendedCleanupIDs.count) 项可安全直接清理的缓存、日志与开发工具缓存",
                        checked: $includeCleanup,
                        actionTitle: "查看明细"
                    ) {
                        if let ov = report.cleanupOverview {
                            store.overview = ov
                            store.selected = report.recommendedCleanupIDs
                        }
                        store.switchWorkspace(.junk)
                    }
                    .staggeredCard(1)

                    smartCard(
                        icon: "square.stack.3d.up",
                        title: "闲置项目构建产物",
                        metric: byteText(artifactBytes),
                        subtitle: "发现 \(report.projectArtifacts.count) 个构建目录，其中 \(artifactRecommended.count) 个超过 14 天未活跃",
                        checked: $includeArtifacts,
                        actionTitle: "前往杂项"
                    ) {
                        store.switchWorkspace(.clutter)
                    }
                    .staggeredCard(2)

                    smartCard(
                        icon: "trash.slash",
                        title: "已卸载应用孤儿残留",
                        metric: byteText(leftoverBytes),
                        subtitle: "检测到 \(report.orphanLeftovers.count) 组历史残留配置与缓存目录",
                        checked: $includeLeftovers,
                        actionTitle: "前往应用"
                    ) {
                        store.switchWorkspace(.uninstall)
                    }
                    .staggeredCard(3)

                    smartCard(
                        icon: "bolt.circle",
                        title: "性能维护与后台项",
                        metric: "\(report.recommendedMaintenance.count) 项维护",
                        subtitle: "本地快照 \(report.localSnapshots.count) 个 · 失效后台项 \(report.staleBackgroundItems.count) 个",
                        checked: $includeMaintenance,
                        actionTitle: "前往维护"
                    ) {
                        store.switchWorkspace(.performance)
                    }
                    .staggeredCard(4)

                    // Protection summary card
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Image(systemName: "shield.lefthalf.filled")
                                .font(.system(size: 16, weight: .medium))
                                .foregroundColor(report.privacyReport.warningCount == 0 ? palette.accent : palette.warning)
                                .frame(width: 30, height: 30)
                                .background((report.privacyReport.warningCount == 0 ? palette.sage : palette.coral))
                                .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                            Text("本地隐私与签名自检").font(SketchFont.body(14.5, weight: .semibold))
                            Spacer()
                            Text(report.privacyReport.warningCount == 0 ? "状态良好" : "\(report.privacyReport.warningCount) 项需关注")
                                .font(SketchFont.body(12, weight: .semibold))
                                .foregroundColor(report.privacyReport.warningCount == 0 ? palette.accent : palette.warning)
                                .padding(.horizontal, 8).padding(.vertical, 3)
                                .background(report.privacyReport.warningCount == 0 ? palette.sage : palette.coral)
                                .clipShape(Capsule())
                        }
                        Text("检出 \(report.privacyReport.browserItems.count) 项浏览器隐私记录（\(byteText(report.privacyReport.totalBrowserBytes))）及 \(report.privacyReport.securityFindings.count) 条启动项/签名提示。")
                            .font(SketchFont.body(12))
                            .foregroundColor(palette.secondary)
                        Spacer(minLength: 2)
                        HStack {
                            Spacer()
                            Button("前往核查 →") { store.switchWorkspace(.protection) }
                                .buttonStyle(StudioGhostButton())
                        }
                    }
                    .padding(16)
                    .studioCard(cornerRadius: 13, interactive: true)
                    .staggeredCard(5)
                }
                .padding(.vertical, 2)
            }

            // Floating Glass Action Footer
            HStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("本次将立即释放约 \(byteText(selectedBytes))")
                        .font(SketchFont.body(14.5, weight: .semibold))
                        .foregroundColor(palette.ink)
                        .monospacedDigit()
                    Text("处置方式：\(store.tierADisposition.title) · 全程实时占用拦截")
                        .font(SketchFont.body(11.5))
                        .foregroundColor(palette.secondary)
                }
                Spacer()
                Button {
                    store.executeSmartCareRecommended(
                        includeCleanup: includeCleanup,
                        includeArtifacts: includeArtifacts,
                        includeLeftovers: includeLeftovers,
                        includeMaintenance: includeMaintenance
                    )
                } label: {
                    HStack(spacing: 7) {
                        if store.smartCareBusy {
                            ProgressView().controlSize(.small).tint(palette.onAccent)
                            Text("正在清理…")
                        } else {
                            Image(systemName: "checkmark.circle.fill").font(.system(size: 13))
                            Text("一键清理与优化")
                        }
                    }
                }
                .buttonStyle(PaperButton())
                .disabled(store.smartCareBusy || (!includeCleanup && !includeArtifacts && !includeLeftovers && !includeMaintenance))
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            .studioCard(cornerRadius: 13)
        }
    }

    private func smartCard(
        icon: String,
        title: String,
        metric: String,
        subtitle: String,
        checked: Binding<Bool>,
        actionTitle: String,
        action: @escaping () -> Void
    ) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 9) {
                Toggle("", isOn: checked).toggleStyle(SketchCheckbox()).labelsHidden()
                Image(systemName: icon)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundColor(palette.accent)
                    .frame(width: 28, height: 28)
                    .background(palette.sage)
                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                Text(title).font(SketchFont.body(14.5, weight: .semibold)).foregroundColor(palette.ink)
                Spacer()
                Text(metric)
                    .font(SketchFont.mono(13.5, weight: .semibold))
                    .foregroundColor(palette.accent)
            }
            Text(subtitle)
                .font(SketchFont.body(12))
                .foregroundColor(palette.secondary)
                .lineLimit(2)
            Spacer(minLength: 2)
            HStack {
                Spacer()
                Button(actionTitle + " →", action: action)
                    .buttonStyle(StudioGhostButton())
            }
        }
        .padding(16)
        .studioCard(cornerRadius: 13, highlighted: checked.wrappedValue, interactive: true)
    }

    // MARK: - Kinetic Completion Celebration Hero

    private func executionHero(_ summary: SmartCareExecutionSummary) -> some View {
        VStack(spacing: 18) {
            Spacer()
            CompletionBurstView(accent: palette.accent, size: 112)

            VStack(spacing: 6) {
                Text("清理与优化完成")
                    .font(SketchFont.body(26, weight: .semibold))
                    .foregroundColor(palette.ink)
                Text("已立即释放 \(byteText(summary.freedBytes)) 空间 · 清理 \(summary.cleanedItemsCount) 项 · 完成 \(summary.maintenanceResults.filter(\.succeeded).count) 项维护")
                    .font(SketchFont.body(14.5))
                    .foregroundColor(palette.secondary)
            }

            if !summary.issues.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    ForEach(summary.issues, id: \.self) { issue in
                        Text("• " + issue).font(SketchFont.body(12)).foregroundColor(palette.secondary)
                    }
                }
                .padding(12)
                .background(palette.coral)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            }

            HStack(spacing: 14) {
                Button("再次体检") { store.runSmartCareScan() }.buttonStyle(PaperButton())
                Button("前往空间透镜 →") { store.switchWorkspace(.spaceLens) }.buttonStyle(StudioGhostButton())
            }
            .padding(.top, 4)

            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
