import SwiftUI
import AppSweepCore

@MainActor
struct SweepWindow: View {
    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @AppStorage("appearance") private var appearance = "system"
    @State private var showAccess = false
    @State private var showIgnores = false
    @State private var showStatusDetails = false
    @State private var showScanScope = false
    @State private var applicationSearch = ""
    @State private var showRetainedApplications = false
    @State private var appSubTab = 0 // 0: 已安装应用, 1: 孤儿残留
    @State private var selectedLeftoverPaths = Set<String>()
    @State private var showResetConfirm = false
    @State private var showStopProcessesConfirm = false
    @State private var hoveredWorkspace: SweepStore.Workspace?
    @State private var menuBarMetrics: [MenuBarMetric] = MenuBarPreferences.loadMetrics()
    @Namespace private var sidebarNS
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    private var workspaceTint: Color {
        switch store.workspace {
        case .smartCare: palette.accent
        case .junk: Color(red: 0.08, green: 0.56, blue: 0.62)
        case .spaceLens: Color(red: 0.16, green: 0.46, blue: 0.72)
        case .clutter: Color(red: 0.76, green: 0.50, blue: 0.18)
        case .performance: Color(red: 0.10, green: 0.60, blue: 0.44)
        case .uninstall: Color(red: 0.28, green: 0.48, blue: 0.68)
        case .protection: Color(red: 0.12, green: 0.54, blue: 0.42)
        case .recovery: Color(red: 0.42, green: 0.48, blue: 0.58)
        case .preferences: Color(red: 0.36, green: 0.46, blue: 0.58)
        }
    }

    var body: some View {
        Group {
            if store.preparationRequired {
                AccessOnboardingView { }.environmentObject(store)
            } else { workspaceBody }
        }
        .onReceive(NotificationCenter.default.publisher(for: MenuBarPreferences.changedNotification)) { _ in
            menuBarMetrics = MenuBarPreferences.loadMetrics()
        }
        .onReceive(NotificationCenter.default.publisher(for: SweepMenuNotification.openAccess)) { _ in
            showAccess = true
        }
        .onReceive(NotificationCenter.default.publisher(for: SweepMenuNotification.openIgnores)) { _ in
            store.loadIgnores()
            showIgnores = true
        }
        .onReceive(NotificationCenter.default.publisher(for: SweepMenuNotification.openStatusDetails)) { _ in
            showStatusDetails = true
        }
    }
    private var workspaceBody: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 9) {
                    Image(nsImage: NSApp.applicationIconImage)
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 24, height: 24)
                        .clipShape(RoundedRectangle(cornerRadius: 5.5, style: .continuous))
                    VStack(alignment: .leading, spacing: 0) {
                        Text("App Sweep").font(SketchFont.body(15.5, weight: .semibold)).foregroundColor(palette.ink)
                        Text("v" + (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "3.6.0"))
                            .font(SketchFont.mono(10))
                            .foregroundColor(palette.secondary)
                    }
                }
                .padding(.top, 26)
                .padding(.bottom, 10)
                .padding(.horizontal, 8)

                workspaceButton(.smartCare)
                workspaceButton(.junk)
                workspaceButton(.spaceLens)
                workspaceButton(.clutter)
                workspaceButton(.performance)
                workspaceButton(.uninstall)
                workspaceButton(.protection)

                Spacer()
                Rectangle().fill(palette.line.opacity(0.75)).frame(height: 1).padding(.vertical, 4).padding(.horizontal, 6)
                workspaceButton(.recovery)
                workspaceButton(.preferences)
            }
            .padding(.horizontal, 12)
            .padding(.bottom, 14)
            .frame(width: 196)
            .background(PaperBackground(sidebar: true).ignoresSafeArea())

            Rectangle().fill(palette.line.opacity(0.85)).frame(width: 1).ignoresSafeArea()

            VStack(alignment: .leading, spacing: 12) {
                if !store.hasFullDiskAccess {
                    HStack(spacing: 10) {
                        Image(systemName: "lock.shield").font(.system(size: 16)).foregroundColor(palette.warning)
                        Text("尚未授予「完全磁盘访问权限」，扫描受保护目录可能触发 macOS 逐目录弹窗")
                            .font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.ink)
                        Spacer()
                        Button("一次性授权") { showAccess = true }.buttonStyle(PaperButton(compact: true))
                    }
                    .padding(.horizontal, 12).padding(.vertical, 8)
                    .studioCard(cornerRadius: 10)
                }
                if let reason = store.readOnlyReason {
                    HStack(spacing: 8) {
                        Image(systemName: "info.circle").foregroundColor(palette.secondary)
                        Text(reason).font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
                    }
                    .padding(.horizontal, 12).padding(.vertical, 8)
                    .studioCard(cornerRadius: 10)
                }
                if let trashed = store.trashedAppAlerts.first {
                    HStack(spacing: 10) {
                        Image(systemName: "trash.circle.fill").font(.system(size: 18)).foregroundColor(palette.accent)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("检测到「\(trashed.appName)」已移入废纸篓，发现 \(trashed.leftoverPaths.count) 处关联残留（\(byteText(trashed.totalBytes))）")
                                .font(SketchFont.body(13, weight: .semibold))
                            Text(trashed.bundleIdentifier).font(SketchFont.mono(11)).foregroundColor(palette.secondary)
                        }
                        Spacer()
                        Button("一键清理残留") { store.cleanTrashedAppAlert(trashed) }.buttonStyle(PaperButton(compact: true))
                        Button("忽略") { store.dismissTrashedAppAlert(trashed) }.buttonStyle(StudioGhostButton())
                    }
                    .padding(11)
                    .studioCard(cornerRadius: 11, highlighted: true)
                    .transition(.move(edge: .top).combined(with: .opacity))
                }
                operationStatus
                ZStack {
                    if store.workspace == .smartCare {
                        SmartCareView().environmentObject(store)
                            .transition(.opacity.combined(with: .offset(y: 8)))
                    }
                    scanWorkspace
                        .opacity(store.workspace == .junk ? 1 : 0)
                        .offset(y: store.workspace == .junk ? 0 : 8)
                        .disabled(store.workspace != .junk)
                        .allowsHitTesting(store.workspace == .junk).accessibilityHidden(store.workspace != .junk)
                    if store.workspace == .spaceLens {
                        SpaceLensView().environmentObject(store)
                            .transition(.opacity.combined(with: .offset(y: 8)))
                    }
                    if store.workspace == .clutter {
                        MyClutterView().environmentObject(store)
                            .transition(.opacity.combined(with: .offset(y: 8)))
                    }
                    if store.workspace == .performance {
                        PerformanceView().environmentObject(store)
                            .transition(.opacity.combined(with: .offset(y: 8)))
                    }
                    uninstallWorkspace
                        .opacity(store.workspace == .uninstall ? 1 : 0)
                        .offset(y: store.workspace == .uninstall ? 0 : 8)
                        .disabled(store.workspace != .uninstall)
                        .allowsHitTesting(store.workspace == .uninstall).accessibilityHidden(store.workspace != .uninstall)
                    if store.workspace == .protection {
                        ProtectionView().environmentObject(store)
                            .transition(.opacity.combined(with: .offset(y: 8)))
                    }
                    recoveryWorkspace
                        .opacity(store.workspace == .recovery ? 1 : 0)
                        .offset(y: store.workspace == .recovery ? 0 : 8)
                        .disabled(store.workspace != .recovery)
                        .allowsHitTesting(store.workspace == .recovery).accessibilityHidden(store.workspace != .recovery)
                    if store.workspace == .preferences {
                        PreferencesView {
                            store.loadIgnores()
                            showIgnores = true
                        }
                        .environmentObject(store)
                        .transition(.opacity.combined(with: .offset(y: 8)))
                    }
                }
                .animation(.spring(response: 0.32, dampingFraction: 0.86), value: store.workspace)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .padding(.horizontal, 22)
            .padding(.bottom, 20)
            .padding(.top, 22)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(
                AmbientCanvasBackdrop(tint: workspaceTint)
                    .animation(.easeInOut(duration: 0.45), value: store.workspace)
                    .ignoresSafeArea()
            )
        }
        .alert("确认重置此应用？", isPresented: $showResetConfirm) {
            Button("取消", role: .cancel) { }
            Button("确认重置", role: .destructive) { store.resetSelectedApplication() }
        } message: {
            Text("将清理该应用的缓存、偏好设置和本地支持文件，保留 .app 本体不变，应用将恢复为首次安装状态。")
        }
        .alert("确认解除占用并解锁卸载？", isPresented: $showStopProcessesConfirm) {
            Button("取消", role: .cancel) { }
            Button(store.installedSystemHelpersForSelectedApp.isEmpty ? "立即关停并解锁" : "授权移除并解锁", role: .destructive) {
                store.prepareSelectedAppForUninstall()
            }
        } message: {
            let appName = store.selectedApp.map { path in
                store.apps.first(where: { $0.path == path })?.name ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            } ?? "该应用"
            let procs = store.runningProcessesForSelectedApp
            let helpers = store.installedSystemHelpersForSelectedApp
            let procLine = procs.isEmpty ? "" : "将关闭「\(appName)」及其运行中进程（\(procs.prefix(3).map { "\($0.name) (PID \($0.pid))" }.joined(separator: "、"))\(procs.count > 3 ? " 等 \(procs.count) 个" : "")），未保存的工作可能会丢失。"
            let helperLine = helpers.isEmpty ? "" : "将通过 macOS 原生管理员授权弹窗（Touch ID / 密码）停用并移除系统辅助组件：\(helpers.map(\.label).joined(separator: "、"))。"
            Text([procLine, helperLine, "完成后将自动重新扫描并选中可卸载项。"].filter { !$0.isEmpty }.joined(separator: "\n"))
        }
        .overlay(alignment: .topTrailing) {
            if let notice = store.completionNotice {
                CompletionNotice(text: notice).padding(.top, 68).padding(.trailing, 20).allowsHitTesting(false)
            }
        }
        .foregroundColor(palette.ink).accentColor(palette.accent)
        .sheet(item: $store.combinedReview, onDismiss: { store.closeUnusedDependencyReview() }) { review in CombinedPlanSheet(review: review).environmentObject(store) }
        .sheet(item: $store.plan) { plan in PlanSheet(plan: plan).environmentObject(store) }
        .sheet(item: $store.purgeBatch) { batch in PurgeSheet(batch: batch).environmentObject(store) }
        .sheet(isPresented: $showAccess) { AccessSheet { showAccess = false }.environmentObject(store) }
        .sheet(isPresented: $showIgnores) { CleanupIgnoreSheet { showIgnores = false }.environmentObject(store) }
        .sheet(item: $store.optimizationSelection) { selection in ApplicationOptimizationSheet(selection: selection).environmentObject(store) }
        .sheet(item: $store.optimizationPurgeReview) { review in OptimizationPurgeSheet(review: review).environmentObject(store) }
        .sheet(item: $store.optimizationKeepReview) { review in OptimizationKeepCurrentSheet(review: review).environmentObject(store) }
    }

    private func workspaceButton(_ workspace: SweepStore.Workspace) -> some View {
        let isSelected = store.workspace == workspace
        let isHovered = hoveredWorkspace == workspace
        return Button {
            withAnimation(.spring(response: 0.30, dampingFraction: 0.84)) {
                store.switchWorkspace(workspace)
            }
        } label: {
            HStack(spacing: 9) {
                SketchIcon(symbol: workspaceSymbol(workspace))
                    .foregroundColor(isSelected ? palette.accent : palette.secondary)
                Text(workspace.rawValue)
                    .font(SketchFont.body(13.5, weight: isSelected ? .semibold : .medium))
                    .foregroundColor(isSelected ? palette.ink : palette.ink.opacity(0.84))
                Spacer(minLength: 0)
                if isSelected {
                    Circle().fill(palette.accent).frame(width: 5, height: 5)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8.5)
            .frame(maxWidth: .infinity)
            .background {
                if isSelected {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(palette.surface.opacity(scheme == .dark ? 0.85 : 0.92))
                        .overlay(
                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                .stroke(palette.line.opacity(scheme == .dark ? 0.9 : 0.8), lineWidth: 1)
                        )
                        .shadow(color: Color.black.opacity(scheme == .dark ? 0.22 : 0.05), radius: 4, y: 1.5)
                        .matchedGeometryEffect(id: "activeWorkspace", in: sidebarNS)
                } else if isHovered {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(palette.ink.opacity(scheme == .dark ? 0.06 : 0.045))
                }
            }
            .contentShape(Rectangle())
        }
        .disabled(store.busy && !store.canCancel)
        .buttonStyle(.plain)
        .onHover { inside in hoveredWorkspace = inside ? workspace : nil }
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
    private func workspaceSymbol(_ workspace: SweepStore.Workspace) -> SketchSymbol {
        switch workspace {
        case .smartCare: .smartCare
        case .junk: .clean
        case .spaceLens: .spaceLens
        case .clutter: .clutter
        case .performance: .performance
        case .uninstall: .applications
        case .protection: .protection
        case .recovery: .recovery
        case .preferences: .settings
        }
    }
    @ViewBuilder private var operationStatus: some View {
        if store.busy {
            HStack(spacing: 10) {
                ProgressView().controlSize(.small)
                Text(store.scanProgress?.stage ?? "正在核对…").font(SketchFont.body(13, weight: .medium)).lineLimit(1)
                    .help(store.scanProgress?.detail ?? "")
                Spacer(minLength: 6)
                if let progress = store.scanProgress, let started = store.scanStartedAt {
                    TimelineView(.periodic(from: started, by: 1)) { context in
                        Text("\(progress.discoveredCount) 项 · \(Int(max(0, context.date.timeIntervalSince(started)))) 秒")
                            .font(SketchFont.mono(11)).foregroundColor(palette.secondary)
                    }
                }
                if store.canCancel { Button("取消") { store.cancel() }.keyboardShortcut(.cancelAction).buttonStyle(StudioGhostButton()) }
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .studioCard(cornerRadius: 10)
        } else if !store.message.isEmpty || !store.retainedItems.isEmpty || !store.retainedIssues.isEmpty {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: store.error ? "exclamationmark.triangle.fill" : "info.circle.fill")
                    .font(.system(size: 14))
                    .foregroundColor(store.error ? palette.dangerText : palette.accent)
                Text(store.message.isEmpty ? "本次有保留或未处理的项目。" : store.message)
                    .font(SketchFont.body(12.5)).lineLimit(2).frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityLabel((store.error ? "未完成。" : "状态。") + store.message)
                if !store.retainedItems.isEmpty || !store.retainedIssues.isEmpty || store.message.count > 48 {
                    Button("查看说明") { showStatusDetails = true }.buttonStyle(StudioGhostButton()).fixedSize()
                        .popover(isPresented: $showStatusDetails) { statusDetails }
                }
                if store.workspace != .recovery && !store.recentRecovery.isEmpty {
                    Button("恢复记录") { store.switchWorkspace(.recovery) }.buttonStyle(StudioGhostButton()).fixedSize()
                }
                Button {
                    store.message = ""; store.error = false; store.retainedItems = []; store.retainedIssues = []
                } label: {
                    Image(systemName: "xmark").font(.system(size: 10.5, weight: .semibold)).foregroundColor(palette.secondary)
                }.buttonStyle(.plain).help("关闭提示")
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(store.error ? palette.coral : palette.sage)
            .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).stroke((store.error ? palette.dangerText : palette.accent).opacity(0.25), lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
    }
    private var statusDetails: some View {
        let hasLists = !store.retainedItems.isEmpty || !store.retainedIssues.isEmpty
        return ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                if !store.message.isEmpty {
                    Text(store.message)
                        .font(SketchFont.body(13.5))
                        .foregroundColor(palette.ink)
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                if !store.retainedItems.isEmpty {
                    Text("保留的 \(store.retainedItems.count) 项").font(SketchFont.body(15, weight: .semibold))
                    ForEach(store.retainedItems) { item in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(URL(fileURLWithPath: item.path).lastPathComponent).font(SketchFont.body(13.5, weight: .medium))
                            Text(item.ignoredReason ?? item.retentionReason ?? (item.userData ? "按选择保留用户数据" : "本次未选择"))
                                .font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
                            Text(item.path).font(.system(size: 11, design: .monospaced)).foregroundColor(palette.secondary).textSelection(.enabled)
                        }
                    }
                }
                if !store.retainedIssues.isEmpty {
                    Text("未处理范围").font(SketchFont.body(15, weight: .semibold))
                    ForEach(Array(store.retainedIssues.enumerated()), id: \.offset) { _, issue in
                        Text(issue).font(.system(size: 11, design: .monospaced)).foregroundColor(palette.secondary).textSelection(.enabled)
                    }
                }
            }.frame(maxWidth: .infinity, alignment: .leading).padding(16)
        }
        .frame(width: 420)
        .frame(minHeight: hasLists ? 200 : 72, maxHeight: hasLists ? 340 : 180)
        .background(PaperBackground())
    }
    private var scanWorkspace: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let overview = store.overview ?? store.scanPreview {
                HStack {
                    Text(store.scanPreview == nil ? "按分类核对本次扫描结果" : "扫描结果陆续显示，完成后可核对")
                        .font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.secondary)
                    Spacer()
                    Button("扫描范围 · \(overview.sections.count) 项") { showScanScope = true }
                        .buttonStyle(StudioGhostButton())
                        .popover(isPresented: $showScanScope) {
                            VStack(alignment: .leading, spacing: 10) {
                                Text("扫描范围").font(SketchFont.body(16, weight: .semibold))
                                ForEach(overview.sections, id: \.source) { section in
                                    Text(section.source.title + (section.report == nil ? " · 未确认" : " · 已扫描"))
                                        .font(SketchFont.body(13))
                                }
                            }.padding(16).frame(width: 280, alignment: .leading).background(PaperBackground())
                        }
                }
                CandidateList(report: overview).environmentObject(store)
            } else {
                VStack(spacing: 18) {
                    Spacer()
                    OrbitalSweepScanner(
                        active: store.busy,
                        size: 152,
                        accent: palette.accent,
                        centerSymbol: "internaldrive"
                    )
                    VStack(spacing: 6) {
                        Text(store.busy ? "正在深度扫描系统与开发垃圾…" : "系统与开发清理")
                            .font(SketchFont.body(25, weight: .semibold))
                            .foregroundColor(palette.ink)
                        Text(store.busy
                             ? (store.scanProgress?.stage ?? "已确认的结果将按分类汇总在此。")
                             : "扫描系统缓存、Electron 应用缓存、通讯临时缓存、用户日志及全量开发/AI 缓存。")
                            .font(SketchFont.body(13.5))
                            .foregroundColor(palette.secondary)
                            .multilineTextAlignment(.center)
                            .frame(maxWidth: 460)
                    }
                    Spacer()
                }.frame(maxWidth: .infinity)
            }
            scanFooter(for: .junk)
        }
    }

    private var visibleApplications: [ApplicationIdentity] {
        store.apps.filter { app in
            (showRetainedApplications || app.isVisibleByDefaultInCatalog) &&
            (applicationSearch.isEmpty || app.name.localizedCaseInsensitiveContains(applicationSearch) ||
             app.bundleIdentifier.localizedCaseInsensitiveContains(applicationSearch) || app.path.localizedCaseInsensitiveContains(applicationSearch))
        }
    }
    private var duplicateApplicationKeys: Set<String> {
        var counts: [String: Int] = [:]
        for app in visibleApplications {
            let key = app.bundleIdentifier.isEmpty ? app.name.lowercased() : app.bundleIdentifier.lowercased()
            counts[key, default: 0] += 1
        }
        return Set(counts.filter { $0.value > 1 }.keys)
    }
    private func isDuplicateApplication(_ app: ApplicationIdentity) -> Bool {
        let key = app.bundleIdentifier.isEmpty ? app.name.lowercased() : app.bundleIdentifier.lowercased()
        return duplicateApplicationKeys.contains(key)
    }
    private func duplicateCount(for app: ApplicationIdentity) -> Int {
        let key = app.bundleIdentifier.isEmpty ? app.name.lowercased() : app.bundleIdentifier.lowercased()
        return visibleApplications.filter {
            ($0.bundleIdentifier.isEmpty ? $0.name.lowercased() : $0.bundleIdentifier.lowercased()) == key
        }.count
    }
    private var uninstallWorkspace: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                StudioSegmentedControl(
                    selection: $appSubTab,
                    options: [
                        .init(value: 0, title: "已安装应用与重置"),
                        .init(value: 1, title: "已卸载孤儿残留 (\(store.orphanLeftovers.count))")
                    ]
                )
                Spacer()
                if appSubTab == 1 {
                    Button(store.leftoversBusy ? "正在扫描…" : "重新扫描残留") {
                        selectedLeftoverPaths.removeAll()
                        store.scanOrphanLeftovers()
                    }
                    .buttonStyle(StudioSecondaryButton(compact: true))
                    .disabled(store.leftoversBusy)
                }
            }
            if appSubTab == 0 {
                HStack(alignment: .top, spacing: 12) {
                    applicationList
                        .padding(10)
                        .frame(width: 256)
                        .studioCard(cornerRadius: 13)
                    uninstallDetail
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
                scanFooter(for: .uninstall)
            } else {
                orphanLeftoversPane
            }
        }
        .onChange(of: store.apps) { _ in store.enrichLoadedApps() }
        .onChange(of: appSubTab) { newTab in
            if newTab == 1 && store.orphanLeftovers.isEmpty && !store.leftoversBusy {
                store.scanOrphanLeftovers()
            }
        }
    }
    private var orphanLeftoversPane: some View {
        VStack(alignment: .leading, spacing: 10) {
            if store.orphanLeftovers.isEmpty {
                VStack(spacing: 16) {
                    Spacer()
                    OrbitalSweepScanner(active: store.leftoversBusy, size: 138, accent: palette.accent, centerSymbol: "tray")
                    Text(store.leftoversBusy ? "正在扫描 ~/Library 孤儿残留…" : "未发现已卸载应用的残留文件")
                        .font(SketchFont.body(17, weight: .semibold)).foregroundColor(palette.ink)
                    Text("自动检测已卸载第三方应用遗留在缓存、支持目录与偏好设置中的孤儿数据。")
                        .font(SketchFont.body(13)).foregroundColor(palette.secondary)
                    Spacer()
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                HStack {
                    Text("发现 \(store.orphanLeftovers.count) 组孤儿残留 · 共 \(byteText(store.orphanLeftovers.reduce(0) { $0 + $1.totalBytes }))")
                        .font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.secondary)
                    Spacer()
                    Button("全选全部残留") {
                        selectedLeftoverPaths = Set(store.orphanLeftovers.flatMap(\.items).filter { !$0.requiresAdmin }.map(\.path))
                    }.buttonStyle(StudioGhostButton())
                    Button("取消选择") { selectedLeftoverPaths.removeAll() }.buttonStyle(StudioGhostButton())
                }
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(store.orphanLeftovers) { group in
                            VStack(alignment: .leading, spacing: 8) {
                                HStack {
                                    Text(group.displayName).font(SketchFont.body(14, weight: .semibold)).foregroundColor(palette.ink)
                                    Text(group.bundleIdentifier).font(SketchFont.mono(11)).foregroundColor(palette.secondary)
                                    Spacer()
                                    Text(byteText(group.totalBytes)).font(SketchFont.mono(12.5, weight: .semibold)).foregroundColor(palette.accent)
                                }
                                ForEach(group.items) { item in
                                    VStack(alignment: .leading, spacing: 3) {
                                        HStack(spacing: 8) {
                                            Toggle("", isOn: Binding(
                                                get: { !item.requiresAdmin && selectedLeftoverPaths.contains(item.path) },
                                                set: { if !item.requiresAdmin { if $0 { selectedLeftoverPaths.insert(item.path) } else { selectedLeftoverPaths.remove(item.path) } } }
                                            )).toggleStyle(SketchCheckbox()).labelsHidden().disabled(item.requiresAdmin)
                                            StudioBadge(text: item.requiresAdmin ? "\(item.locationTitle) · 需管理员" : item.locationTitle, tone: item.requiresAdmin ? .warning : .accent)
                                            Text(item.path).font(SketchFont.mono(11)).foregroundColor(palette.ink).lineLimit(1).truncationMode(.middle)
                                            Spacer()
                                            Text(byteText(item.bytes)).font(SketchFont.mono(11)).foregroundColor(palette.secondary)
                                        }
                                        if let cmd = item.suggestedCommand, item.requiresAdmin {
                                            Text(cmd).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary).textSelection(.enabled).padding(.leading, 28)
                                        }
                                    }
                                }
                            }
                            .padding(12)
                            .studioCard(cornerRadius: 11)
                        }
                    }
                }
                HStack {
                    Text("已选择 \(selectedLeftoverPaths.count) 项残留路径").font(SketchFont.body(13)).foregroundColor(palette.secondary)
                    Spacer()
                    Button("清理所选残留") {
                        let paths = Array(selectedLeftoverPaths); selectedLeftoverPaths.removeAll()
                        store.removeOrphanLeftovers(paths)
                    }
                    .buttonStyle(PaperButton())
                    .disabled(selectedLeftoverPaths.isEmpty || store.leftoversBusy)
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .studioCard(cornerRadius: 12)
            }
        }
    }
    private var applicationList: some View {
        VStack(alignment: .leading, spacing: 8) {
            StudioSearchField(placeholder: "搜索应用名称或标识", text: $applicationSearch, disabled: store.busy)
                .accessibilityLabel("搜索应用")
            HStack {
                Text("\(visibleApplications.count) 个应用").font(SketchFont.body(12)).foregroundColor(palette.secondary)
                Spacer(minLength: 0)
                SketchMenu(title: "更多", items: [
                    SketchMenuItem(id: "refresh", title: "刷新应用列表") { store.loadApps() },
                    SketchMenuItem(id: "choose", title: "选择其它位置的应用…") { store.chooseApplication() },
                    SketchMenuItem(id: "retained", title: "显示受保护及待核对的应用", selected: showRetainedApplications) { showRetainedApplications.toggle() }
                ]).fixedSize().disabled(store.busy)
            }
            if !store.applicationDiscoveryIssues.isEmpty {
                SketchDisclosure("部分发现范围未确认") {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 8) {
                            ForEach(store.applicationDiscoveryIssues, id: \.self) { Text($0).font(SketchFont.body(12)).textSelection(.enabled) }
                        }
                    }.frame(maxHeight: 90)
                }.font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(visibleApplications) { app in
                        let selected = store.selectedApp == app.path
                        let isDup = isDuplicateApplication(app)
                        let info = store.enrichedApps[app.path]
                        Button { selectApplication(app.path) } label: {
                            HStack(spacing: 9) {
                                ApplicationIcon(path: app.path, size: 28)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(app.name).font(SketchFont.body(13, weight: selected ? .semibold : .medium)).foregroundColor(palette.ink).lineLimit(1).truncationMode(.middle)
                                    if app.requiresPrerequisiteReview {
                                        if let info, info.bytes > 0 {
                                            Text("\(byteText(info.bytes)) · 含后台组件").font(SketchFont.mono(10.5)).foregroundColor(palette.secondary)
                                        } else {
                                            Text("含后台组件 · 需核对").font(SketchFont.body(11)).foregroundColor(palette.secondary)
                                        }
                                    } else if app.protectedReason != nil {
                                        Text("已保留 · 查看原因").font(SketchFont.body(11)).foregroundColor(palette.secondary)
                                    } else if let info, info.bytes > 0 {
                                        let verText = isDup ? (info.versionSummary.map { " · \($0)" } ?? "") : ""
                                        Text(byteText(info.bytes) + verText).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary).lineLimit(1).truncationMode(.tail)
                                    }
                                    if isDup || !app.isInStandardApplicationsFolder {
                                        Text(app.isInStandardApplicationsFolder ? "正式安装 · \(app.compactLocationLabel)" : "副本 · \(app.compactLocationLabel)")
                                            .font(SketchFont.mono(10))
                                            .foregroundColor(app.isInStandardApplicationsFolder ? palette.accent : palette.warning)
                                            .lineLimit(1).truncationMode(.middle)
                                    }
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(.horizontal, 9).padding(.vertical, 7.5)
                            .frame(maxWidth: .infinity, alignment: .leading).contentShape(Rectangle())
                            .background(selected ? palette.sage : Color.clear)
                            .overlay(RoundedRectangle(cornerRadius: 8.5, style: .continuous).stroke(selected ? palette.accent.opacity(0.35) : Color.clear, lineWidth: 1))
                            .clipShape(RoundedRectangle(cornerRadius: 8.5, style: .continuous))
                        }.buttonStyle(.plain).disabled(store.busy)
                            .accessibilityLabel(app.name + (app.protectedReason == nil ? "" : "，已保留"))
                            .accessibilityAddTraits(selected ? .isSelected : [])
                            .help(app.path)
                    }
                    if visibleApplications.isEmpty && !store.busy {
                        Text(store.apps.isEmpty ? "应用列表尚未加载。" : "没有匹配项。可修改搜索，或在“更多”中显示保留项目。")
                            .font(SketchFont.body(12.5)).foregroundColor(palette.secondary).padding(.vertical, 20)
                        if store.apps.isEmpty { Button("读取应用列表") { store.loadApps() }.buttonStyle(StudioGhostButton()) }
                    }
                }.padding(.trailing, 2)
            }
            if let path = store.selectedApp, !visibleApplications.contains(where: { $0.path == path }) {
                Text("当前选择：" + URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent)
                    .font(SketchFont.body(11.5)).foregroundColor(palette.accent).lineLimit(2)
            }
        }.frame(maxHeight: .infinity, alignment: .topLeading)
    }
    @ViewBuilder private var uninstallDetail: some View {
        if let path = store.selectedApp {
            VStack(alignment: .leading, spacing: 10) {
                applicationContext(path)
                if let report = store.report, report.applicationPath == path {
                    if !store.runningProcessesForSelectedApp.isEmpty || !store.installedSystemHelpersForSelectedApp.isEmpty {
                        runningProcessBanner
                    }
                    HStack(spacing: 12) {
                        Toggle("彻底卸载（同时清理偏好、支持目录与容器数据）", isOn: Binding(get: { store.includeUserData }, set: { store.toggleData($0) }))
                            .toggleStyle(SketchCheckbox()).font(SketchFont.body(12.5)).disabled(store.busy)
                            .help("默认一并清理该应用独占的偏好设置、支持目录、容器与子组件残留；取消勾选可仅卸载应用与非数据残留。钥匙串及共享资源始终保留。")
                        Spacer()
                        if store.hasSystemUninstallPrerequisites && store.installedSystemHelpersForSelectedApp.isEmpty {
                            Button("先核对独占系统组件…") { store.reviewUninstallPrerequisites() }
                                .buttonStyle(StudioGhostButton()).disabled(store.busy)
                        }
                    }
                    let extraLeftovers = store.activeUninstallLeftovers
                    if !extraLeftovers.isEmpty {
                        let extraBytes = extraLeftovers.reduce(Int64(0)) { $0 + $1.bytes }
                        SketchDisclosure("卸载后将同步清理的独占残留 · \(extraLeftovers.count) 项（\(byteText(extraBytes))，移至废纸篓）") {
                            ScrollView {
                                VStack(alignment: .leading, spacing: 6) {
                                    ForEach(extraLeftovers) { item in
                                        HStack(spacing: 8) {
                                            StudioBadge(text: item.locationTitle, tone: .accent)
                                            Text(item.path)
                                                .font(SketchFont.mono(10.5))
                                                .foregroundColor(palette.ink)
                                                .lineLimit(1)
                                                .truncationMode(.middle)
                                            Spacer()
                                            Text(byteText(item.bytes))
                                                .font(SketchFont.mono(10.5))
                                                .foregroundColor(palette.secondary)
                                        }
                                    }
                                }.frame(maxWidth: .infinity, alignment: .leading)
                            }.frame(maxHeight: 140)
                        }
                        .font(SketchFont.body(12.5))
                        .padding(.horizontal, 12).padding(.vertical, 8)
                        .studioCard(cornerRadius: 11)
                    }
                    CandidateList(report: report, showsCategorySidebar: false).environmentObject(store)
                } else {
                    VStack(spacing: 14) {
                        Spacer()
                        OrbitalSweepScanner(active: store.busy, size: 126, accent: palette.accent, centerSymbol: "square.grid.2x2")
                        Text(store.busy ? "正在核对应用主体与关联数据…" : "查看卸载明细，核对应用主体与关联文件")
                            .font(SketchFont.body(15, weight: .medium)).foregroundColor(palette.ink)
                        Text("运行中、共享或归属不明的项目将自动保留。")
                            .font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
                        Spacer()
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .studioCard(cornerRadius: 13)
                }
            }
        } else {
            VStack(spacing: 16) {
                Spacer()
                OrbitalSweepScanner(active: false, size: 136, accent: palette.accent, centerSymbol: "square.grid.2x2")
                VStack(spacing: 6) {
                    Text("从左侧选择一个应用").font(SketchFont.body(21, weight: .semibold)).foregroundColor(palette.ink)
                    Text("支持完整卸载（可撤销）、一键重置恢复初始状态，以及精简多语言与多余架构。")
                        .font(SketchFont.body(13)).foregroundColor(palette.secondary)
                        .multilineTextAlignment(.center).frame(maxWidth: 380)
                }
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .studioCard(cornerRadius: 13)
        }
    }
    private func applicationContext(_ path: String) -> some View {
        let app = store.apps.first { $0.path == path }
        let enriched = store.enrichedApps[path]
        return HStack(alignment: .center, spacing: 12) {
            ApplicationIcon(path: path, size: 42)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 7) {
                    Text(app?.name ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent)
                        .font(SketchFont.body(17, weight: .semibold)).foregroundColor(palette.ink).lineLimit(1).truncationMode(.middle)
                    if let enriched {
                        StudioBadge(text: enriched.installSource.rawValue, tone: .accent)
                        if let ver = enriched.versionSummary {
                            Text(ver).font(SketchFont.mono(11)).foregroundColor(palette.secondary)
                        }
                        if enriched.bytes > 0 {
                            Text(byteText(enriched.bytes)).font(SketchFont.mono(11.5)).foregroundColor(palette.secondary)
                        }
                        if enriched.isUnusedOver90Days {
                            StudioBadge(text: "超 90 天未用", tone: .warning)
                        }
                    }
                    if let app, !app.isInStandardApplicationsFolder {
                        StudioBadge(text: "非标准目录副本", tone: .warning)
                    }
                    Spacer(minLength: 4)
                    if app?.protectedReason == nil {
                        Button("重置应用") { showResetConfirm = true }
                            .buttonStyle(StudioSecondaryButton(compact: true))
                            .disabled(store.busy)
                            .help("保留 .app 本体，仅清理该应用的设置与缓存以恢复初始状态")
                        Button("精简瘦身…") { store.openOptimization() }
                            .buttonStyle(StudioSecondaryButton(compact: true))
                            .disabled(store.busy)
                    }
                }
                Text(path).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(path)
                if let identifier = app?.bundleIdentifier, !identifier.isEmpty {
                    let modText = enriched?.modifiedAt.map { " · 更新于 " + Self.shortDateFormatter.string(from: $0) } ?? ""
                    Text(identifier + modText).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary.opacity(0.85)).lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(identifier)
                }
                if let app, isDuplicateApplication(app) {
                    let count = duplicateCount(for: app)
                    Text(app.isInStandardApplicationsFolder
                         ? "本机存在 \(count) 个同标识副本；当前为「\(app.compactLocationLabel)」中的正式安装版，通常建议保留。"
                         : "本机存在 \(count) 个同标识副本；当前位于非标准目录（\(app.compactLocationLabel)），多为历史备份或回滚副本。")
                        .font(SketchFont.body(11.5))
                        .foregroundColor(app.isInStandardApplicationsFolder ? palette.accent : palette.warning)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let reason = app?.protectedReason { Text(reason).font(SketchFont.body(12)).foregroundColor(palette.secondary).fixedSize(horizontal: false, vertical: true) }
            }.frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .studioCard(cornerRadius: 13)
    }
    private static let shortDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()
    private var runningProcessBanner: some View {
        let procs = store.runningProcessesForSelectedApp
        let helpers = store.installedSystemHelpersForSelectedApp
        let title: String = {
            if !procs.isEmpty && !helpers.isEmpty {
                return "检测到 \(procs.count) 个运行中进程和 \(helpers.count) 个系统级后台组件，需先解除后才能卸载"
            } else if !helpers.isEmpty {
                return "检测到 \(helpers.count) 个系统级后台组件（需管理员授权移除），移除后即可一键卸载"
            } else {
                return "检测到 \(procs.count) 个应用进程正在运行，当前已暂停卸载"
            }
        }()
        let buttonTitle = !helpers.isEmpty ? "授权移除系统组件并解锁…" : "关停进程并解锁卸载…"
        return HStack(alignment: .center, spacing: 12) {
            Image(systemName: !helpers.isEmpty ? "lock.shield.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 16))
                .foregroundColor(palette.warning)
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(SketchFont.body(12.5, weight: .semibold))
                    .foregroundColor(palette.ink)
                if !procs.isEmpty {
                    let summary = procs.prefix(3).map { "\($0.name) (PID \($0.pid))" }.joined(separator: "、")
                        + (procs.count > 3 ? " 等 \(procs.count) 个进程" : "")
                    Text("运行中进程：\(summary)")
                        .font(SketchFont.mono(10.5))
                        .foregroundColor(palette.secondary)
                        .lineLimit(2)
                }
                if !helpers.isEmpty {
                    let helperSummary = helpers.map(\.label).joined(separator: "、")
                    Text("系统组件（/Library）：\(helperSummary)")
                        .font(SketchFont.mono(10.5))
                        .foregroundColor(palette.secondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 8)
            Button(buttonTitle) { showStopProcessesConfirm = true }
                .buttonStyle(PaperButton())
                .disabled(store.busy)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(palette.warning.opacity(0.10))
        .overlay(RoundedRectangle(cornerRadius: 12, style: .continuous).stroke(palette.warning.opacity(0.35), lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
    private func selectApplication(_ path: String) {
        guard !store.busy, !store.preparationRequired, store.workspace == .uninstall,
              store.selectedApp != path else { return }
        // A newly chosen app must never inherit another app's registered plan.
        store.closeUnusedDependencyReview()
        store.selectedApp = path; store.runningProcessesForSelectedApp = []; store.installedSystemHelpersForSelectedApp = []; store.pendingUninstallLeftovers = []; store.report = nil; store.plan = nil; store.combinedReview = nil
        store.selected.removeAll(); store.includeUserData = SweepStore.defaultIncludeUserData(for: store.workspace)
        store.retainedItems = []; store.retainedIssues = []; store.message = ""; store.error = false; store.completionNotice = nil
        store.scan()
    }
    private func scanFooter(for workspace: SweepStore.Workspace) -> some View {
        let candidates = workspace == .junk ? (store.overview?.candidates ?? []) : (store.report?.candidates ?? [])
        let selected = candidates.filter { store.selected.contains($0.id) }
        let bytes = selected.filter { $0.identity != nil }.reduce(Int64(0)) { $0 + $1.bytes }
        let unknown = selected.filter { $0.identity == nil }.count
        let hasScan = workspace == .junk ? store.overview != nil : store.report?.applicationPath == store.selectedApp && store.report != nil
        return HStack(spacing: 12) {
            if hasScan {
                Button("重新扫描") { store.scan() }.buttonStyle(StudioSecondaryButton(compact: true)).disabled(store.busy)
                Spacer(minLength: 4)
                let extraLeftovers = workspace == .uninstall ? store.activeUninstallLeftovers : []
                let extraBytes = extraLeftovers.reduce(Int64(0)) { $0 + $1.bytes }
                let mainSizeText = unknown == selected.count && unknown > 0 ? "体积未确认" : byteText(bytes) + (unknown > 0 ? " + 未确认" : "")
                let summaryText = extraLeftovers.isEmpty
                    ? "已选 \(selected.count) 项 · \(mainSizeText)"
                    : "已选 \(selected.count) 项（\(mainSizeText)）+ \(extraLeftovers.count) 项独占残留（\(byteText(extraBytes))）"
                VStack(alignment: .trailing, spacing: 2) {
                    Text(summaryText)
                        .font(SketchFont.body(13.5, weight: .semibold)).foregroundColor(palette.ink).monospacedDigit()
                    Text(workspace == .uninstall ? "应用主体移入恢复区，独占残留移至废纸篓，均支持撤销" : store.tierADisposition.title)
                        .font(SketchFont.body(11)).foregroundColor(palette.secondary)
                }
                if workspace == .junk && store.tierADisposition != .isolatedRecovery {
                    Button("立即清理") { store.executeDirectSmartCleanup() }
                        .buttonStyle(PaperButton()).disabled(!store.canReview || store.workspace != workspace)
                        .keyboardShortcut(.defaultAction)
                } else {
                    Button(workspace == .uninstall ? "核对卸载计划" : "核对清理计划") { store.review() }
                        .buttonStyle(PaperButton()).disabled(!store.canReview || store.workspace != workspace)
                        .keyboardShortcut(.defaultAction)
                }
            } else {
                Text(workspace == .uninstall ? "选择应用后先查看明细，确认后再决定处理范围" : "扫描纯只读，不会自动移动或删除任何文件")
                    .font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
                Spacer(minLength: 4)
                Button(workspace == .uninstall ? "查看卸载明细" : "开始扫描系统垃圾") { store.scan() }
                    .buttonStyle(PaperButton()).disabled(store.busy || store.workspace != workspace || (workspace == .uninstall && store.selectedApp == nil))
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .studioCard(cornerRadius: 12)
    }
    private var recoveryWorkspace: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: "clock.arrow.circlepath").font(.system(size: 16)).foregroundColor(palette.accent)
                Text("应用卸载、偏好设置与个人资料会安全隔离在此恢复区，支持随时一键还原或手动清空释放空间。")
                    .font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
                Spacer()
                Button("刷新记录") { store.loadRecovery() }.buttonStyle(StudioSecondaryButton(compact: true)).disabled(store.busy)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .studioCard(cornerRadius: 12)

            OptimizationRecoverySection().environmentObject(store)

            if store.recoveryRows.isEmpty && store.optimizationHistory.isEmpty {
                VStack(spacing: 16) {
                    Spacer()
                    OrbitalSweepScanner(active: store.busy, size: 138, accent: palette.accent, centerSymbol: "clock.arrow.circlepath")
                    Text(store.busy ? "正在读取恢复记录…" : "恢复区当前为空")
                        .font(SketchFont.body(20, weight: .semibold)).foregroundColor(palette.ink)
                    Text("常规缓存清理直接释放空间；高风险的应用卸载与偏好处理会自动备份在此。")
                        .font(SketchFont.body(13)).foregroundColor(palette.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if !store.recoveryRows.isEmpty {
                HStack(alignment: .top, spacing: 12) {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 8) {
                            ForEach(store.recoveryRows) { row in
                                let batch = row.summary
                                let isSelected = store.selectedBatch == row.id
                                Button {
                                    store.selectRecovery(row.id)
                                } label: {
                                    VStack(alignment: .leading, spacing: 6) {
                                        HStack {
                                            Text(row.origin.title).font(SketchFont.body(13.5, weight: .semibold)).foregroundColor(palette.ink)
                                            if store.recentRecovery.contains(where: { $0.id == row.id }) {
                                                StudioBadge(text: "最近", tone: .accent)
                                            }
                                            Spacer()
                                            StudioBadge(text: batch.status.title, tone: batch.status == .isolated ? .accent : .neutral)
                                        }
                                        HStack {
                                            Text(batch.createdAt, style: .date)
                                            Text(batch.createdAt, style: .time)
                                            Spacer()
                                            Text(batch.hasUnconfirmedObjects ? "体积未确认" : byteText(batch.isolatedBytes))
                                                .font(SketchFont.mono(11.5))
                                        }
                                        .font(SketchFont.body(11.5)).foregroundColor(palette.secondary)
                                        if let issue = batch.issue {
                                            Text(issue).font(SketchFont.body(11.5)).foregroundColor(palette.warning)
                                        }
                                    }
                                    .padding(12)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .studioCard(cornerRadius: 11, highlighted: isSelected, interactive: true)
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(2)
                    }
                    .frame(maxWidth: .infinity)

                    if let batch = store.currentBatch {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack {
                                Text("批次明细（\(batch.entries.count) 项）").font(SketchFont.body(14, weight: .semibold)).foregroundColor(palette.ink)
                                Spacer()
                                StudioBadge(text: batch.status.title, tone: .accent)
                            }
                            if batch.hasIndependentBackups {
                                Text("独立备份共 \(byteText(batch.independentBackupBytes))" + (batch.backedUpPreferenceCount > 0 ? "，含 \(batch.backedUpPreferenceCount) 项应用设置副本。" : "。"))
                                    .font(SketchFont.body(12)).foregroundColor(palette.secondary)
                            }
                            ScrollView {
                                LazyVStack(alignment: .leading, spacing: 8) {
                                    ForEach(batch.entries) { entry in
                                        VStack(alignment: .leading, spacing: 3) {
                                            Text(entry.original.path).font(SketchFont.mono(11)).foregroundColor(palette.ink).textSelection(.enabled)
                                            Text(entry.message ?? entry.state.title).font(SketchFont.body(11)).foregroundColor(palette.secondary)
                                        }
                                        .padding(8)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(palette.linen.opacity(0.65))
                                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                                    }
                                }
                            }
                        }
                        .padding(14)
                        .frame(width: 340, alignment: .topLeading)
                        .studioCard(cornerRadius: 13)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            if !store.recoveryIssues.isEmpty {
                SketchDisclosure("未确认的恢复范围") { ForEach(Array(store.recoveryIssues.enumerated()),id:\.offset) { _,issue in Text(issue).font(SketchFont.body(12.5)).textSelection(.enabled) } }
            }
            if !store.pendingRuns.isEmpty {
                SketchDisclosure("未完成的组合操作") {
                    ForEach(store.pendingRuns) { run in
                        VStack(alignment:.leading,spacing:5) {
                            Text(run.id.uuidString).font(SketchFont.mono(11))
                            Text(run.issue ?? "上次操作未结束，请核对各来源批次。不会自动继续清理。")
                            ForEach(Array(run.entries.enumerated()),id:\.offset) { _,entry in
                                Text(entry.source.title + " · " + (entry.batchID?.uuidString ?? "批次结果未确认"))
                                    .font(SketchFont.mono(11)).textSelection(.enabled)
                            }
                        }
                    }
                }
            }
            if store.nextUserCursor != nil || store.nextSystemCursor != nil || store.currentBatch != nil {
                HStack(spacing: 10) {
                    if store.nextUserCursor != nil { Button("更多用户批次") { store.loadMoreRecovery(.user) }.buttonStyle(StudioSecondaryButton(compact: true)).disabled(store.busy) }
                    if store.nextSystemCursor != nil { Button("更多系统批次") { store.loadMoreRecovery(.system) }.buttonStyle(StudioSecondaryButton(compact: true)).disabled(store.busy) }
                    Spacer()
                    if let batch = store.currentBatch {
                        if batch.canPurge {
                            Button(batch.status == .isolated ? "永久清空…" : "清空恢复副本…") { store.requestPurge() }
                                .buttonStyle(StudioSecondaryButton(compact: true, destructive: true))
                                .disabled(store.busy || !store.recoveryExecutionAvailable)
                        }
                        if batch.status != .restored && batch.status != .purged && batch.status != .rolledBack && batch.status != .partiallyRestored {
                            Button("撤销此批次") { store.restore() }
                                .buttonStyle(PaperButton())
                                .disabled(store.busy || !store.recoveryExecutionAvailable || batch.previewOnlyReason != nil)
                        }
                    }
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .studioCard(cornerRadius: 12)
            }
        }
    }
}

/// Sleek floating toast notification with checkmark icon and studio card elevation.
private struct CompletionNotice: View {
    let text: String
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var visible = false
    var body: some View {
        let palette = PaperPalette(scheme:scheme)
        HStack(spacing: 8) {
            Image(systemName: "checkmark.circle.fill")
                .font(.system(size: 15, weight: .semibold))
                .foregroundColor(palette.accent)
            Text(text).font(SketchFont.body(13.5, weight: .medium)).foregroundColor(palette.ink)
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
        .studioCard(cornerRadius: 11, highlighted: true)
        .opacity(visible ? 1 : 0)
        .offset(y: visible ? 0 : -8)
        .accessibilityHidden(!visible)
        .task(id:text) {
            withAnimation(reduceMotion ? nil : .spring(response: 0.36, dampingFraction: 0.82)) { visible = true }
            do { try await Task.sleep(nanoseconds:5_000_000_000) } catch { return }
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.45)) { visible = false }
        }
    }
}
