import AppKit
import SwiftUI
import AppSweepCore

@MainActor
struct PreferencesView: View {
    let onOpenIgnores: () -> Void
    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @AppStorage("appearance") private var appearance = "system"
    @AppStorage("accessSettingsRequested") private var settingsRequested = false
    @State private var menuBarMetrics: [MenuBarMetric] = MenuBarPreferences.loadMetrics()
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    private var appVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "3.2.1"
    }

    private var buildNumber: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "68"
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                cleanupDispositionCard
                menuBarMetricsCard
                permissionsAndIgnoresCard
                appearanceAndGeneralCard
                footerRow
            }
            .padding(2)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear {
            menuBarMetrics = MenuBarPreferences.loadMetrics()
            store.checkPreparation()
            store.loadIgnores()
        }
        .onReceive(NotificationCenter.default.publisher(for: MenuBarPreferences.changedNotification)) { _ in
            menuBarMetrics = MenuBarPreferences.loadMetrics()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.checkPreparation()
        }
    }

    // MARK: - 1. 清理策略

    private var cleanupDispositionCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Text("缓存清理方式")
                    .font(SketchFont.body(14.5, weight: .semibold))
                    .foregroundColor(palette.ink)
                Spacer()
                StudioBadge(text: "适用于可重建缓存", tone: .neutral)
            }

            HStack(spacing: 10) {
                dispositionOption(
                    .directDelete,
                    title: "直接删除（推荐）",
                    detail: "释放空间最快，适用于可自动重建的系统与应用缓存",
                    symbol: "trash.slash"
                )
                dispositionOption(
                    .moveToTrash,
                    title: "移至系统废纸篓",
                    detail: "进入系统废纸篓，清倒前可随时在访达中放回",
                    symbol: "trash"
                )
                dispositionOption(
                    .isolatedRecovery,
                    title: "移入恢复区",
                    detail: "隔离保存至恢复区，支持在应用内一键还原",
                    symbol: "clock.arrow.circlepath"
                )
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .studioCard(cornerRadius: 13)
    }

    private func dispositionOption(
        _ value: CleanupDisposition,
        title: String,
        detail: String,
        symbol: String
    ) -> some View {
        let selected = store.tierADisposition == value
        return Button {
            withAnimation(.spring(response: 0.24, dampingFraction: 0.84)) {
                store.tierADisposition = value
            }
        } label: {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 7) {
                    Image(systemName: symbol)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundColor(selected ? palette.accent : palette.secondary)
                    Text(title)
                        .font(SketchFont.body(13, weight: .semibold))
                        .foregroundColor(palette.ink)
                        .lineLimit(1)
                    Spacer(minLength: 4)
                    if selected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 14))
                            .foregroundColor(palette.accent)
                    }
                }
                Text(detail)
                    .font(SketchFont.body(11.5))
                    .foregroundColor(palette.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(selected ? palette.sage.opacity(scheme == .dark ? 0.55 : 0.72) : palette.linen.opacity(0.62))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .stroke(selected ? palette.accent.opacity(0.65) : palette.line, lineWidth: selected ? 1.25 : 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(store.busy)
    }

    // MARK: - 2. 菜单栏状态指标

    private var menuBarMetricsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Text("菜单栏状态指标")
                    .font(SketchFont.body(14.5, weight: .semibold))
                    .foregroundColor(palette.ink)
                Spacer()
                StudioBadge(
                    text: menuBarMetrics.isEmpty ? "极简图标模式" : "已选 \(menuBarMetrics.count) 项 · 实时生效",
                    tone: menuBarMetrics.isEmpty ? .neutral : .accent
                )
            }

            Text("选择需要常驻显示在顶部菜单栏图标旁的系统实时状态，支持连续多选或恢复为仅显示图标。")
                .font(SketchFont.body(12.5))
                .foregroundColor(palette.secondary)

            LazyVGrid(columns: [GridItem(.adaptive(minimum: 165), spacing: 10)], spacing: 10) {
                metricToggleTile(
                    title: "仅显示图标（极简）",
                    symbol: "sparkles",
                    selected: menuBarMetrics.isEmpty
                ) {
                    menuBarMetrics = MenuBarPreferences.clearAll()
                }
                metricToggleTile(
                    title: "空闲磁盘空间",
                    symbol: "internaldrive",
                    selected: menuBarMetrics.contains(.diskFree)
                ) {
                    menuBarMetrics = MenuBarPreferences.toggle(.diskFree)
                }
                metricToggleTile(
                    title: "内存占用百分比",
                    symbol: "memorychip",
                    selected: menuBarMetrics.contains(.memoryPercent)
                ) {
                    menuBarMetrics = MenuBarPreferences.toggle(.memoryPercent)
                }
                metricToggleTile(
                    title: "CPU 负载百分比",
                    symbol: "cpu",
                    selected: menuBarMetrics.contains(.cpuPercent)
                ) {
                    menuBarMetrics = MenuBarPreferences.toggle(.cpuPercent)
                }
                metricToggleTile(
                    title: "实时网络速率",
                    symbol: "arrow.up.arrow.down",
                    selected: menuBarMetrics.contains(.networkSpeed)
                ) {
                    menuBarMetrics = MenuBarPreferences.toggle(.networkSpeed)
                }
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .studioCard(cornerRadius: 13)
    }

    private func metricToggleTile(
        title: String,
        symbol: String,
        selected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        Button {
            withAnimation(.spring(response: 0.22, dampingFraction: 0.85)) {
                action()
            }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(selected ? palette.accent : palette.secondary)
                    .frame(width: 16)
                Text(title)
                    .font(SketchFont.body(12.5, weight: selected ? .semibold : .medium))
                    .foregroundColor(palette.ink)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 13.5))
                    .foregroundColor(selected ? palette.accent : palette.line)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9.5)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(selected ? palette.sage.opacity(scheme == .dark ? 0.55 : 0.72) : palette.linen.opacity(0.62))
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .stroke(selected ? palette.accent.opacity(0.6) : palette.line, lineWidth: selected ? 1.2 : 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // MARK: - 3. 磁盘权限与保留列表

    private var permissionsAndIgnoresCard: some View {
        let systemResult = store.accessReadiness.evidence.first { $0.scope == .system }?.result
        return VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("完全磁盘访问权限")
                            .font(SketchFont.body(14.5, weight: .semibold))
                            .foregroundColor(palette.ink)
                        StudioBadge(
                            text: store.hasFullDiskAccess ? "已就绪" : "待授权",
                            tone: store.hasFullDiskAccess ? .accent : .warning
                        )
                    }
                    Text(store.hasFullDiskAccess
                        ? "已具备完整用户目录与废纸篓访问权限，扫描和清理无需逐目录弹窗。"
                        : "授权后可一次覆盖桌面、文稿、下载与废纸篓等受保护目录，避免反复弹出系统授权框。")
                        .font(SketchFont.body(12))
                        .foregroundColor(palette.secondary)
                }
                Spacer(minLength: 12)
                HStack(spacing: 8) {
                    if !store.hasFullDiskAccess {
                        Button("打开系统设置") {
                            settingsRequested = true
                            store.openPrivacySettings()
                        }
                        .buttonStyle(PaperButton(compact: true))
                        .disabled(store.checkingAccess)
                        Button("重新核对") {
                            store.checkPreparation()
                        }
                        .buttonStyle(StudioSecondaryButton(compact: true))
                        .disabled(store.checkingAccess)
                    } else {
                        Button("打开系统设置") {
                            store.openPrivacySettings()
                        }
                        .buttonStyle(StudioSecondaryButton(compact: true))
                        Button("在访达中定位") {
                            store.revealAppInFinder()
                        }
                        .buttonStyle(StudioGhostButton())
                    }
                }
            }

            Rectangle().fill(palette.line).frame(height: 1)

            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text("保留列表")
                            .font(SketchFont.body(14, weight: .semibold))
                            .foregroundColor(palette.ink)
                        let ignoreCount = (store.ignoreList?.paths.count ?? 0) + (store.ignoreList?.categories.count ?? 0)
                        StudioBadge(
                            text: ignoreCount == 0 ? "暂无规则" : "\(ignoreCount) 条规则",
                            tone: .neutral
                        )
                    }
                    Text("加入保留列表的应用或目录在后续扫描与清理中都会自动跳过。")
                        .font(SketchFont.body(12))
                        .foregroundColor(palette.secondary)
                }
                Spacer(minLength: 12)
                Button("管理保留列表…") {
                    store.loadIgnores()
                    onOpenIgnores()
                }
                .buttonStyle(StudioSecondaryButton(compact: true))
                .disabled(store.busy)
            }

            Rectangle().fill(palette.line).frame(height: 1)

            SketchDisclosure("可选系统清理服务（高级）") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(spacing: 8) {
                        Text("当前状态")
                            .font(SketchFont.body(12.5, weight: .medium))
                            .foregroundColor(palette.ink)
                        StudioBadge(
                            text: systemResult == .readable ? "已启用" : "未启用（不影响日常使用）",
                            tone: systemResult == .readable ? .accent : .neutral
                        )
                    }
                    Text("不安装系统守护进程即可完成所有用户目录、开发缓存与应用卸载清理，也不会注册任何开机后台服务。仅需清理 /Library/Caches 等 root 系统目录时，才需要配套服务安装包。")
                        .font(SketchFont.body(12))
                        .foregroundColor(palette.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: 8) {
                        Button("选择配套服务安装包…") {
                            store.chooseServiceInstaller()
                        }
                        .buttonStyle(StudioSecondaryButton(compact: true))
                        .disabled(store.checkingAccess)
                        if !store.accessMessage.isEmpty {
                            Text(store.accessMessage)
                                .font(SketchFont.body(12))
                                .foregroundColor(palette.secondary)
                        }
                    }
                }
                .padding(.top, 4)
            }
            .font(SketchFont.body(13, weight: .medium))
            .foregroundColor(palette.secondary)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .studioCard(cornerRadius: 13)
    }

    // MARK: - 4. 外观与常规

    private var appearanceAndGeneralCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("外观主题")
                        .font(SketchFont.body(14.5, weight: .semibold))
                        .foregroundColor(palette.ink)
                    Text("切换应用界面的配色风格，立即生效。")
                        .font(SketchFont.body(12))
                        .foregroundColor(palette.secondary)
                }
                Spacer(minLength: 12)
                HStack(spacing: 6) {
                    appearancePill("light", title: "浅色", symbol: "sun.max")
                    appearancePill("dark", title: "深色", symbol: "moon")
                    appearancePill("system", title: "跟随系统", symbol: "circle.lefthalf.filled")
                }
            }

            Rectangle().fill(palette.line).frame(height: 1)

            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("废纸篓卸载残留监听")
                        .font(SketchFont.body(14, weight: .semibold))
                        .foregroundColor(palette.ink)
                    Text("当你将 .app 拖入废纸篓时，自动检测并提示一键清理其缓存与配置残留。")
                        .font(SketchFont.body(12))
                        .foregroundColor(palette.secondary)
                }
                Spacer(minLength: 12)
                Toggle("", isOn: $store.trashSentinelEnabled)
                    .labelsHidden()
                    .toggleStyle(.switch)
            }

            Rectangle().fill(palette.line).frame(height: 1)

            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    Text("开机自动启动")
                        .font(SketchFont.body(14, weight: .semibold))
                        .foregroundColor(palette.ink)
                    Text("不注册登录项与系统后台守护进程，仅在你手动打开 App Sweep 时运行。")
                        .font(SketchFont.body(12))
                        .foregroundColor(palette.secondary)
                }
                Spacer(minLength: 12)
                StudioBadge(text: "已关闭", tone: .neutral)
            }
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .studioCard(cornerRadius: 13)
    }

    private func appearancePill(_ key: String, title: String, symbol: String) -> some View {
        let selected = appearance == key
        return Button {
            withAnimation(.spring(response: 0.22, dampingFraction: 0.85)) {
                appearance = key
            }
        } label: {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.system(size: 12, weight: .medium))
                Text(title)
                    .font(SketchFont.body(12.5, weight: selected ? .semibold : .medium))
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 6.5)
            .foregroundColor(selected ? palette.onAccent : palette.ink)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(selected ? palette.accent : palette.linen)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .stroke(selected ? palette.accent : palette.line, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - 底部状态栏

    private var footerRow: some View {
        HStack(spacing: 10) {
            Text("App Sweep v\(appVersion) (Build \(buildNumber)) · 纯本地运行 · 零遥测")
                .font(SketchFont.mono(11.5))
                .foregroundColor(palette.secondary)
            Spacer()
            Button("退出 App Sweep (⌘Q)") {
                NSApp.terminate(nil)
            }
            .buttonStyle(StudioSecondaryButton(compact: true, destructive: true))
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .studioCard(cornerRadius: 11)
    }
}
