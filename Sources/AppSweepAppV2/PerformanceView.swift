import SwiftUI
import AppKit
import AppSweepCore

@MainActor
struct PerformanceView: View {
    enum Tab: String, CaseIterable, Identifiable {
        case maintenance = "系统维护任务"
        case background = "后台与登录项"
        case extensions = "系统与浏览器扩展"
        var id: String { rawValue }
    }

    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @State private var tab: Tab = .maintenance
    @State private var selectedTasks = Set(MaintenanceTaskID.allCases.filter(\.recommendedByDefault))
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                StudioSegmentedControl(
                    selection: $tab,
                    options: Tab.allCases.map { .init(value: $0, title: $0.rawValue) }
                )
                Spacer()
                if store.performanceBusy || store.extensionsBusy {
                    ProgressView().controlSize(.small)
                    Text("正在刷新…").font(SketchFont.body(12)).foregroundColor(palette.secondary)
                } else {
                    Button("刷新状态") {
                        if tab == .extensions { store.refreshExtensions() } else { store.refreshPerformance() }
                    }.buttonStyle(StudioSecondaryButton(compact: true))
                }
            }

            Group {
                if tab == .maintenance {
                    maintenanceSection
                } else if tab == .background {
                    backgroundItemsSection
                } else {
                    extensionsSection
                }
            }
            .id(tab)
            .transition(.opacity.combined(with: .offset(y: 6)))
            .animation(.spring(response: 0.28, dampingFraction: 0.86), value: tab)
        }
        .onAppear {
            if store.backgroundItems.isEmpty && !store.performanceBusy {
                store.refreshPerformance()
            }
        }
        .onChange(of: tab) { newTab in
            if newTab == .extensions && store.systemExtensions.isEmpty && !store.extensionsBusy {
                store.refreshExtensions()
            }
        }
    }

    private var maintenanceSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let snap = store.localSnapshots {
                HStack(spacing: 10) {
                    Image(systemName: "clock.arrow.circlepath").foregroundColor(palette.accent)
                    Text("当前本地 Time Machine APFS 快照：\(snap.count) 个")
                        .font(SketchFont.body(13, weight: .medium)).foregroundColor(palette.ink)
                    Spacer()
                }
                .padding(.horizontal, 14).padding(.vertical, 10)
                .studioCard(cornerRadius: 11, highlighted: true)
            }

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(MaintenanceTaskID.allCases) { task in
                        let result = store.maintenanceResults.first { $0.id == task }
                        HStack(alignment: .top, spacing: 10) {
                            Toggle("", isOn: Binding(
                                get: { selectedTasks.contains(task) },
                                set: { if $0 { selectedTasks.insert(task) } else { selectedTasks.remove(task) } }
                            ))
                            .toggleStyle(SketchCheckbox()).labelsHidden()
                            VStack(alignment: .leading, spacing: 3) {
                                Text(task.title).font(SketchFont.body(13.5, weight: .semibold)).foregroundColor(palette.ink)
                                Text(task.subtitle).font(SketchFont.body(12)).foregroundColor(palette.secondary)
                                if let result {
                                    Text((result.succeeded ? "✓ " : "✗ ") + result.summary)
                                        .font(SketchFont.body(12, weight: .medium))
                                        .foregroundColor(result.succeeded ? palette.accent : palette.dangerText)
                                        .padding(.top, 2)
                                }
                            }
                            Spacer()
                        }
                        .padding(12)
                        .studioCard(cornerRadius: 11, highlighted: selectedTasks.contains(task))
                    }
                }
                .padding(2)
            }

            HStack {
                Text("已选择 \(selectedTasks.count) 项维护任务").font(SketchFont.body(13)).foregroundColor(palette.secondary)
                Spacer()
                Button("运行所选维护任务") {
                    let ordered = MaintenanceTaskID.allCases.filter { selectedTasks.contains($0) }
                    store.runMaintenanceTasks(ordered)
                }
                .buttonStyle(PaperButton())
                .disabled(selectedTasks.isEmpty || store.performanceBusy)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .studioCard(cornerRadius: 12)
        }
    }

    private var backgroundItemsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("共检测到 \(store.backgroundItems.count) 个持久化启动项（用户代理支持直接启停或移除；系统级代理只读保护）。")
                .font(SketchFont.body(12)).foregroundColor(palette.secondary)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(store.backgroundItems) { item in
                        HStack(alignment: .center, spacing: 10) {
                            Image(systemName: item.executableExists ? (item.isLoaded ? "bolt.circle.fill" : "pause.circle") : "exclamationmark.triangle.fill")
                                .foregroundColor(!item.executableExists ? palette.warning : (item.isLoaded ? palette.accent : palette.secondary))
                                .font(.system(size: 18))
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(item.label).font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink).lineLimit(1)
                                    StudioBadge(text: item.statusSummary, tone: item.executableExists ? .accent : .caution)
                                    if !item.isSigned && item.executableExists {
                                        StudioBadge(text: "未签名", tone: .warning)
                                    }
                                }
                                Text(item.plistPath).font(SketchFont.mono(10)).foregroundColor(palette.secondary).lineLimit(1).truncationMode(.middle)
                                if let exec = item.executablePath {
                                    Text("程序：\(exec)").font(SketchFont.mono(10)).foregroundColor(palette.secondary.opacity(0.85)).lineLimit(1).truncationMode(.middle)
                                }
                            }
                            Spacer()
                            if item.isUserEditable {
                                Button(item.isLoaded ? "停用" : "启用") {
                                    store.toggleBackgroundItem(item, enable: !item.isLoaded)
                                }
                                .buttonStyle(StudioSecondaryButton(compact: true))
                                .disabled(store.performanceBusy)

                                Button("移除") {
                                    store.removeBackgroundItem(item)
                                }
                                .buttonStyle(StudioGhostButton(destructive: true))
                                .disabled(store.performanceBusy)
                            }
                            Button {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.plistPath)])
                            } label: { Image(systemName: "magnifyingglass.circle").foregroundColor(palette.secondary) }
                            .buttonStyle(.plain)
                        }
                        .padding(11)
                        .studioCard(cornerRadius: 11)
                    }
                }
                .padding(2)
            }
        }
    }

    private var extensionsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("共发现 \(store.systemExtensions.count) 个浏览器扩展、QuickLook/Spotlight 插件与应用扩展（用户级扩展支持安全移入废纸篓，系统级扩展只读保护）。")
                .font(SketchFont.body(12)).foregroundColor(palette.secondary)
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(store.systemExtensions) { ext in
                        HStack(alignment: .center, spacing: 10) {
                            Image(systemName: ext.kind == .browserExtension ? "puzzlepiece.extension.fill" : "shippingbox.fill")
                                .foregroundColor(ext.canRemove ? palette.accent : palette.secondary)
                                .font(.system(size: 16))
                                .frame(width: 28, height: 28)
                                .background(ext.canRemove ? palette.sage : palette.linen)
                                .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(ext.name).font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink).lineLimit(1)
                                    StudioBadge(text: ext.kind.rawValue, tone: ext.canRemove ? .accent : .neutral)
                                    Text("\(ext.hostName) · v\(ext.version)").font(SketchFont.body(11)).foregroundColor(palette.secondary)
                                }
                                Text(ext.detail).font(SketchFont.body(11)).foregroundColor(palette.secondary).lineLimit(1)
                                Text(ext.path).font(SketchFont.mono(10)).foregroundColor(palette.secondary.opacity(0.85)).lineLimit(1).truncationMode(.middle)
                            }
                            Spacer()
                            if ext.bytes > 0 {
                                Text(byteText(ext.bytes)).font(SketchFont.mono(11.5)).foregroundColor(palette.secondary)
                            }
                            if ext.canRemove {
                                Button("移至废纸篓") { store.removeExtension(ext) }
                                    .buttonStyle(StudioSecondaryButton(compact: true))
                                    .disabled(store.extensionsBusy)
                            }
                            Button {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: ext.path)])
                            } label: { Image(systemName: "magnifyingglass.circle").foregroundColor(palette.secondary) }
                            .buttonStyle(.plain)
                        }
                        .padding(11)
                        .studioCard(cornerRadius: 11)
                    }
                }
                .padding(2)
            }
        }
    }
}
