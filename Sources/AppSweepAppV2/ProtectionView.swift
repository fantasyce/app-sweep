import SwiftUI
import AppKit
import AppSweepCore

@MainActor
struct ProtectionView: View {
    enum Tab: String, CaseIterable, Identifiable {
        case privacy = "隐私清理"
        case security = "启动项与签名自检"
        var id: String { rawValue }
    }

    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @State private var tab: Tab = .privacy
    @State private var selectedBrowserIDs = Set<UUID>()
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                StudioSegmentedControl(
                    selection: $tab,
                    options: Tab.allCases.map { .init(value: $0, title: $0.rawValue) }
                )
                Spacer()
                if store.protectionBusy {
                    ProgressView().controlSize(.small)
                    Text("正在自检隐私与签名…").font(SketchFont.body(12)).foregroundColor(palette.secondary)
                } else {
                    Button(store.privacyReport == nil ? "开始扫描" : "重新扫描") {
                        selectedBrowserIDs.removeAll()
                        store.scanProtection()
                    }
                    .buttonStyle(PaperButton(compact: true))
                }
            }

            if let report = store.privacyReport {
                Group {
                    if tab == .privacy {
                        privacySection(report)
                    } else {
                        securitySection(report)
                    }
                }
                .id(tab)
                .transition(.opacity.combined(with: .offset(y: 6)))
                .animation(.spring(response: 0.28, dampingFraction: 0.86), value: tab)
            } else {
                emptyHero
            }
        }
        .onAppear {
            if store.privacyReport == nil && !store.protectionBusy {
                store.scanProtection()
            }
        }
    }

    private func privacySection(_ report: PrivacyAuditReport) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if !report.recentListPaths.isEmpty {
                HStack(spacing: 10) {
                    Image(systemName: "clock.badge.xmark").font(.system(size: 16)).foregroundColor(palette.accent)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("系统最近打开的文稿与应用列表（\(report.recentListPaths.count) 项 · \(byteText(report.recentListBytes))）")
                            .font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink)
                        Text("清除 Finder 与应用「最近使用」菜单记录，不影响文件本身。").font(SketchFont.body(11)).foregroundColor(palette.secondary)
                    }
                    Spacer()
                    Button("清除最近记录") { store.clearRecentLists() }
                        .buttonStyle(StudioSecondaryButton(compact: true))
                        .disabled(store.protectionBusy)
                }
                .padding(12)
                .studioCard(cornerRadius: 11)
            }

            if report.browserItems.isEmpty {
                VStack {
                    Spacer()
                    Text("未发现可清理的浏览器隐私数据库（请确认已授予完全磁盘访问权限）。")
                        .font(SketchFont.body(13.5)).foregroundColor(palette.secondary)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .studioCard(cornerRadius: 13)
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        ForEach(report.browserItems) { item in
                            HStack(spacing: 10) {
                                Toggle("", isOn: Binding(
                                    get: { selectedBrowserIDs.contains(item.id) },
                                    set: { if $0 { selectedBrowserIDs.insert(item.id) } else { selectedBrowserIDs.remove(item.id) } }
                                ))
                                .toggleStyle(SketchCheckbox())
                                .labelsHidden()
                                .disabled(item.browserIsRunning)

                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text("\(item.browserName) · \(item.category.rawValue)")
                                            .font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink)
                                        StudioBadge(text: item.profileName, tone: .accent)
                                        if item.browserIsRunning {
                                            StudioBadge(text: "运行中，请先退出", tone: .warning)
                                        }
                                    }
                                    Text(item.path).font(SketchFont.mono(10)).foregroundColor(palette.secondary).lineLimit(1).truncationMode(.middle)
                                }
                                Spacer()
                                Text(byteText(item.bytes)).font(SketchFont.mono(12)).foregroundColor(palette.ink)
                            }
                            .padding(11)
                            .studioCard(cornerRadius: 11, highlighted: selectedBrowserIDs.contains(item.id))
                        }
                    }
                    .padding(2)
                }
            }

            HStack {
                Text("已勾选 \(selectedBrowserIDs.count) 项浏览器隐私数据（运行中的浏览器自动受保护）")
                    .font(SketchFont.body(12.5)).foregroundColor(palette.secondary)
                Spacer()
                Button("清理所选隐私记录") {
                    let chosen = report.browserItems.filter { selectedBrowserIDs.contains($0.id) }
                    selectedBrowserIDs.removeAll()
                    store.cleanBrowserPrivacy(chosen)
                }
                .buttonStyle(PaperButton())
                .disabled(selectedBrowserIDs.isEmpty || store.protectionBusy)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .studioCard(cornerRadius: 12)
        }
    }

    private func securitySection(_ report: PrivacyAuditReport) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                Image(systemName: report.warningCount == 0 ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .font(.system(size: 20))
                    .foregroundColor(report.warningCount == 0 ? palette.accent : palette.warning)
                VStack(alignment: .leading, spacing: 2) {
                    Text(report.warningCount == 0 ? "未发现高风险未签名持久化后台项" : "发现 \(report.warningCount) 项需要核对的持久化项")
                        .font(SketchFont.body(14, weight: .semibold)).foregroundColor(palette.ink)
                    Text("基于 Apple 代码签名校验、可疑脚本检测与 Crontab 路径审计（纯本地洁净检查，零遥测）。")
                        .font(SketchFont.body(12)).foregroundColor(palette.secondary)
                }
                Spacer()
            }
            .padding(13)
            .studioCard(cornerRadius: 12, highlighted: report.warningCount == 0)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    ForEach(report.securityFindings) { finding in
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: finding.severity == .warning ? "exclamationmark.triangle.fill" : "info.circle.fill")
                                .foregroundColor(finding.severity == .warning ? palette.warning : palette.accent)
                                .padding(.top, 2)
                            VStack(alignment: .leading, spacing: 3) {
                                HStack(spacing: 6) {
                                    Text(finding.title).font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink)
                                    StudioBadge(text: finding.category, tone: finding.severity == .warning ? .warning : .accent)
                                }
                                Text(finding.detail).font(SketchFont.body(12)).foregroundColor(palette.secondary)
                                Text(finding.path).font(SketchFont.mono(10)).foregroundColor(palette.secondary.opacity(0.85)).lineLimit(1).truncationMode(.middle)
                            }
                            Spacer()
                            Button {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: finding.path)])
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

    private var emptyHero: some View {
        VStack(spacing: 18) {
            Spacer()
            OrbitalSweepScanner(active: store.protectionBusy, size: 150, accent: palette.accent, centerSymbol: "shield.lefthalf.filled")
            VStack(spacing: 6) {
                Text(store.protectionBusy ? "正在自检隐私记录与持久化签名…" : "隐私与安全自检")
                    .font(SketchFont.body(25, weight: .semibold)).foregroundColor(palette.ink)
                Text("本地清理主流浏览器痕迹、最近打开列表，并审计持久化启动项、Crontab 与 Apple 代码签名完整性。")
                    .font(SketchFont.body(13.5)).foregroundColor(palette.secondary)
                    .multilineTextAlignment(.center).frame(maxWidth: 480)
            }
            Button(store.protectionBusy ? "正在扫描…" : "开始扫描") { store.scanProtection() }
                .buttonStyle(PaperButton())
                .disabled(store.protectionBusy)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
