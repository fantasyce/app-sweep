import SwiftUI
import AppSweepCore

@MainActor
struct AccessOnboardingView: View {
    let continueToWorkspace: () -> Void
    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @AppStorage("accessSettingsRequested") private var settingsRequested = false
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            HStack(spacing: 10) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 28, height: 28)
                    .clipShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
                Text("App Sweep").font(SketchFont.body(17, weight: .semibold)).foregroundColor(palette.ink)
            }
            .padding(.top, 12)

            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("一次性授予完全磁盘访问权限").font(SketchFont.body(24, weight: .semibold)).foregroundColor(palette.ink)
                        Text("开启后即可一次覆盖所有清理目录，无需再为桌面、文稿、下载或废纸篓逐个点击系统弹窗；所有扫描纯本地运行，清理前由你确认。")
                            .font(SketchFont.body(13.5)).foregroundColor(palette.secondary)
                    }

                    VStack(alignment: .leading, spacing: 14) {
                        status("完全磁盘访问权限（必选，免逐目录弹窗）", scope: .user)
                        Rectangle().fill(palette.line).frame(height: 1)
                        status("可选系统清理服务", scope: .system)
                    }
                    .padding(18)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .studioCard(cornerRadius: 13)

                    HStack(spacing: 10) {
                        Button("打开完全磁盘访问设置") {
                            settingsRequested = true
                            store.openPrivacySettings()
                        }.buttonStyle(PaperButton()).disabled(store.checkingAccess)

                        Button("在访达中定位 App Sweep") {
                            store.revealAppInFinder()
                        }.buttonStyle(StudioSecondaryButton())

                        if !store.hasFullDiskAccess {
                            Button("重新核对") { store.checkPreparation() }
                                .buttonStyle(StudioGhostButton())
                                .disabled(store.checkingAccess)
                        }
                    }

                    Text(settingsRequested
                        ? "在系统设置中勾选（或从访达拖入）App Sweep 并按提示重启后即可永久免逐目录弹窗。"
                        : "若刚更新过本地构建版本，请先在列表中取消勾选再重新勾选（或删除旧项后拖入最新版 App Sweep）。")
                        .font(SketchFont.body(12.5)).foregroundColor(palette.secondary)

                    SketchDisclosure("安装或修复可选系统清理服务") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("如需覆盖 /Library/Caches 等系统目录，可打开同批次构建的 App-Sweep-System-Service-3.2.1.pkg 完成安装认证，然后返回核对。")
                                .fixedSize(horizontal: false, vertical: true)
                            Button("选择配套服务安装包…") { store.chooseServiceInstaller() }
                                .buttonStyle(StudioSecondaryButton(compact: true)).disabled(store.checkingAccess)
                            if !store.accessMessage.isEmpty { Text(store.accessMessage) }
                        }.font(SketchFont.body(13)).foregroundColor(palette.secondary)
                    }

                    SketchDisclosure("访问范围与隐私说明") {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("完全磁盘访问仅用于只读扫描与受控清理，所有检测均纯本地运行、零遥测上传。")
                            Text(Bundle.main.bundleURL.path).font(SketchFont.mono(11.5)).textSelection(.enabled)
                            Text("如果系统设置列表中没有 App Sweep，点击“+”选择上述应用即可。")
                        }.font(SketchFont.body(13)).foregroundColor(palette.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 6)
            }

            HStack {
                Button("稍后设置，先进入使用") { finish() }.buttonStyle(StudioGhostButton()).disabled(store.checkingAccess)
                Spacer()
                if store.checkingAccess {
                    ProgressView().controlSize(.small)
                    Text("正在核对访问…").font(SketchFont.body(13)).foregroundColor(palette.secondary)
                } else if store.hasFullDiskAccess {
                    Button("进入 App Sweep") { finish() }.buttonStyle(PaperButton())
                } else {
                    Button("核对权限") { store.checkPreparation() }.buttonStyle(PaperButton())
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .studioCard(cornerRadius: 12)
        }
        .padding(32)
        .frame(maxWidth: 740, maxHeight: .infinity, alignment: .leading)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .font(SketchFont.body(14)).foregroundColor(palette.ink)
        .background(AmbientCanvasBackdrop(tint: palette.accent).ignoresSafeArea())
        .accentColor(palette.accent)
        .onAppear { store.checkPreparation() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            store.checkPreparation()
        }
    }

    private func finish() {
        settingsRequested = false
        store.finishPreparation()
        continueToWorkspace()
    }

    private func status(_ title: String, scope: AccessReadiness.Scope) -> some View {
        let result = store.accessReadiness.evidence.first { $0.scope == scope }?.result
        let text: String
        let tone: StudioBadge.Tone
        switch result {
        case .readable: text = "已就绪"; tone = .accent
        case .denied: text = "读取受限 · 请授权"; tone = .warning
        case .unavailable: text = "未启用（可选，不影响日常使用）"; tone = .neutral
        case .missing, .unknown: text = "待核对"; tone = .neutral
        case nil: text = "尚未核对"; tone = .neutral
        }
        return HStack {
            Text(title).font(SketchFont.body(13.5, weight: .medium)).foregroundColor(palette.ink)
            Spacer()
            StudioBadge(text: text, tone: tone)
        }.accessibilityElement(children: .combine)
    }
}
