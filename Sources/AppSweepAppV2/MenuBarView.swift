import SwiftUI
import AppKit
import AppSweepCore

// MARK: - Configurable Menu Bar Metrics (0, 1, or max 2 — Default: Clean Icon Only!)

enum MenuBarMetric: String, CaseIterable, Identifiable, Codable {
    case diskFree = "diskFree"
    case memoryPercent = "memoryPercent"
    case cpuPercent = "cpuPercent"
    case networkSpeed = "networkSpeed"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .diskFree: "空闲磁盘"
        case .memoryPercent: "内存占用"
        case .cpuPercent: "CPU 负载"
        case .networkSpeed: "网络速率"
        }
    }

    var shortHint: String {
        switch self {
        case .diskFree: "如 104G"
        case .memoryPercent: "如 62%"
        case .cpuPercent: "如 18%"
        case .networkSpeed: "如 ↓1.2M"
        }
    }

    var symbol: String {
        switch self {
        case .diskFree: "internaldrive"
        case .memoryPercent: "memorychip"
        case .cpuPercent: "cpu"
        case .networkSpeed: "arrow.up.arrow.down"
        }
    }

    func formatted(from snap: SystemTelemetrySnapshot) -> String {
        switch self {
        case .diskFree:
            let gb = Double(snap.diskAvailableBytes) / 1_000_000_000.0
            return gb >= 1000 ? String(format: "%.1fT", gb / 1000.0) : String(format: "%.0fG", gb)
        case .memoryPercent:
            return "\(Int(round(snap.memoryUsedRatio * 100)))%"
        case .cpuPercent:
            return "\(Int(round(snap.cpuUsagePercent)))%"
        case .networkSpeed:
            let down = snap.networkDownBytesPerSec
            let up = snap.networkUpBytesPerSec
            let peak = max(down, up)
            let arrow = down >= up ? "↓" : "↑"
            if peak >= 1_048_576 { return String(format: "%@%.1fM", arrow, peak / 1_048_576) }
            if peak >= 1024 { return String(format: "%@%.0fK", arrow, peak / 1024) }
            return "\(arrow)0K"
        }
    }
}

enum MenuBarPreferences {
    static let metricsKey = "menuBarDisplayMetricsV32"
    static let maxMetrics = 2
    static let changedNotification = Notification.Name("org.appsweep.menuBarMetricsChanged")

    /// Defaults to empty (`[]`) — ultra-clean icon-only appearance in macOS Menu Bar.
    static func loadMetrics() -> [MenuBarMetric] {
        guard let raw = UserDefaults.standard.stringArray(forKey: metricsKey) else { return [] }
        return Array(raw.compactMap(MenuBarMetric.init(rawValue:)).prefix(maxMetrics))
    }

    static func saveMetrics(_ metrics: [MenuBarMetric]) {
        let clamped = Array(metrics.prefix(maxMetrics))
        UserDefaults.standard.set(clamped.map(\.rawValue), forKey: metricsKey)
        NotificationCenter.default.post(name: changedNotification, object: nil)
    }

    static func toggle(_ metric: MenuBarMetric) -> [MenuBarMetric] {
        var list = loadMetrics()
        if let idx = list.firstIndex(of: metric) {
            list.remove(at: idx)
        } else {
            if list.count >= maxMetrics { list.removeFirst() }
            list.append(metric)
        }
        saveMetrics(list)
        return list
    }

    static func clearAll() -> [MenuBarMetric] {
        saveMetrics([])
        return []
    }
}

// MARK: - Native macOS Menu Bar Controller (Dynamic Auto-Sized Popover — Zero Excess Whitespace!)

@MainActor
final class MenuBarController: NSObject {
    private var statusItem: NSStatusItem?
    private let popover = NSPopover()
    private let telemetry = SystemTelemetryMonitor()
    private var timer: Timer?
    private let onOpenApp: (SweepStore.Workspace) -> Void
    private let onQuit: () -> Void
    private let hasVisibleMainWindow: () -> Bool
    let model = MenuBarViewModel()

    init(
        onOpenApp: @escaping (SweepStore.Workspace) -> Void,
        onQuit: @escaping () -> Void = { NSApp.terminate(nil) },
        hasVisibleMainWindow: @escaping () -> Bool = { false }
    ) {
        self.onOpenApp = onOpenApp
        self.onQuit = onQuit
        self.hasVisibleMainWindow = hasVisibleMainWindow
        super.init()
        popover.behavior = .transient
        popover.animates = true
        let hosting = NSHostingController(
            rootView: MenuBarPopoverView(
                model: model,
                onOpenApp: { [weak self] ws in
                    self?.popover.performClose(nil)
                    onOpenApp(ws)
                },
                onQuit: { [weak self] in
                    self?.popover.performClose(nil)
                    onQuit()
                },
                onHeightChange: { [weak self] newHeight in
                    guard let self else { return }
                    let clamped = max(240, min(580, ceil(newHeight)))
                    if abs(self.popover.contentSize.height - clamped) > 1 {
                        self.popover.contentSize = NSSize(width: 326, height: clamped)
                    }
                }
            )
        )
        if #available(macOS 13.0, *) {
            hosting.sizingOptions = [.preferredContentSize]
        }
        popover.contentViewController = hosting
        popover.contentSize = NSSize(width: 326, height: 368)
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(handleMetricsChanged),
            name: MenuBarPreferences.changedNotification,
            object: nil
        )
    }

    @objc private func handleMetricsChanged() {
        model.selectedMetrics = MenuBarPreferences.loadMetrics()
        applyStatusBarTitle()
        updatePollingCadence()
    }

    func setEnabled(_ enabled: Bool) {
        if enabled {
            guard statusItem == nil else { return }
            let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            if let button = item.button {
                button.image = AppSweepMark.menuBarTemplateImage(pointSize: 17)
                button.imagePosition = .imageOnly
                button.action = #selector(togglePopover(_:))
                button.target = self
                button.toolTip = "App Sweep"
            }
            statusItem = item
            model.selectedMetrics = MenuBarPreferences.loadMetrics()
            applyStatusBarTitle()
            updatePollingCadence()
        } else {
            timer?.invalidate(); timer = nil
            if let statusItem { NSStatusBar.system.removeStatusItem(statusItem) }
            statusItem = nil
            popover.performClose(nil)
        }
    }

    private func updatePollingCadence() {
        timer?.invalidate()
        timer = nil
        guard statusItem != nil else { return }
        if !model.selectedMetrics.isEmpty || popover.isShown {
            refresh(includeProcesses: popover.isShown)
            timer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    if self.popover.isShown || !self.model.selectedMetrics.isEmpty {
                        self.refresh(includeProcesses: self.popover.isShown)
                    } else {
                        self.timer?.invalidate(); self.timer = nil
                    }
                }
            }
        }
    }

    private func refresh(includeProcesses: Bool) {
        Task { [weak self] in
            guard let self else { return }
            let snap = await self.telemetry.sample(includeTopProcesses: includeProcesses)
            self.model.snapshot = snap
            self.applyStatusBarTitle()
        }
    }

    private func applyStatusBarTitle() {
        guard let btn = statusItem?.button else { return }
        let metrics = model.selectedMetrics
        guard !metrics.isEmpty else {
            btn.attributedTitle = NSAttributedString(string: "")
            btn.title = ""
            btn.imagePosition = .imageOnly
            return
        }
        guard let snap = model.snapshot else {
            btn.imagePosition = .imageOnly
            return
        }
        btn.imagePosition = .imageLeading

        if metrics.count == 1 {
            let text = " " + metrics[0].formatted(from: snap)
            let attrs: [NSAttributedString.Key: Any] = [
                .font: NSFont.monospacedDigitSystemFont(ofSize: 11.5, weight: .medium),
                .baselineOffset: 0.2
            ]
            btn.attributedTitle = NSAttributedString(string: text, attributes: attrs)
        } else {
            let line1 = metrics[0].formatted(from: snap)
            let line2 = metrics[1].formatted(from: snap)
            let para = NSMutableParagraphStyle()
            para.alignment = .right
            para.maximumLineHeight = 9.0
            para.minimumLineHeight = 9.0
            para.lineSpacing = 0.0
            let attrs: [NSAttributedString.Key: Any] = [
                .font: NSFont.monospacedDigitSystemFont(ofSize: 8.5, weight: .semibold),
                .paragraphStyle: para,
                .baselineOffset: -3.2
            ]
            btn.attributedTitle = NSAttributedString(string: " \(line1)\n \(line2)", attributes: attrs)
        }
    }

    @objc private func togglePopover(_ sender: AnyObject?) {
        guard let button = statusItem?.button else { return }
        if popover.isShown {
            popover.performClose(sender)
            updatePollingCadence()
        } else {
            refresh(includeProcesses: true)
            popover.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            // Focus ONLY the popover window — never raise or open the main window on menu bar click!
            if !hasVisibleMainWindow() {
                NSApp.activate(ignoringOtherApps: true)
            }
            popover.contentViewController?.view.window?.makeKey()
            updatePollingCadence()
        }
    }
}

@MainActor
final class MenuBarViewModel: ObservableObject {
    @Published var snapshot: SystemTelemetrySnapshot?
    @Published var selectedMetrics: [MenuBarMetric] = MenuBarPreferences.loadMetrics()

    func toggleMetric(_ metric: MenuBarMetric) {
        selectedMetrics = MenuBarPreferences.toggle(metric)
    }

    func clearMetrics() {
        selectedMetrics = MenuBarPreferences.clearAll()
    }
}

private struct PopoverHeightKey: PreferenceKey {
    static let defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = max(value, nextValue()) }
}

// MARK: - Tight, Zero-Waste Menu Bar Popover (Native Vibrancy + Dense Bento Telemetry)

struct MenuBarPopoverView: View {
    @ObservedObject var model: MenuBarViewModel
    let onOpenApp: (SweepStore.Workspace) -> Void
    let onQuit: () -> Void
    let onHeightChange: (CGFloat) -> Void
    @Environment(\.colorScheme) private var scheme
    @State private var showMetricSettings = false
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            // Compact Top Bar
            HStack(spacing: 7) {
                AppSweepMark(size: 16, accent: palette.accent)
                Text("App Sweep")
                    .font(SketchFont.body(13.5, weight: .semibold))
                    .foregroundColor(palette.ink)
                if !model.selectedMetrics.isEmpty {
                    StudioBadge(text: "\(model.selectedMetrics.count)/2 指标", tone: .accent)
                }
                Spacer()
                Button {
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.85)) {
                        showMetricSettings.toggle()
                    }
                } label: {
                    Image(systemName: "slider.horizontal.3")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(showMetricSettings ? palette.accent : palette.secondary)
                        .frame(width: 26, height: 24)
                        .background(showMetricSettings ? palette.sage : palette.linen.opacity(0.75))
                        .clipShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
                }
                .buttonStyle(.plain)
                .help("配置状态栏显示项（默认仅图标，最多 2 项）")

                Button {
                    onQuit()
                } label: {
                    Image(systemName: "power")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(palette.secondary)
                        .frame(width: 24, height: 24)
                        .background(palette.linen.opacity(0.75))
                        .clipShape(RoundedRectangle(cornerRadius: 6.5, style: .continuous))
                }
                .buttonStyle(.plain)
                .help("退出 App Sweep (⌘Q)")

                Button {
                    onOpenApp(.smartCare)
                } label: {
                    HStack(spacing: 3) {
                        Text("主界面")
                        Image(systemName: "arrow.up.right").font(.system(size: 9.5, weight: .semibold))
                    }
                }
                .buttonStyle(StudioSecondaryButton(compact: true))
            }

            if showMetricSettings {
                metricConfigCard
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }

            if let snap = model.snapshot {
                // Storage + Memory Ring Cards (compact 2-column Bento)
                HStack(spacing: 8) {
                    bentoRingCard(
                        title: "储存空间",
                        primary: byteText(snap.diskAvailableBytes),
                        subtitle: "可用 · 废纸篓 \(byteText(snap.trashBytes))",
                        ratio: snap.diskUsedRatio,
                        ringColor: snap.diskUsedRatio > 0.88 ? palette.warning : palette.accent
                    )
                    bentoRingCard(
                        title: "内存压力",
                        primary: "\(Int(round(snap.memoryUsedRatio * 100)))%",
                        subtitle: "\(byteText(Int64(snap.memoryUsedBytes))) / \(byteText(Int64(snap.memoryTotalBytes)))",
                        ratio: snap.memoryUsedRatio,
                        ringColor: snap.memoryUsedRatio > 0.85 ? palette.warning : palette.accent
                    )
                }

                // CPU + Network/Battery Compact Strip
                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 5) {
                            Image(systemName: "cpu").font(.system(size: 11)).foregroundColor(palette.accent)
                            Text("CPU 负载").font(SketchFont.body(11, weight: .medium)).foregroundColor(palette.secondary)
                            Spacer()
                            Text(String(format: "%.1f%%", snap.cpuUsagePercent))
                                .font(SketchFont.mono(13, weight: .semibold))
                                .foregroundColor(palette.ink)
                        }
                        GeometryReader { geo in
                            ZStack(alignment: .leading) {
                                Capsule().fill(palette.line).frame(height: 4)
                                Capsule().fill(snap.cpuUsagePercent > 80 ? palette.warning : palette.accent)
                                    .frame(width: max(4, geo.size.width * min(1, snap.cpuUsagePercent / 100.0)), height: 4)
                            }
                        }.frame(height: 4)
                        Text(snap.topProcesses.first.map { "峰值：\($0.name)" } ?? "系统运行平稳")
                            .font(SketchFont.body(10)).foregroundColor(palette.secondary).lineLimit(1)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .studioCard(cornerRadius: 10)

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 4) {
                            Image(systemName: "arrow.up.arrow.down").font(.system(size: 10.5)).foregroundColor(palette.accent)
                            Text("网络").font(SketchFont.body(11, weight: .medium)).foregroundColor(palette.secondary)
                            Spacer()
                            if let bat = snap.batteryPercent {
                                HStack(spacing: 2) {
                                    Image(systemName: snap.batteryCharging ? "bolt.fill" : "battery.75")
                                        .font(.system(size: 9))
                                    Text("\(bat)%").font(SketchFont.mono(9.5))
                                }
                                .foregroundColor(palette.secondary)
                            }
                        }
                        HStack(spacing: 4) {
                            Text("↓").foregroundColor(palette.accent).font(SketchFont.mono(10.5, weight: .bold))
                            Text(rateText(snap.networkDownBytesPerSec)).font(SketchFont.mono(11, weight: .medium)).foregroundColor(palette.ink)
                        }
                        HStack(spacing: 4) {
                            Text("↑").foregroundColor(palette.secondary).font(SketchFont.mono(10.5, weight: .bold))
                            Text(rateText(snap.networkUpBytesPerSec)).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary)
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .studioCard(cornerRadius: 10)
                }

                // Active Processes (dense 4-row table)
                if !snap.topProcesses.isEmpty {
                    VStack(alignment: .leading, spacing: 5) {
                        HStack {
                            Text("活跃高负载进程").font(SketchFont.body(11, weight: .semibold)).foregroundColor(palette.secondary)
                            Spacer()
                            Text("CPU · 内存").font(SketchFont.mono(9.5)).foregroundColor(palette.secondary.opacity(0.85))
                        }
                        ForEach(snap.topProcesses.prefix(4)) { proc in
                            HStack(spacing: 6) {
                                Circle().fill(proc.cpuPercent > 40 ? palette.warning : palette.accent.opacity(0.7)).frame(width: 4.5, height: 4.5)
                                Text(proc.name).font(SketchFont.body(11)).foregroundColor(palette.ink).lineLimit(1)
                                Spacer()
                                Text(String(format: "%4.1f%% · %3.1f%%", proc.cpuPercent, proc.memoryPercent))
                                    .font(SketchFont.mono(10))
                                    .foregroundColor(palette.secondary)
                            }
                        }
                    }
                    .padding(10)
                    .studioCard(cornerRadius: 10)
                }
            } else {
                HStack(spacing: 12) {
                    OrbitalSweepScanner(active: true, size: 46, accent: palette.accent)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("正在采样实时硬件状态…").font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.ink)
                        Text("读取磁盘、内存、CPU 与活跃进程").font(SketchFont.body(10.5)).foregroundColor(palette.secondary)
                    }
                    Spacer()
                }
                .padding(12)
                .studioCard(cornerRadius: 10)
            }

            // Tight Footer Quick-Launch Bar
            HStack(spacing: 7) {
                Button {
                    onOpenApp(.smartCare)
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "gauge").font(.system(size: 11.5))
                        Text("智能体检")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(PaperButton(compact: true))

                Button { onOpenApp(.junk) } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "internaldrive").font(.system(size: 11))
                        Text("清理")
                    }
                }
                .buttonStyle(StudioSecondaryButton(compact: true))

                Button { onOpenApp(.spaceLens) } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "circle.grid.hex").font(.system(size: 11))
                        Text("透镜")
                    }
                }
                .buttonStyle(StudioSecondaryButton(compact: true))
            }
        }
        .padding(12)
        .frame(width: 326)
        .fixedSize(horizontal: false, vertical: true)
        .background(
            GeometryReader { geo in
                Color.clear.preference(key: PopoverHeightKey.self, value: geo.size.height)
            }
        )
        .background(VisualEffectBackground(material: .popover, blendingMode: .behindWindow))
        .onPreferenceChange(PopoverHeightKey.self) { height in
            if height > 100 { onHeightChange(height) }
        }
    }

    private var metricConfigCard: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack {
                Text("顶部状态栏指标（最多 2 项）")
                    .font(SketchFont.body(11, weight: .semibold))
                    .foregroundColor(palette.ink)
                Spacer()
                if !model.selectedMetrics.isEmpty {
                    Button("仅图标") {
                        withAnimation(.spring(response: 0.24, dampingFraction: 0.85)) {
                            model.clearMetrics()
                        }
                    }
                    .buttonStyle(StudioGhostButton())
                } else {
                    StudioBadge(text: "当前极简", tone: .accent)
                }
            }

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 6), GridItem(.flexible(), spacing: 6)], spacing: 6) {
                ForEach(MenuBarMetric.allCases) { metric in
                    let active = model.selectedMetrics.contains(metric)
                    Button {
                        withAnimation(.spring(response: 0.22, dampingFraction: 0.82)) {
                            model.toggleMetric(metric)
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: metric.symbol)
                                .font(.system(size: 10.5))
                                .foregroundColor(active ? palette.accent : palette.secondary)
                            VStack(alignment: .leading, spacing: 0) {
                                Text(metric.title)
                                    .font(SketchFont.body(11, weight: active ? .semibold : .regular))
                                    .foregroundColor(palette.ink)
                                Text(metric.shortHint)
                                    .font(SketchFont.mono(9))
                                    .foregroundColor(palette.secondary)
                            }
                            Spacer(minLength: 0)
                            if active {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 11.5))
                                    .foregroundColor(palette.accent)
                            }
                        }
                        .padding(.horizontal, 8).padding(.vertical, 5.5)
                        .background(active ? palette.sage : palette.linen.opacity(0.65))
                        .overlay(
                            RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                                .stroke(active ? palette.accent.opacity(0.55) : palette.line, lineWidth: 1)
                        )
                        .clipShape(RoundedRectangle(cornerRadius: 7.5, style: .continuous))
                    }
                    .buttonStyle(.plain)
                }
            }
        }
        .padding(9)
        .studioCard(cornerRadius: 10, highlighted: true)
    }

    private func bentoRingCard(title: String, primary: String, subtitle: String, ratio: Double, ringColor: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .center, spacing: 8) {
                RadialMetricRing(ratio: ratio, color: ringColor, trackColor: palette.line, lineWidth: 4, size: 34)
                    .overlay(
                        Text("\(Int(round(ratio * 100)))")
                            .font(SketchFont.mono(9, weight: .semibold))
                            .foregroundColor(palette.secondary)
                    )
                VStack(alignment: .leading, spacing: 1) {
                    Text(title).font(SketchFont.body(10.5, weight: .medium)).foregroundColor(palette.secondary)
                    Text(primary).font(SketchFont.mono(13.5, weight: .semibold)).foregroundColor(palette.ink).lineLimit(1)
                }
                Spacer(minLength: 0)
            }
            Text(subtitle).font(SketchFont.body(9.5)).foregroundColor(palette.secondary).lineLimit(1)
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .studioCard(cornerRadius: 10)
    }

    private func rateText(_ bytesPerSec: Double) -> String {
        if bytesPerSec >= 1_048_576 { return String(format: "%.1f MB/s", bytesPerSec / 1_048_576) }
        if bytesPerSec >= 1024 { return String(format: "%.0f KB/s", bytesPerSec / 1024) }
        return String(format: "%.0f B/s", bytesPerSec)
    }
}
