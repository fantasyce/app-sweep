import SwiftUI
import AppKit
import AppSweepCore

@MainActor
struct SpaceLensView: View {
    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @State private var navigationStack: [DiskNode] = []
    @State private var selectedPaths = Set<String>()
    @State private var hoveredPath: String?
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    private var currentNode: DiskNode? {
        navigationStack.last ?? store.spaceLensRoot
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            topBar
            if store.spaceLensBusy && currentNode == nil {
                scanningState
            } else if let current = currentNode {
                breadcrumbBar(current)
                HStack(alignment: .top, spacing: 14) {
                    nodeList(current)
                        .frame(minWidth: 330, maxWidth: 420)
                        .padding(10)
                        .studioCard(cornerRadius: 13)

                    bubbleLens(current)
                        .padding(14)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .studioCard(cornerRadius: 13)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .id(current.path)
                .transition(.opacity.combined(with: .scale(scale: 0.985)))
                .animation(.spring(response: 0.32, dampingFraction: 0.86), value: current.path)

                footerBar(current)
            } else {
                emptyState
            }
        }
        .onChange(of: store.spaceLensRoot) { newRoot in
            withAnimation(.spring(response: 0.34, dampingFraction: 0.86)) {
                if let newRoot {
                    navigationStack = [newRoot]
                    selectedPaths.removeAll()
                } else {
                    navigationStack = []
                }
            }
        }
    }

    private var topBar: some View {
        HStack(spacing: 8) {
            Text("分析目录").font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.secondary)
            quickLocationPill("主目录 (~)", icon: "house") { store.scanSpaceLens(root: NSHomeDirectory()) }
            quickLocationPill("应用程序", icon: "square.grid.2x2") { store.scanSpaceLens(root: "/Applications") }
            quickLocationPill("选择文件夹…", icon: "folder") { chooseFolder() }
            Spacer()
            if store.spaceLensBusy {
                ProgressView().controlSize(.small)
                Text(store.spaceLensStatus).font(SketchFont.body(12)).foregroundColor(palette.secondary).lineLimit(1)
                Button("取消") { store.cancelSpaceLens() }.buttonStyle(StudioGhostButton())
            } else if let root = store.spaceLensRoot {
                Button("重新扫描") { store.scanSpaceLens(root: root.path) }.buttonStyle(StudioSecondaryButton(compact: true))
            }
        }
    }

    private func quickLocationPill(_ title: String, icon: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: icon).font(.system(size: 11.5)).foregroundColor(palette.accent)
                Text(title).font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.ink)
            }
            .padding(.horizontal, 10).padding(.vertical, 6)
            .background(palette.surface)
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(palette.line, lineWidth: 1))
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(store.spaceLensBusy)
    }

    private func breadcrumbBar(_ current: DiskNode) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 5) {
                ForEach(Array(navigationStack.enumerated()), id: \.element.path) { index, node in
                    if index > 0 {
                        Image(systemName: "chevron.right").font(.system(size: 9.5, weight: .semibold)).foregroundColor(palette.secondary)
                    }
                    Button(node.name) {
                        withAnimation(.spring(response: 0.30, dampingFraction: 0.85)) {
                            navigationStack = Array(navigationStack.prefix(index + 1))
                            selectedPaths.removeAll()
                        }
                    }
                    .buttonStyle(.plain)
                    .font(SketchFont.body(12.5, weight: index == navigationStack.count - 1 ? .semibold : .regular))
                    .foregroundColor(index == navigationStack.count - 1 ? palette.accent : palette.ink)
                }
                Spacer(minLength: 16)
                Text("共 \(byteText(current.bytes)) · \(current.fileCount) 个文件")
                    .font(SketchFont.mono(11.5))
                    .foregroundColor(palette.secondary)
            }
            .padding(.horizontal, 12).padding(.vertical, 7)
            .studioCard(cornerRadius: 9)
        }
    }

    private func nodeList(_ current: DiskNode) -> some View {
        let total = max(Int64(1), current.bytes)
        return ScrollView {
            LazyVStack(alignment: .leading, spacing: 4) {
                if navigationStack.count > 1 {
                    Button {
                        withAnimation(.spring(response: 0.30, dampingFraction: 0.85)) {
                            navigationStack.removeLast()
                            selectedPaths.removeAll()
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "arrow.uturn.left").font(.system(size: 11.5, weight: .semibold)).foregroundColor(palette.accent)
                            Text("返回上一级").font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.ink)
                            Spacer()
                        }
                        .padding(8)
                        .background(palette.linen)
                        .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }.buttonStyle(.plain)
                }

                ForEach(Array(current.children.enumerated()), id: \.element.id) { idx, child in
                    let ratio = min(1.0, max(0.01, Double(child.bytes) / Double(total)))
                    let isSelected = selectedPaths.contains(child.path)
                    let tint = bubbleTint(index: idx, ratio: ratio)
                    HStack(spacing: 8) {
                        Toggle("", isOn: Binding(
                            get: { isSelected },
                            set: { if $0 { selectedPaths.insert(child.path) } else { selectedPaths.remove(child.path) } }
                        ))
                        .toggleStyle(SketchCheckbox())
                        .labelsHidden()

                        Button {
                            if child.isDirectory && !child.children.isEmpty {
                                withAnimation(.spring(response: 0.32, dampingFraction: 0.85)) {
                                    navigationStack.append(child)
                                    selectedPaths.removeAll()
                                }
                            } else {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: child.path)])
                            }
                        } label: {
                            VStack(alignment: .leading, spacing: 4) {
                                HStack(spacing: 6) {
                                    Image(systemName: child.isDirectory ? "folder.fill" : "doc.fill")
                                        .foregroundColor(child.isDirectory ? tint : palette.secondary)
                                        .font(.system(size: 12.5))
                                    Text(child.name).font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.ink).lineLimit(1).truncationMode(.middle)
                                    Spacer()
                                    Text(byteText(child.bytes)).font(SketchFont.mono(11.5, weight: .medium)).foregroundColor(palette.ink)
                                }
                                GeometryReader { geo in
                                    ZStack(alignment: .leading) {
                                        Capsule().fill(palette.line).frame(height: 4.5)
                                        Capsule().fill(tint).frame(width: max(4, geo.size.width * ratio), height: 4.5)
                                    }
                                }.frame(height: 4.5)
                            }
                            .contentShape(Rectangle())
                        }.buttonStyle(.plain)

                        Button {
                            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: child.path)])
                        } label: {
                            Image(systemName: "magnifyingglass.circle")
                                .foregroundColor(palette.secondary)
                        }
                        .buttonStyle(.plain)
                        .help("在 Finder 中显示")
                    }
                    .padding(.horizontal, 8).padding(.vertical, 7)
                    .background(hoveredPath == child.path ? palette.sage.opacity(0.85) : Color.clear)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .animation(.easeOut(duration: 0.14), value: hoveredPath == child.path)
                    .onHover { inside in hoveredPath = inside ? child.path : nil }
                }
            }
        }
    }

    private func bubbleLens(_ current: DiskNode) -> some View {
        let topNodes = Array(current.children.prefix(12))
        let maxBytes = max(Int64(1), topNodes.first?.bytes ?? 1)
        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("交互空间图谱")
                    .font(SketchFont.body(13, weight: .semibold))
                    .foregroundColor(palette.ink)
                Spacer()
                Text("点击气泡下钻目录")
                    .font(SketchFont.body(11.5))
                    .foregroundColor(palette.secondary)
            }
            ScrollView {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 126, maximum: 175), spacing: 16)], spacing: 16) {
                    ForEach(Array(topNodes.enumerated()), id: \.element.id) { idx, node in
                        let ratio = current.bytes > 0 ? Double(node.bytes) / Double(current.bytes) : 0
                        let scale = 0.54 + 0.46 * sqrt(Double(node.bytes) / Double(maxBytes))
                        let diameter = CGFloat(84 + 62 * scale)
                        let pct = Int(round(ratio * 100))
                        let hovered = hoveredPath == node.path
                        let tint = bubbleTint(index: idx, ratio: ratio)

                        Button {
                            if node.isDirectory && !node.children.isEmpty {
                                withAnimation(.spring(response: 0.34, dampingFraction: 0.84)) {
                                    navigationStack.append(node)
                                    selectedPaths.removeAll()
                                }
                            } else {
                                NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: node.path)])
                            }
                        } label: {
                            VStack(spacing: 7) {
                                ZStack {
                                    // Glassy proportional orb with subtle specular rim
                                    Circle()
                                        .fill(
                                            RadialGradient(
                                                colors: [
                                                    tint.opacity(scheme == .dark ? 0.36 : 0.24),
                                                    tint.opacity(scheme == .dark ? 0.14 : 0.09)
                                                ],
                                                center: UnitPoint(x: 0.35, y: 0.28),
                                                startRadius: 4,
                                                endRadius: diameter * 0.65
                                            )
                                        )
                                        .overlay(
                                            Circle()
                                                .stroke(
                                                    LinearGradient(
                                                        colors: [
                                                            Color.white.opacity(scheme == .dark ? 0.26 : 0.85),
                                                            tint.opacity(hovered ? 0.9 : 0.42)
                                                        ],
                                                        startPoint: .top,
                                                        endPoint: .bottom
                                                    ),
                                                    lineWidth: hovered ? 2.2 : 1.2
                                                )
                                        )
                                        .shadow(color: tint.opacity(hovered ? 0.28 : 0.10), radius: hovered ? 14 : 6, y: hovered ? 6 : 3)
                                        .frame(width: diameter, height: diameter)
                                        .scaleEffect(hovered ? 1.06 : 1.0)
                                        .animation(.spring(response: 0.24, dampingFraction: 0.72), value: hovered)

                                    VStack(spacing: 2) {
                                        Image(systemName: node.isDirectory ? "folder.fill" : "doc.fill")
                                            .font(.system(size: 15))
                                            .foregroundColor(tint)
                                        Text(byteText(node.bytes))
                                            .font(SketchFont.mono(12, weight: .semibold))
                                            .foregroundColor(palette.ink)
                                        Text("\(pct)%")
                                            .font(SketchFont.mono(10))
                                            .foregroundColor(palette.secondary)
                                    }
                                }
                                Text(node.name)
                                    .font(SketchFont.body(12, weight: hovered ? .semibold : .medium))
                                    .foregroundColor(hovered ? palette.accent : palette.ink)
                                    .lineLimit(1).truncationMode(.middle)
                                    .frame(maxWidth: 144)
                            }
                            .padding(4)
                        }
                        .buttonStyle(.plain)
                        .onHover { inside in hoveredPath = inside ? node.path : nil }
                        .help(node.path)
                        .staggeredCard(idx)
                    }
                }
                .padding(8)
            }
        }
    }

    private func bubbleTint(index: Int, ratio: Double) -> Color {
        if ratio >= 0.45 { return Color(red: 0.055, green: 0.541, blue: 0.494) } // Alpine Teal
        switch index % 4 {
        case 0: return palette.accent
        case 1: return Color(red: 0.18, green: 0.49, blue: 0.74) // Nordic Fjord Blue
        case 2: return Color(red: 0.79, green: 0.51, blue: 0.18) // Warm Ochre
        default: return Color(red: 0.36, green: 0.54, blue: 0.48) // Pine Sage
        }
    }

    private func footerBar(_ current: DiskNode) -> some View {
        let selectedNodes = current.children.filter { selectedPaths.contains($0.path) }
        let selectedBytes = selectedNodes.reduce(Int64(0)) { $0 + $1.bytes }
        return HStack(spacing: 12) {
            Text(selectedNodes.isEmpty ? "勾选左侧目录或文件后可移至废纸篓或直接删除" : "已选 \(selectedNodes.count) 项 · \(byteText(selectedBytes))")
                .font(SketchFont.body(13))
                .foregroundColor(palette.secondary)
            Spacer()
            Button("移至废纸篓") {
                let paths = Array(selectedPaths)
                selectedPaths.removeAll()
                store.removeSpaceLensPaths(paths, disposition: .moveToTrash)
            }
            .buttonStyle(StudioSecondaryButton())
            .disabled(selectedPaths.isEmpty || store.spaceLensBusy)

            Button("立即删除") {
                let paths = Array(selectedPaths)
                selectedPaths.removeAll()
                store.removeSpaceLensPaths(paths, disposition: .directDelete)
            }
            .buttonStyle(PaperButton(caution: true))
            .disabled(selectedPaths.isEmpty || store.spaceLensBusy)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .studioCard(cornerRadius: 12)
    }

    private var scanningState: some View {
        VStack(spacing: 18) {
            Spacer()
            OrbitalSweepScanner(active: true, size: 150, accent: palette.accent, centerSymbol: "circle.grid.hex")
            Text("正在扫描磁盘空间分布…").font(SketchFont.body(22, weight: .semibold)).foregroundColor(palette.ink)
            Text(store.spaceLensStatus.isEmpty ? "采用单卷高速并发遍历，自动跳过云盘虚拟挂载。" : store.spaceLensStatus)
                .font(SketchFont.body(13)).foregroundColor(palette.secondary)
            Button("取消扫描") { store.cancelSpaceLens() }.buttonStyle(StudioSecondaryButton())
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var emptyState: some View {
        VStack(spacing: 18) {
            Spacer()
            OrbitalSweepScanner(active: false, size: 146, accent: palette.accent, centerSymbol: "circle.grid.hex")
            VStack(spacing: 6) {
                Text("空间透镜").font(SketchFont.body(26, weight: .semibold)).foregroundColor(palette.ink)
                Text("通过交互式比例气泡图谱，秒级定位吞噬数十 GB 的隐藏目录与大文件。")
                    .font(SketchFont.body(13.5)).foregroundColor(palette.secondary)
            }
            Button("扫描我的主目录") { store.scanSpaceLens(root: NSHomeDirectory()) }
                .buttonStyle(PaperButton())
                .disabled(store.spaceLensBusy)
                .keyboardShortcut(.defaultAction)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.prompt = "扫描此文件夹"
        if panel.runModal() == .OK, let url = panel.url {
            store.scanSpaceLens(root: url.path)
        }
    }
}
