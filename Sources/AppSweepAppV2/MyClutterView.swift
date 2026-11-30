import SwiftUI
import AppKit
import AppSweepCore

@MainActor
struct MyClutterView: View {
    enum Tab: String, CaseIterable, Identifiable {
        case artifacts = "项目构建产物"
        case duplicates = "重复文件"
        case similarImages = "相似图片"
        case largeOld = "大且旧文件"
        var id: String { rawValue }
    }

    @EnvironmentObject private var store: SweepStore
    @Environment(\.colorScheme) private var scheme
    @State private var tab: Tab = .artifacts
    @State private var selectedPaths = Set<String>()
    @State private var kindFilter: LargeFileKind? = nil
    @State private var minAgeDays: Int = 0
    private var palette: PaperPalette { PaperPalette(scheme: scheme) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                StudioSegmentedControl(
                    selection: $tab,
                    options: Tab.allCases.map { .init(value: $0, title: $0.rawValue) }
                )
                Spacer()
                if store.clutterBusy {
                    ProgressView().controlSize(.small)
                    Text("正在扫描杂项…").font(SketchFont.body(12)).foregroundColor(palette.secondary)
                } else {
                    Button(store.clutterReport == nil ? "开始扫描" : "重新扫描") {
                        selectedPaths.removeAll()
                        store.scanClutter()
                    }
                    .buttonStyle(store.clutterReport == nil ? PaperButton(compact: true) : PaperButton(compact: true))
                }
            }

            if let report = store.clutterReport {
                Group {
                    switch tab {
                    case .artifacts: artifactsList(report.projectArtifacts)
                    case .duplicates: duplicatesList(report.duplicateGroups)
                    case .similarImages: similarImagesList(report.similarImageGroups)
                    case .largeOld: largeOldList(report.largeOldFiles)
                    }
                }
                .id(tab)
                .transition(.opacity.combined(with: .offset(y: 6)))
                .animation(.spring(response: 0.28, dampingFraction: 0.86), value: tab)

                footerBar
            } else {
                emptyHero
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    private func artifactsList(_ items: [ProjectArtifactItem]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("扫描到 \(items.count) 个可重建项目产物目录 · 共 \(byteText(items.reduce(0) { $0 + $1.bytes }))")
                    .font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.secondary)
                Spacer()
                Button("选中闲置 >14 天") {
                    for item in items where item.recommendedByDefault { selectedPaths.insert(item.artifactPath) }
                }.buttonStyle(StudioGhostButton())
                Button("清空勾选") { selectedPaths.removeAll() }.buttonStyle(StudioGhostButton())
            }
            if items.isEmpty {
                emptyTabNote("未在常见代码工作区发现大型构建产物（node_modules / target / .build 等）。")
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 7) {
                        ForEach(items) { item in
                            HStack(spacing: 10) {
                                Toggle("", isOn: binding(for: item.artifactPath))
                                    .toggleStyle(SketchCheckbox()).labelsHidden()
                                VStack(alignment: .leading, spacing: 3) {
                                    HStack(spacing: 6) {
                                        Text(item.projectName).font(SketchFont.body(13.5, weight: .semibold)).foregroundColor(palette.ink)
                                        StudioBadge(text: item.artifactName, tone: .accent)
                                        Text(item.kind).font(SketchFont.body(11)).foregroundColor(palette.secondary)
                                    }
                                    Text(item.artifactPath).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary).lineLimit(1).truncationMode(.middle)
                                }
                                Spacer()
                                VStack(alignment: .trailing, spacing: 2) {
                                    Text(byteText(item.bytes)).font(SketchFont.mono(12.5, weight: .semibold)).foregroundColor(palette.ink)
                                    Text(item.inactiveDays == 0 ? "今天活跃" : "闲置 \(item.inactiveDays) 天")
                                        .font(SketchFont.body(11))
                                        .foregroundColor(item.recommendedByDefault ? palette.accent : palette.secondary)
                                }
                                Button {
                                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.artifactPath)])
                                } label: { Image(systemName: "magnifyingglass.circle").foregroundColor(palette.secondary) }
                                .buttonStyle(.plain)
                            }
                            .padding(11)
                            .studioCard(cornerRadius: 11, highlighted: selectedPaths.contains(item.artifactPath))
                        }
                    }
                    .padding(2)
                }
            }
        }
    }

    private func duplicatesList(_ groups: [DuplicateGroup]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("共 \(groups.count) 组 SHA-256 确认的完全重复文件 · 可释放 \(byteText(groups.reduce(0) { $0 + $1.reclaimableBytes }))")
                    .font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.secondary)
                Spacer()
                Button("智能勾选重复副本") {
                    for g in groups {
                        for item in g.items where !item.isPrimaryKeep { selectedPaths.insert(item.path) }
                    }
                }.buttonStyle(StudioGhostButton())
            }
            if groups.isEmpty {
                emptyTabNote("未发现大于 1 MB 的重复文件。")
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 9) {
                        ForEach(groups) { group in
                            VStack(alignment: .leading, spacing: 7) {
                                HStack {
                                    Text(group.items.first?.name ?? "重复组").font(SketchFont.body(13.5, weight: .semibold)).foregroundColor(palette.ink)
                                    Spacer()
                                    Text("单份 \(byteText(group.unitBytes)) · 共 \(group.items.count) 份")
                                        .font(SketchFont.mono(11.5)).foregroundColor(palette.accent)
                                }
                                ForEach(group.items) { file in
                                    HStack(spacing: 8) {
                                        Toggle("", isOn: binding(for: file.path))
                                            .toggleStyle(SketchCheckbox()).labelsHidden()
                                        Text(file.path).font(SketchFont.mono(11)).foregroundColor(palette.ink).lineLimit(1).truncationMode(.middle)
                                        Spacer()
                                        if file.isPrimaryKeep {
                                            StudioBadge(text: "建议保留", tone: .accent)
                                        }
                                        Button {
                                            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: file.path)])
                                        } label: { Image(systemName: "magnifyingglass.circle").foregroundColor(palette.secondary) }
                                        .buttonStyle(.plain)
                                    }
                                }
                            }
                            .padding(12)
                            .studioCard(cornerRadius: 11)
                        }
                    }
                    .padding(2)
                }
            }
        }
    }

    private func similarImagesList(_ groups: [SimilarImageGroup]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("通过原生 Vision 视觉特征聚类发现 \(groups.count) 组相似图片 · 可释放 \(byteText(groups.reduce(0) { $0 + $1.reclaimableBytes }))")
                    .font(SketchFont.body(12.5, weight: .medium)).foregroundColor(palette.secondary)
                Spacer()
                Button("智能勾选非最佳图片") {
                    for g in groups {
                        for item in g.items where !item.isBestKeep { selectedPaths.insert(item.path) }
                    }
                }.buttonStyle(StudioGhostButton())
            }
            if groups.isEmpty {
                emptyTabNote("未在图片/桌面/下载目录发现相似连拍或重复截图。")
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 9) {
                        ForEach(groups) { group in
                            VStack(alignment: .leading, spacing: 8) {
                                Text("相似图片组 · \(group.items.count) 张").font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink)
                                ScrollView(.horizontal, showsIndicators: false) {
                                    HStack(spacing: 12) {
                                        ForEach(group.items) { img in
                                            VStack(alignment: .leading, spacing: 6) {
                                                ImageThumbnail(path: img.path)
                                                    .frame(width: 124, height: 90)
                                                    .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                                                Toggle(img.isBestKeep ? "最佳保留" : "清理", isOn: binding(for: img.path))
                                                    .toggleStyle(SketchCheckbox()).font(SketchFont.body(11))
                                                Text(img.name).font(SketchFont.body(11, weight: .medium)).lineLimit(1).truncationMode(.middle)
                                                Text("\(img.pixelWidth)×\(img.pixelHeight) · \(byteText(img.bytes))")
                                                    .font(SketchFont.mono(10)).foregroundColor(palette.secondary)
                                            }
                                            .frame(width: 134)
                                            .padding(8)
                                            .background(palette.linen.opacity(0.65))
                                            .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
                                        }
                                    }
                                }
                            }
                            .padding(12)
                            .studioCard(cornerRadius: 11)
                        }
                    }
                    .padding(2)
                }
            }
        }
    }

    private func largeOldList(_ items: [LargeOldFileItem]) -> some View {
        let filtered = items.filter { item in
            (kindFilter == nil || item.kind == kindFilter) && item.daysSinceAccess >= minAgeDays
        }
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                SketchMenu(title: kindFilter?.rawValue ?? "全部类型", items:
                    [SketchMenuItem(id: "all-kind", title: "全部类型", selected: kindFilter == nil) { kindFilter = nil }] +
                    LargeFileKind.allCases.map { k in
                        SketchMenuItem(id: k.rawValue, title: k.rawValue, selected: kindFilter == k) { kindFilter = k }
                    }
                ).fixedSize()
                SketchMenu(title: minAgeDays == 0 ? "全部时间" : "超 \(minAgeDays) 天未开", items: [
                    SketchMenuItem(id: "age-0", title: "全部时间", selected: minAgeDays == 0) { minAgeDays = 0 },
                    SketchMenuItem(id: "age-30", title: "超过 30 天", selected: minAgeDays == 30) { minAgeDays = 30 },
                    SketchMenuItem(id: "age-180", title: "超过 180 天", selected: minAgeDays == 180) { minAgeDays = 180 },
                    SketchMenuItem(id: "age-365", title: "超过 1 年", selected: minAgeDays == 365) { minAgeDays = 365 }
                ]).fixedSize()
                Spacer()
                Text("\(filtered.count) 个大文件 · \(byteText(filtered.reduce(0) { $0 + $1.bytes }))")
                    .font(SketchFont.body(12)).foregroundColor(palette.secondary)
            }
            if filtered.isEmpty {
                emptyTabNote("当前筛选条件下没有大于 50 MB 的文件。")
            } else {
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 7) {
                        ForEach(filtered) { item in
                            HStack(spacing: 10) {
                                Toggle("", isOn: binding(for: item.path))
                                    .toggleStyle(SketchCheckbox()).labelsHidden()
                                VStack(alignment: .leading, spacing: 2) {
                                    HStack(spacing: 6) {
                                        Text(item.name).font(SketchFont.body(13, weight: .semibold)).foregroundColor(palette.ink).lineLimit(1).truncationMode(.middle)
                                        StudioBadge(text: item.kind.rawValue, tone: .accent)
                                    }
                                    Text(item.path).font(SketchFont.mono(10.5)).foregroundColor(palette.secondary).lineLimit(1).truncationMode(.middle)
                                }
                                Spacer()
                                VStack(alignment: .trailing, spacing: 2) {
                                    Text(byteText(item.bytes)).font(SketchFont.mono(12.5, weight: .semibold)).foregroundColor(palette.ink)
                                    Text(item.daysSinceAccess == 0 ? "近期打开" : "\(item.daysSinceAccess) 天未访问")
                                        .font(SketchFont.body(11)).foregroundColor(palette.secondary)
                                }
                                Button {
                                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: item.path)])
                                } label: { Image(systemName: "magnifyingglass.circle").foregroundColor(palette.secondary) }
                                .buttonStyle(.plain)
                            }
                            .padding(10)
                            .studioCard(cornerRadius: 11, highlighted: selectedPaths.contains(item.path))
                        }
                    }
                    .padding(2)
                }
            }
        }
    }

    private var footerBar: some View {
        HStack(spacing: 10) {
            Text(selectedPaths.isEmpty ? "勾选不需要的产物、副本或大文件即可一键清理" : "已勾选 \(selectedPaths.count) 项")
                .font(SketchFont.body(13)).foregroundColor(palette.secondary)
            Spacer()
            Button("移至废纸篓") {
                let paths = Array(selectedPaths); selectedPaths.removeAll()
                store.cleanClutterPaths(paths, disposition: .moveToTrash)
            }
            .buttonStyle(StudioSecondaryButton())
            .disabled(selectedPaths.isEmpty || store.clutterBusy)

            Button("立即删除") {
                let paths = Array(selectedPaths); selectedPaths.removeAll()
                store.cleanClutterPaths(paths, disposition: .directDelete)
            }
            .buttonStyle(PaperButton())
            .disabled(selectedPaths.isEmpty || store.clutterBusy)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .studioCard(cornerRadius: 12)
    }

    private var emptyHero: some View {
        VStack(spacing: 18) {
            Spacer()
            OrbitalSweepScanner(active: store.clutterBusy, size: 150, accent: palette.accent, centerSymbol: "square.stack.3d.up")
            VStack(spacing: 6) {
                Text(store.clutterBusy ? "正在分析项目产物与重复文件…" : "我的杂项 & 项目产物清理")
                    .font(SketchFont.body(25, weight: .semibold)).foregroundColor(palette.ink)
                Text("一次性扫描闲置的 node_modules / target / .build / .venv、SHA-256 完全重复文件、Vision 相似图片与陈年大文件。")
                    .font(SketchFont.body(13.5)).foregroundColor(palette.secondary)
                    .multilineTextAlignment(.center).frame(maxWidth: 480)
            }
            Button(store.clutterBusy ? "正在扫描…" : "开始全面扫描") { store.scanClutter() }
                .buttonStyle(PaperButton())
                .disabled(store.clutterBusy)
                .keyboardShortcut(.defaultAction)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func emptyTabNote(_ text: String) -> some View {
        VStack {
            Spacer()
            Text(text).font(SketchFont.body(13.5)).foregroundColor(palette.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .studioCard(cornerRadius: 13)
    }

    private func binding(for path: String) -> Binding<Bool> {
        Binding(
            get: { selectedPaths.contains(path) },
            set: { if $0 { selectedPaths.insert(path) } else { selectedPaths.remove(path) } }
        )
    }
}

private struct ImageThumbnail: View {
    let path: String
    @State private var image: NSImage?
    var body: some View {
        Group {
            if let image {
                Image(nsImage: image).resizable().aspectRatio(contentMode: .fill)
            } else {
                Rectangle().fill(Color.secondary.opacity(0.15))
                    .overlay(Image(systemName: "photo").foregroundColor(.secondary))
            }
        }
        .task(id: path) {
            let data = await Task.detached(priority: .utility) { () -> Data? in
                try? Data(contentsOf: URL(fileURLWithPath: path), options: [.mappedIfSafe])
            }.value
            if let data, let raw = NSImage(data: data) {
                raw.size = NSSize(width: 240, height: 180)
                image = raw
            }
        }
    }
}
