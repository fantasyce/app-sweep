import Foundation
import CryptoKit
import CFSafety
#if os(macOS)
import Vision
import ImageIO
import Darwin
#else
import Glibc
#endif

// MARK: - My Clutter Models

public struct ProjectArtifactItem: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let projectName: String
    public let projectPath: String
    public let artifactName: String
    public let artifactPath: String
    public let kind: String
    public let bytes: Int64
    public let lastActivityAt: Date
    public var inactiveDays: Int { max(0, Int(Date().timeIntervalSince(lastActivityAt) / 86400)) }
    public var recommendedByDefault: Bool { inactiveDays >= 14 }
}

public enum LargeFileKind: String, Codable, Sendable, CaseIterable {
    case video = "视频"
    case archive = "压缩包"
    case diskImage = "镜像与安装包"
    case audio = "音频"
    case document = "文档"
    case other = "其他"

    static func classify(pathExtension: String) -> Self {
        switch pathExtension.lowercased() {
        case "mp4", "mov", "mkv", "avi", "webm", "m4v", "ts", "flv": return .video
        case "zip", "tar", "gz", "tgz", "7z", "rar", "bz2", "xz", "zst": return .archive
        case "dmg", "iso", "pkg", "mpkg", "xip", "img", "ova", "vmdk": return .diskImage
        case "mp3", "wav", "flac", "aac", "m4a", "aiff", "ogg": return .audio
        case "pdf", "pptx", "key", "docx", "xlsx", "pages", "psd", "sketch", "fig": return .document
        default: return .other
        }
    }
}

public struct LargeOldFileItem: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let name: String
    public let path: String
    public let bytes: Int64
    public let kind: LargeFileKind
    public let modifiedAt: Date
    public let lastAccessedAt: Date
    public var daysSinceAccess: Int { max(0, Int(Date().timeIntervalSince(lastAccessedAt) / 86400)) }
}

public struct DuplicateFileItem: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let name: String
    public let path: String
    public let modifiedAt: Date
    public let isPrimaryKeep: Bool
}

public struct DuplicateGroup: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let sha256: String
    public let unitBytes: Int64
    public let items: [DuplicateFileItem]
    public var reclaimableBytes: Int64 { unitBytes * Int64(max(0, items.count - 1)) }
}

public struct SimilarImageItem: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let name: String
    public let path: String
    public let bytes: Int64
    public let pixelWidth: Int
    public let pixelHeight: Int
    public let modifiedAt: Date
    public let isBestKeep: Bool
    public let distance: Float
}

public struct SimilarImageGroup: Identifiable, Sendable, Hashable, Codable {
    public let id: UUID
    public let items: [SimilarImageItem]
    public var reclaimableBytes: Int64 {
        items.filter { !$0.isBestKeep }.reduce(0) { $0 + $1.bytes }
    }
}

public struct ClutterReport: Sendable, Codable {
    public let scannedAt: Date
    public let projectArtifacts: [ProjectArtifactItem]
    public let largeOldFiles: [LargeOldFileItem]
    public let duplicateGroups: [DuplicateGroup]
    public let similarImageGroups: [SimilarImageGroup]
    public let issues: [String]

    public var totalReclaimableBytes: Int64 {
        projectArtifacts.reduce(0) { $0 + $1.bytes } +
        duplicateGroups.reduce(0) { $0 + $1.reclaimableBytes } +
        similarImageGroups.reduce(0) { $0 + $1.reclaimableBytes }
    }
}

/// Powers "My Clutter" (Duplicates, Similar Images, Large & Old Files)
/// plus Project Build Artifact Purge (`node_modules`, `target/`, `.build/`, etc.).
public actor ClutterScanner {
    private let policy: SafetyPolicy

    public init(policy: SafetyPolicy = .current) {
        self.policy = policy
    }

    public func defaultWorkspaceRoots() -> [String] {
        let home = policy.home
        let candidates = [
            home + "/Documents/projects",
            home + "/Documents/Projects",
            home + "/Developer",
            home + "/Projects",
            home + "/Code",
            home + "/workspace",
            home + "/src"
        ]
        var seen = Set<String>()
        return candidates.filter { path in
            let lower = path.lowercased()
            guard seen.insert(lower).inserted else { return false }
            var isDir: ObjCBool = false
            return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
        }
    }

    public func defaultUserContentRoots() -> [String] {
        let home = policy.home
        return [
            home + "/Desktop",
            home + "/Documents",
            home + "/Downloads",
            home + "/Movies",
            home + "/Music",
            home + "/Pictures"
        ].filter { FileManager.default.fileExists(atPath: $0) }
    }

    // MARK: - 1. Project Build Artifacts (mo purge parity)

    public func scanProjectArtifacts(roots: [String]? = nil, maxDepth: Int = 5) async throws -> [ProjectArtifactItem] {
        let scanRoots = (roots?.isEmpty == false ? roots! : defaultWorkspaceRoots())
        guard !scanRoots.isEmpty else { return [] }

        let artifactSpecs: [(dirName: String, markerFiles: [String], kind: String)] = [
            ("node_modules", ["package.json"], "Node.js 依赖"),
            ("target", ["Cargo.toml", "pom.xml"], "Rust / Maven 构建产物"),
            (".build", ["Package.swift"], "SwiftPM 构建产物"),
            ("Pods", ["Podfile"], "CocoaPods 依赖"),
            (".next", ["package.json", "next.config.js", "next.config.mjs", "next.config.ts"], "Next.js 构建缓存"),
            (".nuxt", ["package.json", "nuxt.config.ts", "nuxt.config.js"], "Nuxt 构建缓存"),
            (".turbo", ["package.json", "turbo.json"], "Turborepo 缓存"),
            ("dist", ["package.json", "tsconfig.json", "vite.config.ts", "vite.config.js"], "前端构建产物"),
            (".venv", ["pyproject.toml", "requirements.txt", "setup.py"], "Python 虚拟环境"),
            ("__pycache__", [], "Python 字节码缓存"),
            ("build", ["build.gradle", "build.gradle.kts", "CMakeLists.txt", "Package.swift"], "工程构建目录")
        ]
        let specMap = Dictionary(uniqueKeysWithValues: artifactSpecs.map { ($0.dirName, $0) })
        let skipDirs: Set<String> = [".git", ".hg", ".svn", ".Trash", "Library"]

        var results: [ProjectArtifactItem] = []
        var visitedProjects = Set<String>()

        for root in scanRoots {
            try Task.checkCancellation()
            guard let top = FastDirectoryReader.list(root) else { continue }
            let rootDev = top.device
            var queue: [(path: String, depth: Int)] = [(root, 0)]

            while let (current, depth) = queue.popLast() {
                try Task.checkCancellation()
                guard depth <= maxDepth, let listed = FastDirectoryReader.list(current), listed.device == rootDev else { continue }
                let names = Set(listed.entries.map(\.name))

                // Compute newest mtime of non-artifact source entries in this directory for project activity
                var latestSourceMod: Int64 = 0
                for e in listed.entries where specMap[e.name] == nil && !skipDirs.contains(e.name) {
                    if e.entry.modified_seconds > latestSourceMod { latestSourceMod = e.entry.modified_seconds }
                }

                for item in listed.entries where item.entry.is_dir != 0 && item.entry.device == rootDev {
                    if skipDirs.contains(item.name) { continue }
                    let childPath = current + "/" + item.name
                    if let spec = specMap[item.name] {
                        let markerMatch = spec.markerFiles.isEmpty || spec.markerFiles.contains(where: { names.contains($0) })
                        if markerMatch && visitedProjects.insert(childPath).inserted {
                            let size = DiskTreeScanner.quickPhysicalSize(path: childPath, rootDevice: rootDev)
                            if size >= 1_048_576 { // >= 1 MB
                                let activitySec = latestSourceMod > 0 ? latestSourceMod : item.entry.modified_seconds
                                results.append(ProjectArtifactItem(
                                    id: UUID(),
                                    projectName: URL(fileURLWithPath: current).lastPathComponent,
                                    projectPath: current,
                                    artifactName: item.name,
                                    artifactPath: childPath,
                                    kind: spec.kind,
                                    bytes: size,
                                    lastActivityAt: Date(timeIntervalSince1970: Double(activitySec))
                                ))
                            }
                        }
                        // Never descend inside a matched artifact directory (e.g. nested node_modules)
                        continue
                    }
                    if depth < maxDepth {
                        queue.append((childPath, depth + 1))
                    }
                }
            }
        }
        return results.sorted { $0.bytes > $1.bytes }
    }

    // MARK: - 2. Large & Old Files

    public func scanLargeOldFiles(roots: [String]? = nil, minBytes: Int64 = 50 * 1024 * 1024) async throws -> [LargeOldFileItem] {
        let scanRoots = (roots?.isEmpty == false ? roots! : defaultUserContentRoots())
        let skipDirs: Set<String> = [".git", "node_modules", ".Trash", "Photos Library.photoslibrary", "Photo Booth Library.photolibrary"]
        var items: [LargeOldFileItem] = []

        for root in scanRoots {
            try Task.checkCancellation()
            guard let top = FastDirectoryReader.list(root) else { continue }
            let rootDev = top.device
            var stack = [root]
            var seenInodes = Set<UInt64>()
            while let current = stack.popLast() {
                try Task.checkCancellation()
                guard let listed = FastDirectoryReader.list(current), listed.device == rootDev else { continue }
                for item in listed.entries where item.entry.device == rootDev {
                    if item.name.hasSuffix(".icloud") { continue }
                    let childPath = current + "/" + item.name
                    if item.entry.is_dir != 0 {
                        if skipDirs.contains(item.name) || item.name.hasSuffix(".app") || item.name.hasSuffix(".photoslibrary") { continue }
                        stack.append(childPath)
                    } else if item.entry.is_reg != 0 {
                        let phys = item.entry.allocated_size > 0 ? item.entry.allocated_size : item.entry.logical_size
                        guard phys >= minBytes else { continue }
                        if item.entry.links > 1 && !seenInodes.insert(item.entry.inode).inserted { continue }
                        let ext = URL(fileURLWithPath: item.name).pathExtension
                        items.append(LargeOldFileItem(
                            id: UUID(),
                            name: item.name,
                            path: childPath,
                            bytes: phys,
                            kind: LargeFileKind.classify(pathExtension: ext),
                            modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds)),
                            lastAccessedAt: Date(timeIntervalSince1970: Double(max(item.entry.accessed_seconds, item.entry.modified_seconds)))
                        ))
                    }
                }
            }
        }
        return items.sorted { $0.bytes > $1.bytes }
    }

    // MARK: - 3. Exact Duplicate Files (3-stage Size -> Edge Hash -> Full SHA-256)

    public func scanDuplicates(roots: [String]? = nil, minBytes: Int64 = 1_048_576) async throws -> [DuplicateGroup] {
        let scanRoots = (roots?.isEmpty == false ? roots! : defaultUserContentRoots())
        let skipDirs: Set<String> = [".git", "node_modules", ".build", "target", "Pods", ".Trash", "Photos Library.photoslibrary"]

        struct CandidateFile {
            let path: String
            let name: String
            let size: Int64
            let inode: UInt64
            let device: UInt64
            let modifiedAt: Date
        }

        // Stage 1: Group by exact logical size, deduplicating hard links (same device+inode).
        var bySize: [Int64: [CandidateFile]] = [:]
        var seenInodes = Set<String>()

        for root in scanRoots {
            try Task.checkCancellation()
            guard let top = FastDirectoryReader.list(root) else { continue }
            let rootDev = top.device
            var stack = [root]
            while let current = stack.popLast() {
                try Task.checkCancellation()
                guard let listed = FastDirectoryReader.list(current), listed.device == rootDev else { continue }
                for item in listed.entries where item.entry.device == rootDev {
                    if item.name.hasSuffix(".icloud") { continue }
                    let childPath = current + "/" + item.name
                    if item.entry.is_dir != 0 {
                        if skipDirs.contains(item.name) || item.name.hasSuffix(".app") || item.name.hasSuffix(".photoslibrary") || item.name.hasSuffix(".bundle") { continue }
                        stack.append(childPath)
                    } else if item.entry.is_reg != 0 && item.entry.logical_size >= minBytes {
                        let key = "\(item.entry.device):\(item.entry.inode)"
                        guard seenInodes.insert(key).inserted else { continue }
                        bySize[item.entry.logical_size, default: []].append(CandidateFile(
                            path: childPath,
                            name: item.name,
                            size: item.entry.logical_size,
                            inode: item.entry.inode,
                            device: item.entry.device,
                            modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds))
                        ))
                    }
                }
            }
        }

        // Stage 2: Partial edge hash (first 4KB + last 4KB)
        var byPartial: [String: [CandidateFile]] = [:]
        for (size, files) in bySize where files.count >= 2 {
            try Task.checkCancellation()
            for file in files {
                if let edge = Self.edgeHash(path: file.path, size: size) {
                    byPartial["\(size):\(edge)", default: []].append(file)
                }
            }
        }

        // Stage 3: Full SHA-256 verification (zero false positives)
        var byFull: [String: [CandidateFile]] = [:]
        for (_, files) in byPartial where files.count >= 2 {
            try Task.checkCancellation()
            for file in files {
                if let full = Self.fullSHA256(path: file.path) {
                    byFull[full, default: []].append(file)
                }
            }
        }

        var groups: [DuplicateGroup] = []
        for (digest, files) in byFull where files.count >= 2 {
            // Keep the file with shortest path (or oldest original on tie)
            let ordered = files.sorted {
                if $0.path.count != $1.path.count { return $0.path.count < $1.path.count }
                return $0.modifiedAt < $1.modifiedAt
            }
            let items = ordered.enumerated().map { idx, file in
                DuplicateFileItem(
                    id: UUID(),
                    name: file.name,
                    path: file.path,
                    modifiedAt: file.modifiedAt,
                    isPrimaryKeep: idx == 0
                )
            }
            groups.append(DuplicateGroup(id: UUID(), sha256: digest, unitBytes: ordered[0].size, items: items))
        }
        return groups.sorted { $0.reclaimableBytes > $1.reclaimableBytes }
    }

    // MARK: - 4. Similar Images (Native Vision FeaturePrint)

    public func scanSimilarImages(roots: [String]? = nil, distanceThreshold: Float = 0.45, maxImages: Int = 600) async throws -> [SimilarImageGroup] {
        #if os(macOS)
        let imageExtensions: Set<String> = ["jpg", "jpeg", "png", "heic", "webp", "tiff"]
        let defaultRoots = [policy.home + "/Pictures", policy.home + "/Desktop", policy.home + "/Downloads"].filter { FileManager.default.fileExists(atPath: $0) }
        let scanRoots = (roots?.isEmpty == false ? roots! : defaultRoots)
        let skipDirs: Set<String> = [".git", "node_modules", ".Trash", "Photos Library.photoslibrary", "Photo Booth Library.photolibrary"]

        struct ImageSample {
            let path: String
            let name: String
            let bytes: Int64
            let width: Int
            let height: Int
            let modifiedAt: Date
            let observation: VNFeaturePrintObservation
        }

        var samples: [ImageSample] = []
        outer: for root in scanRoots {
            guard let top = FastDirectoryReader.list(root) else { continue }
            let rootDev = top.device
            var stack = [root]
            while let current = stack.popLast() {
                try Task.checkCancellation()
                guard let listed = FastDirectoryReader.list(current), listed.device == rootDev else { continue }
                for item in listed.entries where item.entry.device == rootDev {
                    if item.name.hasSuffix(".icloud") { continue }
                    let childPath = current + "/" + item.name
                    if item.entry.is_dir != 0 {
                        if skipDirs.contains(item.name) || item.name.hasSuffix(".photoslibrary") || item.name.hasSuffix(".app") { continue }
                        stack.append(childPath)
                    } else if item.entry.is_reg != 0 && item.entry.logical_size >= 16_384 {
                        let ext = URL(fileURLWithPath: item.name).pathExtension.lowercased()
                        guard imageExtensions.contains(ext) else { continue }
                        if let (obs, w, h) = Self.featurePrint(for: childPath) {
                            samples.append(ImageSample(
                                path: childPath,
                                name: item.name,
                                bytes: item.entry.allocated_size > 0 ? item.entry.allocated_size : item.entry.logical_size,
                                width: w,
                                height: h,
                                modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds)),
                                observation: obs
                            ))
                            if samples.count >= maxImages { break outer }
                        }
                    }
                }
            }
        }

        // Greedy clustering by Vision feature-print distance
        var visited = Array(repeating: false, count: samples.count)
        var groups: [SimilarImageGroup] = []
        for i in 0..<samples.count where !visited[i] {
            try Task.checkCancellation()
            var clusterIndices: [(idx: Int, dist: Float)] = [(i, 0)]
            for j in (i + 1)..<samples.count where !visited[j] {
                var distance: Float = .greatestFiniteMagnitude
                if (try? samples[i].observation.computeDistance(&distance, to: samples[j].observation)) != nil,
                   distance <= distanceThreshold {
                    clusterIndices.append((j, distance))
                }
            }
            if clusterIndices.count >= 2 {
                for entry in clusterIndices { visited[entry.idx] = true }
                // Pick best image by pixel resolution, then byte size
                let bestIdx = clusterIndices.max { a, b in
                    let sa = samples[a.idx], sb = samples[b.idx]
                    let pa = sa.width * sa.height, pb = sb.width * sb.height
                    return pa == pb ? sa.bytes < sb.bytes : pa < pb
                }?.idx ?? i
                let items = clusterIndices.map { entry -> SimilarImageItem in
                    let s = samples[entry.idx]
                    return SimilarImageItem(
                        id: UUID(),
                        name: s.name,
                        path: s.path,
                        bytes: s.bytes,
                        pixelWidth: s.width,
                        pixelHeight: s.height,
                        modifiedAt: s.modifiedAt,
                        isBestKeep: entry.idx == bestIdx,
                        distance: entry.dist
                    )
                }.sorted { $0.isBestKeep && !$1.isBestKeep }
                groups.append(SimilarImageGroup(id: UUID(), items: items))
            }
        }
        return groups.sorted { $0.reclaimableBytes > $1.reclaimableBytes }
        #else
        return []
        #endif
    }

    public func scanAll(workspaceRoots: [String]? = nil, contentRoots: [String]? = nil) async throws -> ClutterReport {
        var issues: [String] = []
        async let artifactsTask = scanProjectArtifacts(roots: workspaceRoots)
        async let largeTask = scanLargeOldFiles(roots: contentRoots)
        async let dupTask = scanDuplicates(roots: contentRoots)
        async let imgTask = scanSimilarImages(roots: contentRoots)

        var artifacts: [ProjectArtifactItem] = []
        var large: [LargeOldFileItem] = []
        var dups: [DuplicateGroup] = []
        var imgs: [SimilarImageGroup] = []

        do { artifacts = try await artifactsTask } catch { issues.append("项目产物扫描：" + error.localizedDescription) }
        do { large = try await largeTask } catch { issues.append("大旧文件扫描：" + error.localizedDescription) }
        do { dups = try await dupTask } catch { issues.append("重复文件扫描：" + error.localizedDescription) }
        do { imgs = try await imgTask } catch { issues.append("相似图片扫描：" + error.localizedDescription) }

        return ClutterReport(
            scannedAt: Date(),
            projectArtifacts: artifacts,
            largeOldFiles: large,
            duplicateGroups: dups,
            similarImageGroups: imgs,
            issues: issues
        )
    }

    public func clean(paths: [String], disposition: CleanupDisposition = .directDelete) async throws -> DirectCleanupResult {
        try await DiskTreeScanner(policy: policy).remove(paths: paths, disposition: disposition)
    }

    // MARK: - Helpers

    private static func edgeHash(path: String, size: Int64) -> String? {
        guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        let chunk = min(4096, Int(size))
        guard let head = try? handle.read(upToCount: chunk) else { return nil }
        hasher.update(data: head)
        if size > 4096 {
            try? handle.seek(toOffset: UInt64(max(0, size - 4096)))
            if let tail = try? handle.read(upToCount: 4096) {
                hasher.update(data: tail)
            }
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    private static func fullSHA256(path: String) -> String? {
        guard let handle = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while let data = try? handle.read(upToCount: 256 * 1024), !data.isEmpty {
            hasher.update(data: data)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    #if os(macOS)
    private static func featurePrint(for path: String) -> (VNFeaturePrintObservation, Int, Int)? {
        let url = URL(fileURLWithPath: path)
        guard let source = CGImageSourceCreateWithURL(url as CFURL, nil) else { return nil }
        let props = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any]
        let width = (props?[kCGImagePropertyPixelWidth] as? Int) ?? 0
        let height = (props?[kCGImagePropertyPixelHeight] as? Int) ?? 0
        let request = VNGenerateImageFeaturePrintRequest()
        let handler = VNImageRequestHandler(url: url, options: [:])
        do {
            try handler.perform([request])
            guard let obs = request.results?.first as? VNFeaturePrintObservation else { return nil }
            return (obs, width, height)
        } catch {
            return nil
        }
    }
    #endif
}
