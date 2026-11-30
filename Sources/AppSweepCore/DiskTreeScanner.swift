import Foundation
import CFSafety
#if os(macOS)
import Darwin
#else
import Glibc
#endif

public struct DiskNode: Identifiable, Sendable, Hashable, Codable {
    public var id: String { path }
    public let name: String
    public let path: String
    /// Physical allocated bytes on disk (matches Finder storage reporting).
    public let bytes: Int64
    public let logicalBytes: Int64
    public let fileCount: Int
    public let isDirectory: Bool
    public let modifiedAt: Date
    public var children: [DiskNode]

    public init(name: String, path: String, bytes: Int64, logicalBytes: Int64, fileCount: Int, isDirectory: Bool, modifiedAt: Date, children: [DiskNode] = []) {
        self.name = name; self.path = path; self.bytes = bytes; self.logicalBytes = logicalBytes
        self.fileCount = fileCount; self.isDirectory = isDirectory; self.modifiedAt = modifiedAt
        self.children = children
    }
}

public struct DiskScanProgress: Sendable {
    public let currentPath: String
    public let scannedFiles: Int
    public let scannedBytes: Int64
    public let elapsedSeconds: TimeInterval
}

private final class FastScanBridge: @unchecked Sendable {
    var entries: [(name: String, entry: ASFastEntry)] = []
    var cancelled: () -> Bool
    init(cancelled: @escaping () -> Bool) { self.cancelled = cancelled }
}

private func fastScanTrampoline(_ cName: UnsafePointer<CChar>?, _ entryPtr: UnsafePointer<ASFastEntry>?, _ ctx: UnsafeMutableRawPointer?) -> Int32 {
    guard let cName, let entryPtr, let ctx else { return 0 }
    let bridge = Unmanaged<FastScanBridge>.fromOpaque(ctx).takeUnretainedValue()
    if bridge.cancelled() { return 1 }
    let name = String(cString: cName)
    bridge.entries.append((name, entryPtr.pointee))
    return 0
}

enum FastDirectoryReader {
    static func list(_ path: String, cancelled: @escaping () -> Bool = { Task.isCancelled }) -> (device: UInt64, entries: [(name: String, entry: ASFastEntry)])? {
        var dev: UInt64 = 0
        let bridge = FastScanBridge(cancelled: cancelled)
        let status = withExtendedLifetime(bridge) {
            let ptr = Unmanaged.passUnretained(bridge).toOpaque()
            return path.withCString { cPath in
                as_fast_scan_dir(cPath, &dev, fastScanTrampoline, ptr)
            }
        }
        guard status >= 0 else { return nil }
        return (dev, bridge.entries)
    }
}

/// High-speed concurrent directory size analyzer powering Space Lens and CLI `analyze`.
/// Uses CFSafety `as_fast_scan_dir`, stays on a single APFS/POSIX volume, never follows symlinks,
/// skips unmaterialized `.icloud` stubs, and deduplicates multi-linked inodes.
public actor DiskTreeScanner {
    private let policy: SafetyPolicy

    public init(policy: SafetyPolicy = .current) {
        self.policy = policy
    }

    public func scan(
        root: String,
        maxDepth: Int = 5,
        maxChildrenPerNode: Int = 80,
        progress: (@Sendable (DiskScanProgress) -> Void)? = nil
    ) async throws -> DiskNode {
        let cleanRoot = URL(fileURLWithPath: root).standardizedFileURL.path
        guard let top = FastDirectoryReader.list(cleanRoot) else {
            throw SweepError.filesystem("无法读取目录：\(cleanRoot)")
        }
        let rootDevice = top.device
        let startedAt = ProcessInfo.processInfo.systemUptime
        let counter = ScanMetricsCounter(startedAt: startedAt, progress: progress)

        let directDirs = top.entries.filter { $0.entry.is_dir != 0 && $0.entry.device == rootDevice }
        let directFiles = top.entries.filter { $0.entry.is_dir == 0 && $0.entry.device == rootDevice }

        var children: [DiskNode] = []
        var totalBytes: Int64 = 0
        var totalLogical: Int64 = 0
        var totalFiles = 0

        for item in directFiles {
            if item.name.hasSuffix(".icloud") { continue }
            let path = cleanRoot == "/" ? "/" + item.name : cleanRoot + "/" + item.name
            let phys = item.entry.allocated_size > 0 ? item.entry.allocated_size : item.entry.logical_size
            let logical = max(0, item.entry.logical_size)
            totalBytes += phys
            totalLogical += logical
            totalFiles += 1
            children.append(DiskNode(
                name: item.name,
                path: path,
                bytes: phys,
                logicalBytes: logical,
                fileCount: 1,
                isDirectory: false,
                modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds))
            ))
        }
        counter.add(files: totalFiles, bytes: totalBytes, path: cleanRoot)

        // Fan out top-level subdirectories AND second-level heavy containers (like ~/Library/*)
        // concurrently across CPU cores (up to 8 workers), skipping cloud FileProvider mounts
        // that can stall POSIX traversal.
        let maxConcurrency = 8
        let dirResults = try await withThrowingTaskGroup(of: DiskNode?.self) { group -> [DiskNode] in
            var results: [DiskNode] = []
            var iterator = directDirs.makeIterator()
            var active = 0
            while active < maxConcurrency, let item = iterator.next() {
                if Self.shouldSkipVirtualMount(name: item.name, parentPath: cleanRoot) { continue }
                active += 1
                let childPath = cleanRoot == "/" ? "/" + item.name : cleanRoot + "/" + item.name
                let modified = Date(timeIntervalSince1970: Double(item.entry.modified_seconds))
                group.addTask {
                    try Task.checkCancellation()
                    return try await Self.scanTopDirectory(
                        name: item.name,
                        path: childPath,
                        modifiedAt: modified,
                        rootDevice: rootDevice,
                        maxDepth: maxDepth,
                        maxChildrenPerNode: maxChildrenPerNode,
                        counter: counter
                    )
                }
            }
            for try await node in group {
                if let node { results.append(node) }
                while let item = iterator.next() {
                    if Self.shouldSkipVirtualMount(name: item.name, parentPath: cleanRoot) { continue }
                    let childPath = cleanRoot == "/" ? "/" + item.name : cleanRoot + "/" + item.name
                    let modified = Date(timeIntervalSince1970: Double(item.entry.modified_seconds))
                    group.addTask {
                        try Task.checkCancellation()
                        return try await Self.scanTopDirectory(
                            name: item.name,
                            path: childPath,
                            modifiedAt: modified,
                            rootDevice: rootDevice,
                            maxDepth: maxDepth,
                            maxChildrenPerNode: maxChildrenPerNode,
                            counter: counter
                        )
                    }
                    break
                }
            }
            return results
        }

        for node in dirResults {
            totalBytes += node.bytes
            totalLogical += node.logicalBytes
            totalFiles += node.fileCount
            children.append(node)
        }

        let sortedChildren = Self.pruneChildren(children, limit: maxChildrenPerNode)
        let rootName = cleanRoot == "/" ? "/" : URL(fileURLWithPath: cleanRoot).lastPathComponent
        return DiskNode(
            name: rootName,
            path: cleanRoot,
            bytes: totalBytes,
            logicalBytes: totalLogical,
            fileCount: totalFiles,
            isDirectory: true,
            modifiedAt: Date(),
            children: sortedChildren
        )
    }

    /// Safely remove or move to Trash user-selected Space Lens targets.
    public func remove(paths: [String], disposition: CleanupDisposition = .moveToTrash) async throws -> DirectCleanupResult {
        guard policy.executionEnabled else { throw SweepError.denied(policy.limitation ?? "只读模式") }
        guard disposition == .directDelete || disposition == .moveToTrash else {
            throw SweepError.invalid("空间透镜仅支持直接删除或移至废纸篓")
        }
        let home = policy.home
        var removed: [Candidate] = []
        var failed: [DirectCleanupFailure] = []
        var freedBytes: Int64 = 0

        for rawPath in paths {
            let path = URL(fileURLWithPath: rawPath).standardizedFileURL.path
            do {
                if let denial = policy.protectedDenial(path) { throw SweepError.denied(denial) }
                guard SafetyPolicy.contains(home, path), path != home else {
                    throw SweepError.denied("空间透镜仅允许清理当前用户主目录内的子项目")
                }
                let protectedHomeSubs = [
                    home + "/Library", home + "/Desktop", home + "/Documents",
                    home + "/Downloads", home + "/Pictures", home + "/Movies",
                    home + "/Music", home + "/Applications", home + "/Public"
                ]
                guard !protectedHomeSubs.contains(path) else {
                    throw SweepError.denied("不能直接删除系统默认主文件夹本身，请进入内部选择具体子项")
                }
                let url = URL(fileURLWithPath: path)
                let parent = try SafeDirectory(path: url.deletingLastPathComponent().path)
                let id = try parent.identity(url.lastPathComponent)
                guard !id.isLink, id.owner == as_current_uid() else {
                    throw SweepError.denied("对象为符号链接或不属于当前用户")
                }
                let size = Self.quickPhysicalSize(path: path, rootDevice: id.device)
                if disposition == .moveToTrash {
                    #if os(macOS)
                    try FileManager.default.trashItem(at: url, resultingItemURL: nil)
                    #else
                    try FileManager.default.removeItem(at: url)
                    #endif
                } else {
                    try FileManager.default.removeItem(at: url)
                }
                let cand = Candidate(
                    id: UUID(), path: path, category: .userData, bundleIdentifier: nil,
                    evidence: [.init(kind: .validatedRule, detail: "用户在空间透镜中主动确认清理", verified: true)],
                    rule: "space-lens-manual-v3", identity: id, bytes: size, retentionReason: nil
                )
                removed.append(cand)
                freedBytes += size
            } catch {
                failed.append(DirectCleanupFailure(id: UUID(), path: path, reason: error.localizedDescription))
            }
        }
        let issue = failed.isEmpty ? nil : "有 \(failed.count) 项未能清理"
        return DirectCleanupResult(disposition: disposition, removedItems: removed, failedItems: failed, freedBytes: freedBytes, issue: issue)
    }

    private static func shouldSkipVirtualMount(name: String, parentPath: String) -> Bool {
        if name == "CloudStorage" || name == "Mobile Documents" || name == "FileProvider" { return true }
        if parentPath == "/" && (name == "Volumes" || name == "dev" || name == "System") { return true }
        return false
    }

    private static func scanTopDirectory(
        name: String,
        path: String,
        modifiedAt: Date,
        rootDevice: UInt64,
        maxDepth: Int,
        maxChildrenPerNode: Int,
        counter: ScanMetricsCounter
    ) async throws -> DiskNode? {
        guard let listed = FastDirectoryReader.list(path), listed.device == rootDevice else { return nil }
        let subDirs = listed.entries.filter { $0.entry.is_dir != 0 && $0.entry.device == rootDevice && !shouldSkipVirtualMount(name: $0.name, parentPath: path) }
        // Only fan out second level for heavy containers (like ~/Library or ~/Documents)
        guard subDirs.count >= 4, maxDepth >= 2 else {
            return scanSubtree(name: name, path: path, modifiedAt: modifiedAt, rootDevice: rootDevice, depth: 1, maxDepth: maxDepth, maxChildrenPerNode: maxChildrenPerNode, counter: counter)
        }
        var bytes: Int64 = 0
        var logicalBytes: Int64 = 0
        var fileCount = 0
        var children: [DiskNode] = []
        for item in listed.entries where item.entry.is_reg != 0 && item.entry.device == rootDevice {
            if item.name.hasSuffix(".icloud") { continue }
            let phys = item.entry.allocated_size > 0 ? item.entry.allocated_size : item.entry.logical_size
            let logical = max(0, item.entry.logical_size)
            bytes += phys; logicalBytes += logical; fileCount += 1
            if phys >= 1_048_576 {
                children.append(DiskNode(name: item.name, path: path + "/" + item.name, bytes: phys, logicalBytes: logical, fileCount: 1, isDirectory: false, modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds))))
            }
        }
        let subNodes = try await withThrowingTaskGroup(of: DiskNode?.self) { group -> [DiskNode] in
            var out: [DiskNode] = []
            var iter = subDirs.makeIterator()
            var active = 0
            while active < 6, let sub = iter.next() {
                active += 1
                let subPath = path + "/" + sub.name
                let mod = Date(timeIntervalSince1970: Double(sub.entry.modified_seconds))
                group.addTask {
                    try Task.checkCancellation()
                    return scanSubtree(name: sub.name, path: subPath, modifiedAt: mod, rootDevice: rootDevice, depth: 2, maxDepth: maxDepth, maxChildrenPerNode: maxChildrenPerNode, counter: counter)
                }
            }
            for try await node in group {
                if let node { out.append(node) }
                if let sub = iter.next() {
                    let subPath = path + "/" + sub.name
                    let mod = Date(timeIntervalSince1970: Double(sub.entry.modified_seconds))
                    group.addTask {
                        try Task.checkCancellation()
                        return scanSubtree(name: sub.name, path: subPath, modifiedAt: mod, rootDevice: rootDevice, depth: 2, maxDepth: maxDepth, maxChildrenPerNode: maxChildrenPerNode, counter: counter)
                    }
                }
            }
            return out
        }
        for sub in subNodes {
            bytes += sub.bytes; logicalBytes += sub.logicalBytes; fileCount += sub.fileCount
            children.append(sub)
        }
        return DiskNode(name: name, path: path, bytes: bytes, logicalBytes: logicalBytes, fileCount: fileCount, isDirectory: true, modifiedAt: modifiedAt, children: pruneChildren(children, limit: maxChildrenPerNode))
    }

    private static func scanSubtree(
        name: String,
        path: String,
        modifiedAt: Date,
        rootDevice: UInt64,
        depth: Int,
        maxDepth: Int,
        maxChildrenPerNode: Int,
        counter: ScanMetricsCounter
    ) -> DiskNode? {
        if Task.isCancelled { return nil }
        guard let listed = FastDirectoryReader.list(path) else { return nil }
        guard listed.device == rootDevice else { return nil }

        var bytes: Int64 = 0
        var logicalBytes: Int64 = 0
        var fileCount = 0
        var children: [DiskNode] = []
        var seenInodes = Set<UInt64>()
        let recordChildren = depth < maxDepth

        for item in listed.entries {
            if Task.isCancelled { return nil }
            if item.entry.device != rootDevice { continue }
            if item.name.hasSuffix(".icloud") { continue }
            let childPath = path + "/" + item.name
            if item.entry.is_dir != 0 {
                if shouldSkipVirtualMount(name: item.name, parentPath: path) { continue }
                if let sub = scanSubtree(
                    name: item.name,
                    path: childPath,
                    modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds)),
                    rootDevice: rootDevice,
                    depth: depth + 1,
                    maxDepth: maxDepth,
                    maxChildrenPerNode: maxChildrenPerNode,
                    counter: counter
                ) {
                    bytes += sub.bytes
                    logicalBytes += sub.logicalBytes
                    fileCount += sub.fileCount
                    if recordChildren { children.append(sub) }
                }
            } else if item.entry.is_reg != 0 {
                if item.entry.links > 1 && !seenInodes.insert(item.entry.inode).inserted { continue }
                let phys = item.entry.allocated_size > 0 ? item.entry.allocated_size : item.entry.logical_size
                let logical = max(0, item.entry.logical_size)
                bytes += phys
                logicalBytes += logical
                fileCount += 1
                if recordChildren && phys >= 1_048_576 { // Only retain >=1MB leaf files in tree to keep memory tight
                    children.append(DiskNode(
                        name: item.name,
                        path: childPath,
                        bytes: phys,
                        logicalBytes: logical,
                        fileCount: 1,
                        isDirectory: false,
                        modifiedAt: Date(timeIntervalSince1970: Double(item.entry.modified_seconds))
                    ))
                }
            }
        }
        counter.add(files: fileCount > 0 ? 1 : 0, bytes: 0, path: path)
        return DiskNode(
            name: name,
            path: path,
            bytes: bytes,
            logicalBytes: logicalBytes,
            fileCount: fileCount,
            isDirectory: true,
            modifiedAt: modifiedAt,
            children: recordChildren ? pruneChildren(children, limit: maxChildrenPerNode) : []
        )
    }

    private static func pruneChildren(_ nodes: [DiskNode], limit: Int) -> [DiskNode] {
        let sorted = nodes.sorted { $0.bytes > $1.bytes }
        guard sorted.count > limit else { return sorted }
        return Array(sorted.prefix(limit))
    }

    static func quickPhysicalSize(path: String, rootDevice: UInt64) -> Int64 {
        var st = stat()
        guard lstat(path, &st) == 0 else { return 0 }
        if (st.st_mode & S_IFMT) != S_IFDIR {
            let alloc = Int64(st.st_blocks) * 512
            return alloc > 0 ? alloc : Int64(st.st_size)
        }
        var total: Int64 = 0
        var stack = [path]
        var seen = Set<UInt64>()
        while let current = stack.popLast() {
            guard let listed = FastDirectoryReader.list(current), listed.device == rootDevice else { continue }
            for item in listed.entries where item.entry.device == rootDevice {
                if item.entry.is_dir != 0 {
                    stack.append(current + "/" + item.name)
                } else if item.entry.is_reg != 0 {
                    if item.entry.links > 1 && !seen.insert(item.entry.inode).inserted { continue }
                    total += item.entry.allocated_size > 0 ? item.entry.allocated_size : item.entry.logical_size
                }
            }
        }
        return total
    }
}

private final class ScanMetricsCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var files = 0
    private var bytes: Int64 = 0
    private var lastEmit: TimeInterval = 0
    private let startedAt: TimeInterval
    private let progress: (@Sendable (DiskScanProgress) -> Void)?

    init(startedAt: TimeInterval, progress: (@Sendable (DiskScanProgress) -> Void)?) {
        self.startedAt = startedAt
        self.progress = progress
    }

    func add(files deltaFiles: Int, bytes deltaBytes: Int64, path: String) {
        guard let progress else { return }
        lock.lock()
        files += deltaFiles
        bytes += deltaBytes
        let now = ProcessInfo.processInfo.systemUptime
        let shouldEmit = now - lastEmit >= 0.15
        if shouldEmit { lastEmit = now }
        let snapFiles = files, snapBytes = bytes
        lock.unlock()
        if shouldEmit {
            progress(DiskScanProgress(currentPath: path, scannedFiles: snapFiles, scannedBytes: snapBytes, elapsedSeconds: now - startedAt))
        }
    }
}
