import Foundation
import CFSafety
#if os(macOS)
import AppKit
import Darwin
#else
import Glibc
#endif

public struct RunningApplicationProcess: Identifiable, Sendable, Equatable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let name: String
    public let executablePath: String
    public let isEmbeddedComponent: Bool

    public init(pid: Int32, name: String, executablePath: String, isEmbeddedComponent: Bool) {
        self.pid = pid
        self.name = name
        self.executablePath = executablePath
        self.isEmbeddedComponent = isEmbeddedComponent
    }
}

public struct ProcessTerminationResult: Sendable, Equatable {
    public let terminatedCount: Int
    public let remainingProcesses: [RunningApplicationProcess]
    public let stoppedLaunchdLabels: [String]
}

public enum ActivityInspector {
    struct Entry { let pid: Int32; let command: String }
    struct EntryWithParent: Equatable { let pid: Int32; let ppid: Int32; let command: String }
    static func ensureUnattributedCacheStopped(namespace: String) throws {
        #if os(macOS)
        let output = try BoundedProcess.run("/bin/ps",arguments:["-ww","-axo","pid=,command="],timeout:3)
        for entry in try processes(output,ownPID:ProcessInfo.processInfo.processIdentifier) where entry.pid != ProcessInfo.processInfo.processIdentifier {
            if let app = NSRunningApplication(processIdentifier:entry.pid), app.activationPolicy != .prohibited,
               let path = app.bundleURL?.path,
               !SafetyPolicy.contains("/System",path) {
                let label = String((app.localizedName ?? URL(fileURLWithPath:path).lastPathComponent).unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(64))
                throw SweepError.denied("未关联应用的缓存需先正常退出第三方应用（" + label + "）；App Sweep 不会结束进程")
            }
            if entry.command.contains(namespace) { throw SweepError.denied("缓存相关进程仍在运行，整组保留") }
        }
        let services = try BoundedProcess.run("/bin/launchctl",arguments:["print","gui/" + String(getuid())],timeout:3)
        guard !services.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty else { throw SweepError.incomplete("缓存后台活动未确认") }
        let leaf = URL(fileURLWithPath:namespace).lastPathComponent
        if services.contains(namespace) || (leaf.count >= 4 && services.contains(leaf)) { throw SweepError.denied("缓存关联后台服务仍已注册，整组保留") }
        #else
        throw SweepError.denied("当前平台未验收通用缓存活动检查")
        #endif
    }
    static func isBuildTool(_ command: String) -> Bool {
        command.range(of: #"(?:^|/)(?:xcodebuild|XCBBuildService|clang|clang\+\+|swiftc|swift-frontend|ld|ibtool|ibtoold|actool|metal|make|ninja)(?:\s|$)"#, options: .regularExpression) != nil
    }
    static func ensureBuildToolsStopped() throws {
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,command="], timeout: 3)
        guard try !processes(output, ownPID: ownPID).contains(where: { $0.pid != ownPID && isBuildTool($0.command) }) else { throw SweepError.denied("构建工具仍在运行，已保留开发中间文件") }
    }
    static func ensureDeviceBackupsStopped() throws {
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let output = try BoundedProcess.run("/bin/ps",arguments:["-ww","-axo","pid=,command="],timeout:3)
        let pattern = #"(?:^|/)(?:BackupAgent|BackupAgent2|MobileBackup|mobilebackup|idevicebackup|idevicebackup2)(?:\s|$)"#
        guard try !processes(output,ownPID:ownPID).contains(where:{ $0.pid != ownPID && $0.command.range(of:pattern,options:.regularExpression) != nil }) else {
            throw SweepError.denied("设备备份工具仍在运行；请结束备份/同步并断开设备后重新核对")
        }
    }
    static func processes(_ output: String, ownPID: Int32) throws -> [Entry] {
        var entries: [Entry] = []; var seen = Set<Int32>()
        for line in output.split(separator: "\n") where !line.trimmingCharacters(in: .whitespaces).isEmpty {
            let fields = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
            guard fields.count == 2, let pid = Int32(fields[0]), pid > 0, seen.insert(pid).inserted,
                  !fields[1].isEmpty, !fields[1].contains("\0"), !fields[1].contains("\r") else { throw SweepError.incomplete("进程列表格式未确认") }
            entries.append(Entry(pid: pid, command: String(fields[1])))
        }
        guard seen.contains(ownPID) else { throw SweepError.incomplete("进程列表为空或不完整，运行状态未确认") }
        return entries
    }
    static func processesWithParent(_ output: String, ownPID: Int32) throws -> [EntryWithParent] {
        var entries: [EntryWithParent] = []; var seen = Set<Int32>()
        for line in output.split(separator: "\n") where !line.trimmingCharacters(in: .whitespaces).isEmpty {
            let trimmed = line.drop(while: { $0 == " " || $0 == "\t" })
            let fields = trimmed.split(maxSplits: 2, whereSeparator: { $0 == " " || $0 == "\t" })
            guard fields.count == 3,
                  let pid = Int32(fields[0]), pid > 0,
                  let ppid = Int32(fields[1]), ppid >= 0,
                  seen.insert(pid).inserted,
                  !fields[2].isEmpty, !fields[2].contains("\0"), !fields[2].contains("\r") else {
                throw SweepError.incomplete("进程列表格式未确认")
            }
            entries.append(EntryWithParent(pid: pid, ppid: ppid, command: String(fields[2])))
        }
        guard seen.contains(ownPID) else { throw SweepError.incomplete("进程列表为空或不完整，运行状态未确认") }
        return entries
    }
    static func ancestorPIDs(of pid: Int32, in entries: [EntryWithParent]) -> Set<Int32> {
        let parentMap = Dictionary(entries.map { ($0.pid, $0.ppid) }, uniquingKeysWith: { first, _ in first })
        var ancestors = Set<Int32>()
        var current = pid
        for _ in 0..<32 {
            guard let parent = parentMap[current], parent > 1, !ancestors.contains(parent) else { break }
            ancestors.insert(parent)
            current = parent
        }
        return ancestors
    }
    private static func processHint(pid: Int32, command: String, localizedName: String? = nil) -> String {
        let rawLabel: String
        if let localizedName, !localizedName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            rawLabel = localizedName
        } else {
            let firstToken = command.split(separator: " ", maxSplits: 1).first.map(String.init) ?? command
            rawLabel = URL(fileURLWithPath: firstToken).lastPathComponent
        }
        let clean = String(rawLabel.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }.prefix(48)).trimmingCharacters(in: .whitespaces)
        let label = clean.isEmpty ? "未知进程" : clean
        return "\(label)，PID \(pid)"
    }
    static func ensureSystemServicesStopped(identifiers: [String], applicationPath: String?) throws {
        #if os(macOS)
        guard !identifiers.isEmpty, identifiers.count <= 33, identifiers.allSatisfy({ !$0.isEmpty }) else { throw SweepError.denied("系统后台依赖未确认") }
        let services = try BoundedProcess.run("/bin/launchctl", arguments: ["print", "system"], timeout: 3)
        guard !services.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw SweepError.incomplete("系统后台服务列表为空，状态未确认") }
        if identifiers.contains(where: { services.contains($0) }) || (applicationPath != nil && services.contains(applicationPath!)) { throw SweepError.denied("关联系统服务仍已注册，请先完成服务停用") }
        #endif
    }
    static func ensureStopped(bundleID: String?, applicationPath: String?, additionalIdentifiers: [String] = [], userID: UInt32? = nil, userHome:String? = nil, inspectionProcess:(@Sendable (Int32) throws -> Bool)? = nil) throws {
        guard let bundleID, !bundleID.isEmpty else { throw SweepError.denied("应用运行状态无法确认") }
        let identifiers = [bundleID] + additionalIdentifiers
        guard identifiers.count <= 33, identifiers.allSatisfy({ !$0.isEmpty }) else { throw SweepError.denied("关联组件标识未确认") }
        let output = try BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,ppid=,command="], timeout: 3)
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let entries = try processesWithParent(output, ownPID: ownPID)
        let ancestors = ancestorPIDs(of: ownPID, in: entries)
        for entry in entries where entry.pid != ownPID {
            #if os(macOS)
            // An installed body path is unavailable during data recovery. The
            // public running-app identity also catches another launch location;
            // command names and paths alone cannot establish that it has stopped.
            if let running = NSRunningApplication(processIdentifier: entry.pid),
               let actual = running.bundleIdentifier?.lowercased(),
               identifiers.contains(where: { $0.hasSuffix(".") ? actual.hasPrefix($0.lowercased()) : actual == $0.lowercased() }) {
                throw SweepError.denied("请先彻底关闭目标应用及关联后台组件（\(processHint(pid: entry.pid, command: entry.command, localizedName: running.localizedName))），再重新核对；App Sweep 不会结束进程")
            }
            #endif
            if identifiers.contains(where: { entry.command.contains($0) }) || (applicationPath != nil && entry.command.lowercased().contains(applicationPath!.lowercased())) {
                // Exclude caller ancestor wrappers (e.g. `zsh -c "app-sweep uninstall-app ..."`)
                // so CLI/agent invocations never self-block on their own command arguments.
                // Running-app identity above still wins unconditionally.
                if ancestors.contains(entry.pid) { continue }
                // A privileged transfer sees its CLI caller's target operand.
                // Only that freshly authenticated caller may be excluded from
                // argument matching. Running-app identity above still wins.
                if try inspectionProcess?(entry.pid) == true { continue }
                throw SweepError.denied("请先彻底关闭目标应用及关联后台组件（\(processHint(pid: entry.pid, command: entry.command))），再重新核对；App Sweep 不会结束进程")
            }
        }
        // Background services may be registered without a visible process. Ambiguous registrations block execution.
        #if os(macOS)
        let services = try BoundedProcess.run("/bin/launchctl", arguments: ["print", "gui/" + String(userID ?? getuid())], timeout: 3)
        guard !services.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { throw SweepError.incomplete("后台服务列表为空，运行状态未确认") }
        var unresolved = stripDisabledOverrideBlock(services)
        if let applicationPath,(userID ?? getuid()) == getuid(),
           userHome != nil || NativeAcceptance.rules(for:PlatformStamp.current).contains(ApplicationAgentRule.name),
           identifiers.contains(where:{unresolved.contains($0)}) || unresolved.contains(applicationPath) {
            let app=try AppInspector.inspect(applicationPath),home=try userHome ?? SystemIdentity.home()
            // Only exact verified dormant rows may be removed from this check.
            // Process checks above remain unconditional, and an unknown job
            // containing the same vendor/identifier still blocks execution.
            let declarations=try ApplicationAgentRule.dormantDeclarations(home:home,application:applicationPath,identifier:app.bundleIdentifier)
            let labels=Set(declarations.map(\.label))
            unresolved=unresolved.split(separator:"\n",omittingEmptySubsequences:false).filter{line in
                let fields=line.split(whereSeparator:{$0 == " " || $0 == "\t"})
                return !(fields.count == 3 && fields[0] == "0" && (fields[1] == "-" || Int(fields[1]) != nil) && labels.contains(String(fields[2])))
            }.joined(separator:"\n")
        }
        if identifiers.contains(where: { unresolved.contains($0) }) || (applicationPath != nil && unresolved.contains(applicationPath!)) { throw SweepError.denied("关联后台服务仍已注册，运行状态未确认") }
        #endif
    }

    /// Removes the historical `disabled services = { "label" => enabled|disabled }` override table
    /// from `launchctl print gui/<uid>` output so stale enable/disable records of already-unloaded
    /// services do not falsely block uninstalling an idle application.
    static func stripDisabledOverrideBlock(_ output: String) -> String {
        var result: [Substring] = []
        var inDisabledBlock = false
        for line in output.split(separator: "\n", omittingEmptySubsequences: false) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if !inDisabledBlock && trimmed == "disabled services = {" {
                inDisabledBlock = true
                continue
            }
            if inDisabledBlock {
                if trimmed == "}" { inDisabledBlock = false }
                continue
            }
            result.append(line)
        }
        return result.joined(separator: "\n")
    }

    /// Inspects currently running processes belonging to the specified third-party application
    /// (including embedded LoginItems, PlugIns, and XPC/helper binaries inside its `.app` bundle).
    public static func runningProcesses(bundleID: String?, applicationPath: String?) -> [RunningApplicationProcess] {
        guard let bundleID, !bundleID.isEmpty else { return [] }
        let lowerID = bundleID.lowercased()
        if lowerID.hasPrefix("com.apple.") || lowerID == "org.appsweep.app" || lowerID == "com.fantasyce.appsweep" || lowerID.contains("appsweep") {
            return []
        }
        let ownPID = ProcessInfo.processInfo.processIdentifier
        let parentPID = getppid()
        guard let output = try? BoundedProcess.run("/bin/ps", arguments: ["-ww", "-axo", "pid=,ppid=,command="], timeout: 3),
              let entries = try? processesWithParent(output, ownPID: ownPID) else { return [] }
        let ancestors = ancestorPIDs(of: ownPID, in: entries)
        let lowerAppPath = applicationPath?.lowercased()
        var matched: [RunningApplicationProcess] = []
        for entry in entries where entry.pid != ownPID && entry.pid != parentPID && !ancestors.contains(entry.pid) {
            var isMatch = false
            var displayName: String?
            #if os(macOS)
            if let running = NSRunningApplication(processIdentifier: entry.pid) {
                if let actual = running.bundleIdentifier?.lowercased(),
                   actual == lowerID || actual.hasPrefix(lowerID + ".") {
                    isMatch = true
                    displayName = running.localizedName
                }
            }
            #endif
            if !isMatch {
                // Only match when the executable itself (not an unrelated shell's -c argument string)
                // lives inside the target `.app` bundle or directly contains the bundle identifier.
                let lowerCmd = entry.command.lowercased()
                let isShellWrapper = lowerCmd.hasPrefix("zsh ") || lowerCmd.hasPrefix("/bin/zsh ") ||
                    lowerCmd.hasPrefix("sh ") || lowerCmd.hasPrefix("/bin/sh ") ||
                    lowerCmd.hasPrefix("bash ") || lowerCmd.hasPrefix("/bin/bash ")
                if !isShellWrapper {
                    if let lowerAppPath, lowerCmd.hasPrefix(lowerAppPath + "/") {
                        isMatch = true
                    } else if entry.command.contains(bundleID) {
                        isMatch = true
                    }
                }
            }
            guard isMatch else { continue }
            let execPath = entry.command.split(separator: " ", maxSplits: 1).first.map(String.init) ?? entry.command
            if SafetyPolicy.contains("/System", execPath) { continue }
            let leaf = URL(fileURLWithPath: execPath).lastPathComponent
            let name = (displayName?.isEmpty == false ? displayName! : leaf)
            let embedded = (lowerAppPath != nil && (
                entry.command.lowercased().contains(lowerAppPath! + "/contents/library/") ||
                entry.command.lowercased().contains(lowerAppPath! + "/contents/plugins/") ||
                entry.command.lowercased().contains(lowerAppPath! + "/contents/xpcservices/")
            ))
            matched.append(RunningApplicationProcess(
                pid: entry.pid,
                name: name,
                executablePath: execPath,
                isEmbeddedComponent: embedded
            ))
        }
        return matched.sorted { $0.pid < $1.pid }
    }

    /// Terminates running processes (and user-session launchd jobs) belonging to a third-party
    /// application after explicit user confirmation. Never terminates Apple system apps or App Sweep itself.
    public static func terminateProcesses(for bundleID: String, applicationPath: String, force: Bool = true) async throws -> ProcessTerminationResult {
        let lowerID = bundleID.lowercased()
        guard !lowerID.isEmpty,
              !lowerID.hasPrefix("com.apple."),
              lowerID != "org.appsweep.app",
              lowerID != "com.fantasyce.appsweep",
              !lowerID.contains("appsweep") else {
            throw SweepError.denied("不能关停 Apple 系统应用或 App Sweep 自身进程")
        }
        let initial = runningProcesses(bundleID: bundleID, applicationPath: applicationPath)
        var stoppedLabels: [String] = []
        #if os(macOS)
        // 1. Remove user-session launchd jobs matching this bundle ID first so launchd does not respawn them.
        if let listOut = try? BoundedProcess.run("/bin/launchctl", arguments: ["list"], timeout: 3) {
            for line in listOut.split(separator: "\n") {
                let cols = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
                guard cols.count >= 3 else { continue }
                let label = String(cols[2])
                let lowerLabel = label.lowercased()
                if lowerLabel.contains(lowerID) && !lowerLabel.hasPrefix("com.apple.") && !lowerLabel.contains("appsweep") {
                    _ = try? BoundedProcess.capture("/bin/launchctl", arguments: ["remove", label], timeout: 3, mergeStderr: true)
                    stoppedLabels.append(label)
                }
            }
        }
        // 2. Graceful termination pass (NSRunningApplication.terminate + SIGTERM).
        for proc in initial {
            if let running = NSRunningApplication(processIdentifier: proc.pid) {
                running.terminate()
            }
            _ = Darwin.kill(proc.pid, SIGTERM)
        }
        // Wait up to 1.5s for graceful exit.
        for _ in 0..<10 {
            try? await Task.sleep(nanoseconds: 150_000_000)
            if runningProcesses(bundleID: bundleID, applicationPath: applicationPath).isEmpty { break }
        }
        // 3. Force termination pass if requested and any target process is still alive.
        if force {
            let stubborn = runningProcesses(bundleID: bundleID, applicationPath: applicationPath)
            for proc in stubborn {
                if let running = NSRunningApplication(processIdentifier: proc.pid) {
                    running.forceTerminate()
                }
                _ = Darwin.kill(proc.pid, SIGKILL)
            }
            if !stubborn.isEmpty {
                try? await Task.sleep(nanoseconds: 400_000_000)
            }
        }
        #endif
        let remaining = runningProcesses(bundleID: bundleID, applicationPath: applicationPath)
        let remainingPIDs = Set(remaining.map(\.pid))
        let terminatedCount = initial.filter { !remainingPIDs.contains($0.pid) }.count
        return ProcessTerminationResult(
            terminatedCount: terminatedCount,
            remainingProcesses: remaining,
            stoppedLaunchdLabels: stoppedLabels
        )
    }
}
struct CapturedProcess { let status: Int32; let text: String }
enum BoundedProcess {
    static func run(_ executable: String, arguments: [String], timeout: TimeInterval) throws -> String {
        let output = try capture(executable, arguments: arguments, timeout: timeout, mergeStderr: false)
        guard output.status == 0 else { throw SweepError.denied("子进程错误，结果未确认") }
        return output.text
    }
    static func capture(_ executable: String, arguments: [String], timeout: TimeInterval, mergeStderr: Bool, inputFD: Int32? = nil, maxOutputBytes: Int = 2 * 1024 * 1024) throws -> CapturedProcess {
        if let inputFD, inputFD < 3 { throw SweepError.invalid("子进程输入句柄无效") }
        guard !executable.contains("\0"), !arguments.contains(where: { $0.contains("\0") }), timeout > 0, timeout <= 30 else { throw SweepError.invalid("子进程参数无效") }
        let strings = ([executable] + arguments).map { strdup($0) }
        defer { strings.forEach { free($0) } }
        let argv = strings + [nil]
        var output = [CChar](repeating: 0, count: maxOutputBytes); var count = 0; var status: Int32 = -1
        let result = argv.withUnsafeBufferPointer {
            if let inputFD { return as_run_process_with_input(executable,$0.baseAddress,&output,output.count,Int32(timeout*1000),&count,mergeStderr ? 1 : 0,&status,inputFD) }
            return as_run_process(executable,$0.baseAddress,&output,output.count,Int32(timeout*1000),&count,mergeStderr ? 1 : 0,&status)
        }
        guard result == 0 else { throw SweepError.denied(result == -2 ? "子进程超时，结果未确认" : (result == -3 ? "子进程输出截断，结果未确认" : "子进程错误，结果未确认")) }
        let data = output.withUnsafeBytes { Data($0.prefix(count)) }
        guard let text = String(data: data, encoding: .utf8) else { throw SweepError.denied("子进程输出无法读取，结果未确认") }
        return CapturedProcess(status: status, text: text)
    }
}
enum BusyInspector {
    /// Lightweight single-pass open-file snapshot captured once per scan (`lsof -n -P -F pcn`, ~0.3s)
    /// to avoid spawning dozens of slow per-directory `lsof +D` processes during discovery.
    /// Execution time ALWAYS re-runs per-target `BusyInspector.ensureUnused(_:)` before any mutation.
    struct OpenFileSnapshot: Sendable {
        let ownersByPath: [String: Set<String>]

        func busyOwners(for path: String) -> Set<String> {
            let prefix = path.hasSuffix("/") ? path : path + "/"
            var owners = Set<String>()
            if let direct = ownersByPath[path] { owners.formUnion(direct) }
            // SQLite WAL/SHM/journal companion guard: if foo.db is open, foo.db-wal / foo.db-shm are busy too
            for base in Self.sqliteCompanions(of: path) {
                if let direct = ownersByPath[base] { owners.formUnion(direct) }
            }
            for (openPath, procNames) in ownersByPath where openPath.hasPrefix(prefix) {
                owners.formUnion(procNames)
            }
            return owners
        }

        func isBusy(_ path: String) -> Bool { !busyOwners(for: path).isEmpty }

        func ensureUnused(path: String) throws {
            let names = busyOwners(for: path)
            guard names.isEmpty else {
                let owner = "（" + names.sorted().prefix(3).joined(separator: "、") + "）"
                let systemReaders: Set<String> = ["mdworker", "mdworker_shared", "mds", "mds_stores", "iconservicesagent", "iconservicesd", "lsd", "cfprefsd", "nsurlstoraged", "pluginkit"]
                let advice = names.allSatisfy({ systemReaders.contains($0.lowercased()) })
                    ? "系统组件仍在读取，请稍后重新扫描，不要结束系统服务"
                    : "请正常退出相关应用后重新扫描，App Sweep 不会替你结束进程"
                throw SweepError.denied("文件仍被进程使用" + owner + "，已停止整个批次；" + advice)
            }
        }

        private static func sqliteCompanions(of path: String) -> [String] {
            let suffixes = ["-wal", "-shm", "-journal"]
            for s in suffixes where path.hasSuffix(s) {
                let base = String(path.dropLast(s.count))
                return [base] + suffixes.map { base + $0 }
            }
            let lower = path.lowercased()
            if lower.hasSuffix(".db") || lower.hasSuffix(".sqlite") || lower.hasSuffix(".sqlite3") || lower.hasSuffix(".sqlitedb") {
                return suffixes.map { path + $0 }
            }
            return []
        }
    }

    static func captureOpenFileSnapshot() -> OpenFileSnapshot? {
        #if os(macOS)
        guard let output = try? BoundedProcess.capture("/usr/sbin/lsof", arguments: ["-n", "-P", "-F", "cn"], timeout: 5, mergeStderr: false, maxOutputBytes: 16 * 1024 * 1024),
              !output.text.isEmpty else { return nil }
        var map: [String: Set<String>] = [:]
        var currentProc = ""
        for rawLine in output.text.split(separator: "\n", omittingEmptySubsequences: true) {
            guard let tag = rawLine.first else { continue }
            let val = String(rawLine.dropFirst())
            switch tag {
            case "c":
                currentProc = String(val.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }).trimmingCharacters(in: .whitespaces)
            case "n":
                // Only index user-space & Darwin cache paths (skips tens of thousands of /System/Library/Frameworks dylibs)
                if !currentProc.isEmpty && (val.hasPrefix("/Users/") || val.hasPrefix("/private/var/folders/") || val.hasPrefix("/var/folders/")) {
                    map[val, default: []].insert(String(currentProc.prefix(48)))
                }
            default:
                break
            }
        }
        return OpenFileSnapshot(ownersByPath: map)
        #else
        return nil
        #endif
    }

    static func ensureUnused(_ output: CapturedProcess) throws {
        if output.status == 1 && output.text.isEmpty { return }
        // lsof may return1 while still reporting open descriptors. A positive
        // process record always blocks; a warning alone remains unconfirmed.
        let reportsProcess = output.text.components(separatedBy: "\0").contains { field in
            let record = field.trimmingCharacters(in: .newlines)
            return record.first == "p" && record.dropFirst().allSatisfy(\.isNumber) && (Int32(record.dropFirst()) ?? 0) > 0
        }
        if (output.status == 0 && !output.text.isEmpty) || reportsProcess {
            var processRecord = false, names = Set<String>()
            for field in output.text.components(separatedBy: "\0") {
                let record = field.trimmingCharacters(in: .newlines)
                if record.first == "p" { processRecord = (Int32(record.dropFirst()) ?? 0) > 0 }
                else if processRecord && record.first == "c" {
                    let clean = String(record.dropFirst().unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }).trimmingCharacters(in: .whitespaces)
                    if !clean.isEmpty { names.insert(String(clean.prefix(48))) }
                }
            }
            let owner = names.isEmpty ? "" : "（" + names.sorted().prefix(3).joined(separator: "、") + "）"
            // This list changes advice only, never permission or occupancy rules.
            let systemReaders: Set<String> = ["mdworker", "mdworker_shared", "mds", "mds_stores", "iconservicesagent", "iconservicesd", "lsd", "cfprefsd", "nsurlstoraged", "pluginkit"]
            let advice = !names.isEmpty && names.allSatisfy({ systemReaders.contains($0.lowercased()) })
                ? "系统组件仍在读取，请稍后重新扫描，不要结束系统服务"
                : "请正常退出相关应用后重新扫描，App Sweep 不会替你结束进程"
            throw SweepError.denied("文件仍被进程使用" + owner + "，已停止整个批次；" + advice)
        }
        throw SweepError.incomplete("文件占用状态未确认，已停止整个批次。请稍后重新核对。")
    }
    static func ensureUnused(_ snapshot: FileSnapshot, allowReadOnlyLocalization: Bool = false) throws {
        #if os(macOS)
        let mayProveMapping = allowReadOnlyLocalization && snapshot.purpose == .application
        let args = [mayProveMapping ? "-F0pcfatDin" : "-F0pcn"] + (snapshot.identity.isDirectory ? ["+D", snapshot.path] : ["--", snapshot.path])
        let output = try BoundedProcess.capture("/usr/sbin/lsof", arguments: args, timeout: snapshot.purpose == .application ? 30 : 3, mergeStderr: true)
        if mayProveMapping, !(output.status == 1 && output.text.isEmpty) {
            do {
                try LocalizedResourceReader.verify(snapshot:snapshot,references:LocalizedResourceReader.references(output))
                return
            } catch is CancellationError { throw CancellationError() }
            catch { } // Unsafe/unknown references keep the strict occupancy stop.
        }
        try ensureUnused(output)
        #else
        throw SweepError.denied("当前平台未验收文件占用检查")
        #endif
    }
}
