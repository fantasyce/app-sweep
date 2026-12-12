import Foundation
#if os(macOS)
import Darwin
import IOKit.ps
#endif

public struct ProcessConsumer: Identifiable, Sendable, Hashable, Codable {
    public var id: Int32 { pid }
    public let pid: Int32
    public let name: String
    public let cpuPercent: Double
    public let memoryPercent: Double
}

public struct SystemTelemetrySnapshot: Sendable, Codable {
    public let capturedAt: Date
    public let diskTotalBytes: Int64
    public let diskAvailableBytes: Int64
    public let trashBytes: Int64
    public let memoryTotalBytes: UInt64
    public let memoryUsedBytes: UInt64
    public let cpuUsagePercent: Double
    public let networkDownBytesPerSec: Double
    public let networkUpBytesPerSec: Double
    public let batteryPercent: Int?
    public let batteryCharging: Bool
    public let topProcesses: [ProcessConsumer]

    public var diskUsedBytes: Int64 { max(0, diskTotalBytes - diskAvailableBytes) }
    public var diskUsedRatio: Double { diskTotalBytes > 0 ? Double(diskUsedBytes) / Double(diskTotalBytes) : 0 }
    public var memoryUsedRatio: Double { memoryTotalBytes > 0 ? Double(memoryUsedBytes) / Double(memoryTotalBytes) : 0 }
}

/// Low-overhead native Darwin hardware telemetry collector for Menu Bar & CLI `status`.
public actor SystemTelemetryMonitor {
    private var prevCPUTicks: (user: UInt64, sys: UInt64, idle: UInt64, nice: UInt64)?
    private var prevNetBytes: (down: UInt64, up: UInt64, timestamp: TimeInterval)?
    private var lastTrashCheck: (timestamp: TimeInterval, bytes: Int64) = (0, 0)

    public init() {}

    public func sample(includeTopProcesses: Bool = false) -> SystemTelemetrySnapshot {
        #if os(macOS)
        let nowUptime = ProcessInfo.processInfo.systemUptime
        let (diskTotal, diskAvail) = Self.diskUsage()
        let (memTotal, memUsed) = Self.memoryUsage()
        let cpu = sampleCPU()
        let (downRate, upRate) = sampleNetwork(now: nowUptime)
        let (batPct, batCharging) = Self.batteryStatus()

        if nowUptime - lastTrashCheck.timestamp > 15 {
            let trashPath = NSHomeDirectory() + "/.Trash"
            var st = stat()
            let tb = lstat(trashPath, &st) == 0 ? DiskTreeScanner.quickPhysicalSize(path: trashPath, rootDevice: UInt64(st.st_dev)) : 0
            lastTrashCheck = (nowUptime, tb)
        }

        let topProcs = includeTopProcesses ? Self.fetchTopProcesses() : []
        return SystemTelemetrySnapshot(
            capturedAt: Date(),
            diskTotalBytes: diskTotal,
            diskAvailableBytes: diskAvail,
            trashBytes: lastTrashCheck.bytes,
            memoryTotalBytes: memTotal,
            memoryUsedBytes: memUsed,
            cpuUsagePercent: cpu,
            networkDownBytesPerSec: downRate,
            networkUpBytesPerSec: upRate,
            batteryPercent: batPct,
            batteryCharging: batCharging,
            topProcesses: topProcs
        )
        #else
        return SystemTelemetrySnapshot(
            capturedAt: Date(), diskTotalBytes: 0, diskAvailableBytes: 0, trashBytes: 0,
            memoryTotalBytes: 0, memoryUsedBytes: 0, cpuUsagePercent: 0,
            networkDownBytesPerSec: 0, networkUpBytesPerSec: 0,
            batteryPercent: nil, batteryCharging: false, topProcesses: []
        )
        #endif
    }

    #if os(macOS)
    private static func diskUsage() -> (total: Int64, available: Int64) {
        let url = URL(fileURLWithPath: "/")
        if let values = try? url.resourceValues(forKeys: [.volumeTotalCapacityKey, .volumeAvailableCapacityForImportantUsageKey, .volumeAvailableCapacityKey]) {
            let total = Int64(values.volumeTotalCapacity ?? 0)
            let avail = values.volumeAvailableCapacityForImportantUsage ?? Int64(values.volumeAvailableCapacity ?? 0)
            return (total, avail)
        }
        return (0, 0)
    }

    private static func memoryUsage() -> (total: UInt64, used: UInt64) {
        let total = ProcessInfo.processInfo.physicalMemory
        var vmStats = vm_statistics64()
        var count = mach_msg_type_number_t(MemoryLayout<vm_statistics64_data_t>.size / MemoryLayout<integer_t>.size)
        let host = mach_host_self()
        let result = withUnsafeMutablePointer(to: &vmStats) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                host_statistics64(host, HOST_VM_INFO64, intPtr, &count)
            }
        }
        guard result == KERN_SUCCESS else { return (total, 0) }
        var pageSize: vm_size_t = 0
        host_page_size(host, &pageSize)
        let ps = UInt64(pageSize)
        let active = UInt64(vmStats.active_count) * ps
        let wired = UInt64(vmStats.wire_count) * ps
        let compressed = UInt64(vmStats.compressor_page_count) * ps
        return (total, min(total, active + wired + compressed))
    }

    private func sampleCPU() -> Double {
        var info = host_cpu_load_info()
        var count = mach_msg_type_number_t(MemoryLayout<host_cpu_load_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { intPtr in
                host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, intPtr, &count)
            }
        }
        guard result == KERN_SUCCESS else { return 0 }
        let user = UInt64(info.cpu_ticks.0)
        let sys = UInt64(info.cpu_ticks.1)
        let idle = UInt64(info.cpu_ticks.2)
        let nice = UInt64(info.cpu_ticks.3)
        defer { prevCPUTicks = (user, sys, idle, nice) }
        guard let prev = prevCPUTicks else {
            let total = user + sys + idle + nice
            return total > 0 ? Double(user + sys + nice) / Double(total) * 100.0 : 0
        }
        let dUser = user &- prev.user
        let dSys = sys &- prev.sys
        let dIdle = idle &- prev.idle
        let dNice = nice &- prev.nice
        let dTotal = dUser + dSys + dIdle + dNice
        if dTotal > 0 {
            return min(100, max(0, Double(dUser + dSys + dNice) / Double(dTotal) * 100.0))
        }
        // Fallback when kernel CPU tick counters have not advanced yet within a short CLI interval:
        // estimate instantaneous load from 1-minute load average normalized by active CPU count.
        var load: [Double] = [0, 0, 0]
        let cores = max(1, ProcessInfo.processInfo.activeProcessorCount)
        if getloadavg(&load, 1) > 0, load[0] > 0 {
            return min(100, max(0, (load[0] / Double(cores)) * 100.0))
        }
        return 0
    }

    private func sampleNetwork(now: TimeInterval) -> (down: Double, up: Double) {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return (0, 0) }
        defer { freeifaddrs(ifaddr) }
        var totalDown: UInt64 = 0
        var totalUp: UInt64 = 0
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            let flags = Int32(current.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_LOOPBACK) == 0 else { continue }
            guard let addr = current.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK),
                  let dataPtr = current.pointee.ifa_data else { continue }
            let netData = dataPtr.assumingMemoryBound(to: if_data.self).pointee
            totalDown &+= UInt64(netData.ifi_ibytes)
            totalUp &+= UInt64(netData.ifi_obytes)
        }
        defer { prevNetBytes = (totalDown, totalUp, now) }
        guard let prev = prevNetBytes, now > prev.timestamp else { return (0, 0) }
        let dt = now - prev.timestamp
        let dDown = totalDown >= prev.down ? Double(totalDown - prev.down) / dt : 0
        let dUp = totalUp >= prev.up ? Double(totalUp - prev.up) / dt : 0
        return (dDown, dUp)
    }

    private static func batteryStatus() -> (percent: Int?, charging: Bool) {
        guard let snapshot = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(),
              let list = IOPSCopyPowerSourcesList(snapshot)?.takeRetainedValue() as? [CFTypeRef] else {
            return (nil, false)
        }
        for ps in list {
            guard let desc = IOPSGetPowerSourceDescription(snapshot, ps)?.takeUnretainedValue() as? [String: Any],
                  let current = desc[kIOPSCurrentCapacityKey] as? Int,
                  let maxCap = desc[kIOPSMaxCapacityKey] as? Int, maxCap > 0 else { continue }
            let pct = Int(round(Double(current) / Double(maxCap) * 100.0))
            let charging = (desc[kIOPSIsChargingKey] as? Bool) ?? false
            return (pct, charging)
        }
        return (nil, false)
    }

    private static func fetchTopProcesses() -> [ProcessConsumer] {
        guard let out = try? BoundedProcess.capture("/bin/ps", arguments: ["-Arco", "pid=,pcpu=,pmem=,comm="], timeout: 3, mergeStderr: false),
              out.status == 0 else { return [] }
        var procs: [ProcessConsumer] = []
        for line in out.text.split(separator: "\n").prefix(6) {
            let parts = line.trimmingCharacters(in: .whitespaces).split(maxSplits: 3, whereSeparator: { $0.isWhitespace })
            guard parts.count == 4, let pid = Int32(parts[0]),
                  let cpu = Double(parts[1]), let mem = Double(parts[2]) else { continue }
            let comm = URL(fileURLWithPath: String(parts[3])).lastPathComponent
            procs.append(ProcessConsumer(pid: pid, name: comm, cpuPercent: cpu, memoryPercent: mem))
        }
        return procs
    }
    #endif
}
