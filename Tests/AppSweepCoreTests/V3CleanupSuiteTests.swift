import Foundation
import XCTest
@testable import AppSweepCore

final class V3CleanupSuiteTests: XCTestCase {
    private func makeTempHome() throws -> String {
        let base = NSHomeDirectory() + "/.appsweep-xctest"
        let root = base + "/v3-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return URL(fileURLWithPath: root).standardizedFileURL.path
    }

    func testTierADirectDeleteImmediatelyFreesSpaceWhileBlockingTierB() async throws {
        let home = try makeTempHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let fm = FileManager.default

        // Create ExtendedToolCache (Cargo crate cache) and DownloadsJunk (stale .dmg + broken .crdownload)
        let cargoBucket = home + "/.cargo/registry/cache/index.crates.io-test"
        try fm.createDirectory(atPath: cargoBucket, withIntermediateDirectories: true)
        let crateData = Data(repeating: 0x41, count: 64 * 1024)
        try crateData.write(to: URL(fileURLWithPath: cargoBucket + "/sample-1.0.crate"))

        let downloads = home + "/Downloads"
        try fm.createDirectory(atPath: downloads, withIntermediateDirectories: true)
        let oldDMG = downloads + "/OldInstaller.dmg"
        let brokenFrag = downloads + "/partial.crdownload"
        try Data(repeating: 0x42, count: 32 * 1024).write(to: URL(fileURLWithPath: oldDMG))
        try Data(repeating: 0x43, count: 16 * 1024).write(to: URL(fileURLWithPath: brokenFrag))
        try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-35 * 86400)], ofItemAtPath: oldDMG)
        try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-48 * 3600)], ofItemAtPath: brokenFrag)

        let policy = SafetyPolicy(
            home: home,
            acceptedPlatform: true,
            validatedRules: NativeAcceptance.allUserRules
        )
        let engine = SweepEngine(policy: policy, vaultPath: home + "/Recovery", fixture: true)
        let report = try await engine.scanJunk()

        let cargoCandidate = try XCTUnwrap(report.candidates.first { $0.path == cargoBucket })
        let dmgCandidate = try XCTUnwrap(report.candidates.first { $0.path == oldDMG })
        let fragCandidate = try XCTUnwrap(report.candidates.first { $0.path == brokenFrag })

        XCTAssertTrue(cargoCandidate.isTierADirectEligible)
        XCTAssertTrue(dmgCandidate.isTierADirectEligible)
        XCTAssertTrue(fragCandidate.isTierADirectEligible)
        XCTAssertTrue(cargoCandidate.selectedByDefault)
        XCTAssertTrue(dmgCandidate.selectedByDefault)
        XCTAssertTrue(fragCandidate.selectedByDefault)

        let plan = try await engine.makePlan(
            reportID: report.id,
            selected: [cargoCandidate.id, dmgCandidate.id, fragCandidate.id],
            includeUserData: false
        )
        let result = try await engine.executeDirect(planID: plan.id, disposition: .directDelete)
        XCTAssertEqual(result.removedItems.count, 3)
        XCTAssertTrue(result.failedItems.isEmpty)
        XCTAssertGreaterThanOrEqual(result.freedBytes, Int64(112 * 1024))
        XCTAssertFalse(fm.fileExists(atPath: cargoBucket))
        XCTAssertFalse(fm.fileExists(atPath: oldDMG))
        XCTAssertFalse(fm.fileExists(atPath: brokenFrag))
        // Recovery vault was never created for Tier A direct deletion!
        XCTAssertFalse(fm.fileExists(atPath: home + "/Recovery"))
    }

    func testDiskTreeScannerMeasuresDirectoryTreeAndRespectsSymlinkLoopGuard() async throws {
        let home = try makeTempHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let fm = FileManager.default

        let bigDir = home + "/BigFolder"
        let subDir = bigDir + "/Nested"
        try fm.createDirectory(atPath: subDir, withIntermediateDirectories: true)
        try Data(repeating: 0x55, count: 2 * 1024 * 1024).write(to: URL(fileURLWithPath: subDir + "/video.mp4"))
        // Create symlink loop back to home — scanner must never follow it
        try fm.createSymbolicLink(atPath: subDir + "/loop", withDestinationPath: home)

        let policy = SafetyPolicy(home: home, acceptedPlatform: true, validatedRules: NativeAcceptance.allUserRules)
        let scanner = DiskTreeScanner(policy: policy)
        let tree = try await scanner.scan(root: home, maxDepth: 4)

        XCTAssertGreaterThanOrEqual(tree.bytes, Int64(2 * 1024 * 1024))
        XCTAssertEqual(tree.children.first?.name, "BigFolder")

        // Verify safe removal through Space Lens
        let clean = try await scanner.remove(paths: [bigDir], disposition: .directDelete)
        XCTAssertEqual(clean.removedItems.count, 1)
        XCTAssertFalse(fm.fileExists(atPath: bigDir))
    }

    func testClutterScannerFindsProjectArtifactsDuplicatesAndLargeFiles() async throws {
        let home = try makeTempHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let fm = FileManager.default

        // 1. Project artifact: node_modules with sibling package.json
        let proj = home + "/Projects/DemoWeb"
        let nm = proj + "/node_modules"
        try fm.createDirectory(atPath: nm, withIntermediateDirectories: true)
        try Data("{\"name\":\"demo\"}".utf8).write(to: URL(fileURLWithPath: proj + "/package.json"))
        try Data(repeating: 0x77, count: 2 * 1024 * 1024).write(to: URL(fileURLWithPath: nm + "/bundle.js"))
        try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-20 * 86400)], ofItemAtPath: proj + "/package.json")

        // 2. Duplicate files + hard link (hard link must NOT be flagged as duplicate!)
        let docs = home + "/Documents"
        try fm.createDirectory(atPath: docs, withIntermediateDirectories: true)
        let payload = Data(repeating: 0xAB, count: 2 * 1024 * 1024)
        let orig = docs + "/report.bin"
        let copy = docs + "/report-copy.bin"
        let hard = docs + "/report-hardlink.bin"
        try payload.write(to: URL(fileURLWithPath: orig))
        try payload.write(to: URL(fileURLWithPath: copy))
        try fm.linkItem(atPath: orig, toPath: hard)

        let policy = SafetyPolicy(home: home, acceptedPlatform: true, validatedRules: NativeAcceptance.allUserRules)
        let clutter = ClutterScanner(policy: policy)

        let artifacts = try await clutter.scanProjectArtifacts(roots: [home + "/Projects"])
        XCTAssertEqual(artifacts.count, 1)
        XCTAssertEqual(artifacts[0].projectName, "DemoWeb")
        XCTAssertEqual(artifacts[0].artifactName, "node_modules")
        XCTAssertTrue(artifacts[0].recommendedByDefault)

        let dups = try await clutter.scanDuplicates(roots: [docs], minBytes: 1_048_576)
        XCTAssertEqual(dups.count, 1)
        XCTAssertEqual(dups[0].items.count, 2, "Hard link shares inode and must not be reported as a duplicate")
        XCTAssertEqual(dups[0].items.filter(\.isPrimaryKeep).count, 1)

        let large = try await clutter.scanLargeOldFiles(roots: [docs], minBytes: 1_048_576)
        XCTAssertEqual(large.count, 2)
    }

    func testOrphanLeftoversDetectionAndApplicationReset() async throws {
        let home = try makeTempHome()
        defer { try? FileManager.default.removeItem(atPath: home) }
        let fm = FileManager.default

        // Create orphan leftover for uninstalled app + protected Apple folder
        let orphanCache = home + "/Library/Caches/com.uninstalled.ghostapp"
        let appleCache = home + "/Library/Caches/com.apple.safekeeper"
        try fm.createDirectory(atPath: orphanCache, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: appleCache, withIntermediateDirectories: true)
        try Data(repeating: 0x33, count: 16 * 1024).write(to: URL(fileURLWithPath: orphanCache + "/data.bin"))
        try Data(repeating: 0x44, count: 16 * 1024).write(to: URL(fileURLWithPath: appleCache + "/sys.bin"))

        let policy = SafetyPolicy(home: home, acceptedPlatform: true, validatedRules: NativeAcceptance.allUserRules)
        let manager = ApplicationManagementService(policy: policy)
        let groups = try await manager.scanOrphanLeftovers(installedApps: [])

        XCTAssertEqual(groups.count, 1)
        XCTAssertEqual(groups[0].bundleIdentifier, "com.uninstalled.ghostapp")

        // Verify cleanup removes orphan and never touches Apple namespace
        let removed = try await manager.removeLeftoverPaths(groups[0].items.map(\.path), disposition: .directDelete)
        XCTAssertEqual(removed.removedItems.count, 1)
        XCTAssertFalse(fm.fileExists(atPath: orphanCache))
        XCTAssertTrue(fm.fileExists(atPath: appleCache))

        // Verify Reset App clears caches/prefs while keeping .app intact
        let fakeApp = home + "/Applications/Resettable.app"
        try fm.createDirectory(atPath: fakeApp + "/Contents/MacOS", withIntermediateDirectories: true)
        let info: [String: Any] = ["CFBundleIdentifier": "org.example.resettable", "CFBundleExecutable": "run", "CFBundleName": "Resettable", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: URL(fileURLWithPath: fakeApp + "/Contents/Info.plist"))
        try Data("#!/bin/sh\n".utf8).write(to: URL(fileURLWithPath: fakeApp + "/Contents/MacOS/run"))
        let appCache = home + "/Library/Caches/org.example.resettable"
        try fm.createDirectory(atPath: appCache, withIntermediateDirectories: true)
        try Data(repeating: 0x11, count: 8192).write(to: URL(fileURLWithPath: appCache + "/c.dat"))

        let reset = try await manager.resetApplication(at: fakeApp, disposition: .directDelete)
        XCTAssertEqual(reset.clearedCount, 1)
        XCTAssertTrue(fm.fileExists(atPath: fakeApp), "Reset must preserve the .app bundle itself")
        XCTAssertFalse(fm.fileExists(atPath: appCache))
    }

    func testSystemTelemetryCapturesLiveDiskAndMemory() async {
        let monitor = SystemTelemetryMonitor()
        let snap = await monitor.sample(includeTopProcesses: true)
        #if os(macOS)
        XCTAssertGreaterThan(snap.diskTotalBytes, 0)
        XCTAssertGreaterThan(snap.memoryTotalBytes, 0)
        XCTAssertGreaterThan(snap.memoryUsedBytes, 0)
        #endif
    }
}
