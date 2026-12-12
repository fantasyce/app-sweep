#if os(macOS)
import XCTest
@testable import AppSweepCore

final class ApplicationLeftoverScannerTests: XCTestCase {
    func testExtractOrphanBundleIDHandlesTeamPrefixGroupPrefixAndBinaryCookies() {
        XCTAssertEqual(
            ApplicationManagementService.extractOrphanBundleID(
                from: "S8EX82NJP6.com.macpaw.CleanMyMac4",
                requiredSuffix: nil,
                optionalSuffix: nil,
                allowTeamOrGroupPrefix: true
            ),
            "com.macpaw.CleanMyMac4"
        )
        XCTAssertEqual(
            ApplicationManagementService.extractOrphanBundleID(
                from: "group.com.example.WidgetApp",
                requiredSuffix: nil,
                optionalSuffix: nil,
                allowTeamOrGroupPrefix: true
            ),
            "com.example.WidgetApp"
        )
        XCTAssertEqual(
            ApplicationManagementService.extractOrphanBundleID(
                from: "com.macpaw.CleanMyMac5.binarycookies",
                requiredSuffix: nil,
                optionalSuffix: ".binarycookies",
                allowTeamOrGroupPrefix: false
            ),
            "com.macpaw.CleanMyMac5"
        )
        XCTAssertNil(
            ApplicationManagementService.extractOrphanBundleID(
                from: "S8EX82NJP6.com.macpaw.CleanMyMac4",
                requiredSuffix: nil,
                optionalSuffix: nil,
                allowTeamOrGroupPrefix: false
            )
        )
    }

    func testOrphanScannerIgnoresLibrarySupportUpdaterAndFindsGroupContainersAndBinaryCookies() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default
        let home = URL(fileURLWithPath: f.home, isDirectory: true)

        let groupDir = home.appendingPathComponent("Library/Group Containers/S8EX82NJP6.com.macpaw.CleanMyMac5", isDirectory: true)
        let httpDir = home.appendingPathComponent("Library/HTTPStorages", isDirectory: true)
        let supportUpdater = home.appendingPathComponent("Library/Application Support/CleanMyMac_5/CleanMyMac_5_Updater.app", isDirectory: true)
        try fm.createDirectory(at: groupDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: httpDir, withIntermediateDirectories: true)
        try fm.createDirectory(at: supportUpdater, withIntermediateDirectories: true)

        let payload = Data(repeating: 0x41, count: 8192)
        try payload.write(to: groupDir.appendingPathComponent("db.sqlite"))
        try payload.write(to: httpDir.appendingPathComponent("com.macpaw.CleanMyMac5.binarycookies"))

        // Simulate an uninstalled main app whose leftover updater .app still sits in ~/Library/Application Support
        let leftoverUpdater = ApplicationIdentity(
            path: supportUpdater.path,
            name: "CleanMyMac_5_Updater",
            bundleIdentifier: "com.macpaw.CleanMyMac5.Updater",
            signed: true,
            protectedReason: AppInspector.librarySupportAppProtectionReason
        )
        let service = ApplicationManagementService(policy: SafetyPolicy(home: f.home, acceptedPlatform: true))
        let groups = try await service.scanOrphanLeftovers(installedApps: [leftoverUpdater])

        let group = try XCTUnwrap(groups.first(where: { $0.bundleIdentifier == "com.macpaw.CleanMyMac5" }))
        let paths = Set(group.items.map(\.path))
        XCTAssertTrue(paths.contains(groupDir.path))
        XCTAssertTrue(paths.contains(httpDir.appendingPathComponent("com.macpaw.CleanMyMac5.binarycookies").path))

        // While the main app IS installed in /Applications, none of its group containers should be flagged as orphans
        let installedMain = ApplicationIdentity(
            path: "/Applications/CleanMyMac_5.app",
            name: "CleanMyMac_5",
            bundleIdentifier: "com.macpaw.CleanMyMac5",
            signed: true,
            protectedReason: AppInspector.privilegedHelperProtectionReason
        )
        let groupsWhileInstalled = try await service.scanOrphanLeftovers(installedApps: [installedMain, leftoverUpdater])
        XCTAssertFalse(groupsWhileInstalled.contains(where: { $0.bundleIdentifier == "com.macpaw.CleanMyMac5" }))
    }

    func testInventoryMarksLibrarySupportAppAsProtected() throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default
        let home = URL(fileURLWithPath: f.home, isDirectory: true)

        let updater = home.appendingPathComponent("Library/Application Support/CleanMyMac_5/CleanMyMac_5_Updater.app/Contents", isDirectory: true)
        try fm.createDirectory(at: updater, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.macpaw.CleanMyMac5.Updater",
            "CFBundleName": "CleanMyMac_5_Updater",
            "CFBundleExecutable": "CleanMyMac_5_Updater"
        ]
        let plistData = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try plistData.write(to: updater.appendingPathComponent("Info.plist"))

        let updaterAppPath = updater.deletingLastPathComponent().path
        let inventory = try AppInspector.inventorySnapshot(
            home: f.home,
            registryLookup: { _ in [] },
            indexLookup: { _ in [updaterAppPath] }
        )
        let found = try XCTUnwrap(inventory.applications.first(where: { $0.path == updaterAppPath }))
        XCTAssertEqual(found.protectedReason, AppInspector.librarySupportAppProtectionReason)
        XCTAssertFalse(found.isVisibleByDefaultInCatalog)
    }

    func testDuplicateLocationLabelsAndProtectedProcessTerminationGuards() async throws {
        let standardApp = ApplicationIdentity(
            path: "/Applications/Financial Assistant.app",
            name: "Financial Assistant",
            bundleIdentifier: "com.example.financial",
            signed: true,
            protectedReason: nil
        )
        let rollbackApp = ApplicationIdentity(
            path: "/Users/alice/.finance/reports/2026-09-27/rollback/Financial Assistant.app",
            name: "Financial Assistant",
            bundleIdentifier: "com.example.financial",
            signed: true,
            protectedReason: nil
        )
        XCTAssertTrue(standardApp.isInStandardApplicationsFolder)
        XCTAssertEqual(standardApp.compactLocationLabel, "应用程序")
        XCTAssertFalse(rollbackApp.isInStandardApplicationsFolder)
        XCTAssertEqual(rollbackApp.compactLocationLabel, "~/.finance/…/rollback")

        XCTAssertTrue(ActivityInspector.runningProcesses(bundleID: "com.apple.Finder", applicationPath: "/System/Library/CoreServices/Finder.app").isEmpty)
        XCTAssertTrue(ActivityInspector.runningProcesses(bundleID: "org.appsweep.app", applicationPath: "/Applications/App Sweep.app").isEmpty)
        do {
            _ = try await ActivityInspector.terminateProcesses(for: "com.apple.Finder", applicationPath: "/System/Library/CoreServices/Finder.app")
            XCTFail("Must refuse terminating Apple system apps")
        } catch is SweepError {
            // expected
        }
        do {
            _ = try await ActivityInspector.terminateProcesses(for: "org.appsweep.app", applicationPath: "/Applications/App Sweep.app")
            XCTFail("Must refuse terminating App Sweep itself")
        } catch is SweepError {
            // expected
        }
    }

    func testInstalledPrivilegedHelperInspectorDiscoveryAndLabelGuards() throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default
        let fakeLib = f.home + "/FakeSystemLibrary"
        try fm.createDirectory(atPath: fakeLib + "/PrivilegedHelperTools", withIntermediateDirectories: true)
        try fm.createDirectory(atPath: fakeLib + "/LaunchDaemons", withIntermediateDirectories: true)

        let appDir = f.home + "/Applications/HelperDemo.app/Contents"
        try fm.createDirectory(atPath: appDir, withIntermediateDirectories: true)
        let plist: [String: Any] = [
            "CFBundleIdentifier": "com.example.helperdemo",
            "CFBundleName": "HelperDemo",
            "CFBundleExecutable": "HelperDemo",
            "SMPrivilegedExecutables": [
                "com.example.helperdemo.Agent": "identifier \"com.example.helperdemo.Agent\""
            ]
        ]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: appDir + "/Info.plist"))
        try Data("bin".utf8).write(to: URL(fileURLWithPath: fakeLib + "/PrivilegedHelperTools/com.example.helperdemo.Agent"))
        try Data("plist".utf8).write(to: URL(fileURLWithPath: fakeLib + "/LaunchDaemons/com.example.helperdemo.Agent.plist"))

        let helpers = InstalledPrivilegedHelperInspector.installedHelpers(
            for: f.home + "/Applications/HelperDemo.app",
            libraryRoot: fakeLib
        )
        XCTAssertEqual(helpers.count, 1)
        XCTAssertEqual(helpers.first?.label, "com.example.helperdemo.Agent")
        XCTAssertEqual(helpers.first?.existingPaths.count, 2)

        // Shell script safety & allowlist checks
        XCTAssertTrue(InstalledPrivilegedHelperInspector.isSafeRemovableLabel("com.macpaw.CleanMyMac5.Agent"))
        XCTAssertFalse(InstalledPrivilegedHelperInspector.isSafeRemovableLabel("com.apple.system.helper"))
        XCTAssertFalse(InstalledPrivilegedHelperInspector.isSafeRemovableLabel("org.appsweep.system-service"))
        XCTAssertFalse(InstalledPrivilegedHelperInspector.isSafeRemovableLabel("com.bad;rm -rf /"))
        XCTAssertFalse(InstalledPrivilegedHelperInspector.isSafeRemovableLabel("../etc/passwd"))
        let script = try InstalledPrivilegedHelperInspector.removalShellScript(for: ["com.example.helperdemo.Agent"], libraryRoot: fakeLib)
        XCTAssertTrue(script.contains("/bin/launchctl bootout system/com.example.helperdemo.Agent"))
        XCTAssertTrue(script.contains("/bin/rm -f '\(fakeLib)/LaunchDaemons/com.example.helperdemo.Agent.plist' '\(fakeLib)/PrivilegedHelperTools/com.example.helperdemo.Agent'"))
        XCTAssertThrowsError(try InstalledPrivilegedHelperInspector.removalShellScript(for: ["com.apple.foo"]))

        // Verify disabled services override table is stripped while active services remain intact
        let sampleLaunchctl = """
            services = {
                0 - com.example.active
            }
            disabled services = {
                "com.macpaw.CleanMyMac5.Updater" => enabled
                "com.macpaw.CleanMyMac5.HealthMonitor" => enabled
            }
        """
        let stripped = ActivityInspector.stripDisabledOverrideBlock(sampleLaunchctl)
        XCTAssertTrue(stripped.contains("com.example.active"))
        XCTAssertFalse(stripped.contains("com.macpaw.CleanMyMac5"))

        // Verify non-privileged osascript runner executes cleanly without BoundedProcess 30s timeout rejection
        let (status, text) = try InstalledPrivilegedHelperInspector.runInteractiveOsascript("return \"ok\"")
        XCTAssertEqual(status, 0)
        XCTAssertEqual(text.trimmingCharacters(in: .whitespacesAndNewlines), "ok")
    }

    func testTargetedPostUninstallLeftoverCleanupOnlyTouchesTargetApp() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default
        let targetGroup = f.home + "/Library/Group Containers/S8EX82NJP6.com.demo.TargetApp"
        let targetChildCache = f.home + "/Library/Caches/com.demo.TargetApp.Helper"
        let unrelatedCache = f.home + "/Library/Caches/com.demo.OtherUninstalledApp"
        for dir in [targetGroup, targetChildCache, unrelatedCache] {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
            try Data(repeating: 0x55, count: 8192).write(to: URL(fileURLWithPath: dir + "/data.bin"))
        }
        let service = ApplicationManagementService(policy: SafetyPolicy(home: f.home, acceptedPlatform: true))
        let res = try await service.removeLeftoversForUninstalledApp(
            bundleIdentifier: "com.demo.TargetApp",
            installedApps: [],
            disposition: .directDelete
        )
        XCTAssertEqual(res.removedItems.count, 2)
        XCTAssertFalse(fm.fileExists(atPath: targetGroup))
        XCTAssertFalse(fm.fileExists(atPath: targetChildCache))
        XCTAssertTrue(fm.fileExists(atPath: unrelatedCache), "Unrelated app leftovers must remain untouched")
    }

    func testOrphanScannerCoversEmptyDirsGenericUpdaterSuffixAndLaunchAgentSupportFolder() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default

        // 1. 0-byte empty directories in Application Scripts & Caches
        let emptyScriptDir = f.home + "/Library/Application Scripts/S8EX82NJP6.com.macpaw.CleanMyMac5"
        let emptyCacheDir = f.home + "/Library/Caches/com.macpaw.CleanMyMac5"
        try fm.createDirectory(atPath: emptyScriptDir, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: emptyCacheDir, withIntermediateDirectories: true)

        // 2. HTTPStorages ending in generic ".Updater" while another app has an embedded "Updater.app"
        let updaterHTTP = f.home + "/Library/HTTPStorages/com.macpaw.CleanMyMac5.Updater"
        try fm.createDirectory(atPath: updaterHTTP, withIntermediateDirectories: true)
        try Data(repeating: 0x22, count: 4096).write(to: URL(fileURLWithPath: updaterHTTP + "/http.db"))

        // 3. Orphan LaunchAgent pointing to ~/Library/Application Support/CleanMyMac_5/CleanMyMac_5_Updater.app
        let supportDir = f.home + "/Library/Application Support/CleanMyMac_5"
        let updaterBin = supportDir + "/CleanMyMac_5_Updater.app/Contents/MacOS/CleanMyMac_5_Updater"
        try fm.createDirectory(atPath: URL(fileURLWithPath: updaterBin).deletingLastPathComponent().path, withIntermediateDirectories: true)
        try Data("bin".utf8).write(to: URL(fileURLWithPath: updaterBin))
        let agentsDir = f.home + "/Library/LaunchAgents"
        try fm.createDirectory(atPath: agentsDir, withIntermediateDirectories: true)
        let agentPlistPath = agentsDir + "/com.macpaw.CleanMyMac5.Updater.plist"
        let agentPlist: [String: Any] = [
            "Label": "com.macpaw.CleanMyMac5.Updater",
            "AssociatedBundleIdentifiers": "com.macpaw.CleanMyMac5",
            "ProgramArguments": [updaterBin]
        ]
        try PropertyListSerialization.data(fromPropertyList: agentPlist, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: agentPlistPath))

        let unrelatedEmbeddedUpdater = ApplicationIdentity(
            path: "/Applications/SomeOtherApp.app/Contents/Helpers/Updater.app",
            name: "Updater",
            bundleIdentifier: "com.other.SomeApp.Updater",
            signed: true,
            protectedReason: nil
        )
        let service = ApplicationManagementService(policy: SafetyPolicy(home: f.home, acceptedPlatform: true))
        let groups = try await service.scanOrphanLeftovers(installedApps: [unrelatedEmbeddedUpdater])
        let allPaths = Set(groups.flatMap { $0.items.map(\.path) })
        XCTAssertTrue(allPaths.contains(emptyScriptDir), "0-byte empty Application Scripts orphan must be detected")
        XCTAssertTrue(allPaths.contains(emptyCacheDir), "0-byte empty Caches orphan must be detected")
        XCTAssertTrue(allPaths.contains(updaterHTTP), "Generic .Updater suffix must not be masked by unrelated embedded Updater.app")
        XCTAssertTrue(allPaths.contains(agentPlistPath), "Orphan LaunchAgent plist must be detected")
        XCTAssertTrue(allPaths.contains(supportDir), "Support folder referenced by orphan LaunchAgent must be detected")

        let res = try await service.removeLeftoversForUninstalledApp(
            bundleIdentifier: "com.macpaw.CleanMyMac5",
            installedApps: [unrelatedEmbeddedUpdater],
            disposition: .directDelete
        )
        XCTAssertEqual(res.removedItems.count, 5)
        XCTAssertFalse(fm.fileExists(atPath: supportDir))
        XCTAssertFalse(fm.fileExists(atPath: agentPlistPath))
        XCTAssertFalse(fm.fileExists(atPath: emptyScriptDir))
        XCTAssertFalse(fm.fileExists(atPath: updaterHTTP))
    }
}
#endif
