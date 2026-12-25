#if os(macOS)
import XCTest
@testable import AppSweepCore
@testable import AppSweepApp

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

    func testEnsureStoppedExcludesCallerAncestorChainButStillBlocksSiblingAndReportsProcess() throws {
        let sample = """
          100     1 /bin/zsh -c app-sweep scan --app "/Applications/Demo.app"
          200   100 /bin/sh -c app-sweep scan --app "/Applications/Demo.app"
          300   200 app-sweep scan --app "/Applications/Demo.app"
          400   300 /bin/sh -c sleep 10 "/Applications/Demo.app"
        """
        let entries = try ActivityInspector.processesWithParent(sample, ownPID: 300)
        XCTAssertEqual(entries.count, 4)
        let ancestors = ActivityInspector.ancestorPIDs(of: 300, in: entries)
        XCTAssertEqual(ancestors, Set([100, 200]))
        XCTAssertFalse(ancestors.contains(300))
        XCTAssertFalse(ancestors.contains(400))
        XCTAssertFalse(ancestors.contains(1))

        let fakeAppPath = "/tmp/FakeAppSweepEnsureStopped-\(UUID().uuidString).app"
        let sibling = Process()
        sibling.executableURL = URL(fileURLWithPath: "/bin/sh")
        sibling.arguments = ["-c", "while :; do sleep 1; done", fakeAppPath]
        try sibling.run()
        defer {
            if sibling.isRunning {
                sibling.terminate()
                sibling.waitUntilExit()
            }
        }
        let pid = sibling.processIdentifier

        do {
            try ActivityInspector.ensureStopped(bundleID: "com.example.fakeensurestopped", applicationPath: fakeAppPath)
            XCTFail("Unauthenticated sibling process referencing app path must still block ensureStopped")
        } catch {
            let msg = error.localizedDescription
            XCTAssertTrue(msg.contains("PID \(pid)"), "Expected PID in denial message, got: \(msg)")
            XCTAssertTrue(msg.contains("sh"), "Expected process name in denial message, got: \(msg)")
        }
        XCTAssertNoThrow(
            try ActivityInspector.ensureStopped(
                bundleID: "com.example.fakeensurestopped",
                applicationPath: fakeAppPath,
                inspectionProcess: { $0 == pid }
            )
        )
    }

    func testOrphanFamilyGroupingAndFriendlyDisplayName() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default
        let prefsDir = f.home + "/Library/Preferences"
        try fm.createDirectory(atPath: prefsDir, withIntermediateDirectories: true)

        let familyPlists = [
            "app.example.assistant.plist",
            "app.example.assistant.candidate.20260725t020100z-sample-run.plist",
            "app.example.assistant.candidate.20260726t030100z-bbb-check.plist",
            "app.example.assistant.candidate.20260727t040100z-ccc-check.plist",
            "app.example.assistant.beginner-study.0000000000000001.plist",
            "app.example.assistant.beginner-study.0000000000000002.plist"
        ]
        for file in familyPlists {
            try Data("plist".utf8).write(to: URL(fileURLWithPath: prefsDir + "/" + file))
        }
        // Distinct 4-segment apps with no 3-segment anchor must stay separate
        try Data("a".utf8).write(to: URL(fileURLWithPath: prefsDir + "/com.org.team.AlphaApp.plist"))
        try Data("b".utf8).write(to: URL(fileURLWithPath: prefsDir + "/com.org.team.BetaApp.plist"))

        let service = ApplicationManagementService(policy: SafetyPolicy(home: f.home, acceptedPlatform: true))
        let groups = try await service.scanOrphanLeftovers(installedApps: [])

        let family = try XCTUnwrap(groups.first { $0.bundleIdentifier == "app.example.assistant" })
        XCTAssertEqual(family.displayName, "Assistant")
        XCTAssertEqual(family.items.count, 6)
        XCTAssertTrue(groups.contains { $0.bundleIdentifier == "com.org.team.AlphaApp" && $0.displayName == "AlphaApp" })
        XCTAssertTrue(groups.contains { $0.bundleIdentifier == "com.org.team.BetaApp" && $0.displayName == "BetaApp" })

        // Removing the main plist should still collapse the remaining sub-domain plists under the 3-segment root
        try fm.removeItem(atPath: prefsDir + "/app.example.assistant.plist")
        let fallbackGroups = try await service.scanOrphanLeftovers(installedApps: [])
        let fallbackFamily = try XCTUnwrap(fallbackGroups.first { $0.bundleIdentifier == "app.example.assistant" })
        XCTAssertEqual(fallbackFamily.displayName, "Assistant")
        XCTAssertEqual(fallbackFamily.items.count, 5)

        XCTAssertEqual(ApplicationManagementService.friendlyDisplayName(for: "com.macpaw.CleanMyMac5.Updater"), "CleanMyMac5")
    }

    func testPreviewAndPostUninstallLeftoverSweepIncludingCrashReporterAndKeepUserDataMode() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(); defer { try? f.clean() }
        let fm = FileManager.default

        let appPath = f.home + "/Applications/DemoAgent.app"
        let macOSDir = appPath + "/Contents/MacOS"
        try fm.createDirectory(atPath: macOSDir, withIntermediateDirectories: true)
        let infoPlist: [String: Any] = [
            "CFBundleIdentifier": "app.demo.agent",
            "CFBundleName": "DemoAgent",
            "CFBundleExecutable": "DemoAgent"
        ]
        try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: appPath + "/Contents/Info.plist"))
        let execPath = macOSDir + "/DemoAgent"
        try Data("#!/bin/sh\n".utf8).write(to: URL(fileURLWithPath: execPath))
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: execPath)

        let cachesDir = f.home + "/Library/Caches/app.demo.agent"
        let savedStateDir = f.home + "/Library/Saved Application State/app.demo.agent.savedState"
        let prefsDir = f.home + "/Library/Preferences"
        let crashDir = f.home + "/Library/Application Support/CrashReporter"
        for dir in [cachesDir, savedStateDir, prefsDir, crashDir] {
            try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
        }
        try Data("c".utf8).write(to: URL(fileURLWithPath: cachesDir + "/cache.bin"))
        try Data("s".utf8).write(to: URL(fileURLWithPath: savedStateDir + "/windows.plist"))
        let mainPref = prefsDir + "/app.demo.agent.plist"
        let subPref = prefsDir + "/app.demo.agent.candidate.001.plist"
        try Data("p1".utf8).write(to: URL(fileURLWithPath: mainPref))
        try Data("p2".utf8).write(to: URL(fileURLWithPath: subPref))
        let appCrash = crashDir + "/DemoAgent_11111111-2222-3333-4444-555555555555.plist"
        let nodeCrash = crashDir + "/node_11111111-2222-3333-4444-555555555555.plist"
        try Data("crash".utf8).write(to: URL(fileURLWithPath: appCrash))
        try Data("node".utf8).write(to: URL(fileURLWithPath: nodeCrash))

        let matchedCrash = ApplicationManagementService.crashReporterPlistPaths(forApplicationAt: appPath, home: f.home)
        XCTAssertEqual(matchedCrash, [appCrash])

        let service = ApplicationManagementService(policy: SafetyPolicy(home: f.home, acceptedPlatform: true))
        let installedApp = ApplicationIdentity(path: appPath, name: "DemoAgent", bundleIdentifier: "app.demo.agent", signed: false, protectedReason: nil)
        let previewAll = try await service.previewLeftoversAfterUninstall(
            bundleIdentifier: "app.demo.agent",
            applicationPath: appPath,
            installedApps: [installedApp],
            includeUserData: true
        )
        XCTAssertEqual(Set(previewAll.map(\.path)), Set([cachesDir, savedStateDir, mainPref, subPref, appCrash]))

        // If a second copy remains installed, preview must return empty
        let duplicateCopy = ApplicationIdentity(path: "/Applications/DemoAgent.app", name: "DemoAgent", bundleIdentifier: "app.demo.agent", signed: false, protectedReason: nil)
        let previewWithDuplicate = try await service.previewLeftoversAfterUninstall(
            bundleIdentifier: "app.demo.agent",
            applicationPath: appPath,
            installedApps: [installedApp, duplicateCopy],
            includeUserData: true
        )
        XCTAssertTrue(previewWithDuplicate.isEmpty)

        // Keep-user-data mode removes only non-user-data leftovers (Caches, SavedState, CrashReporter)
        let keepDataRes = try await service.removeLeftoversForUninstalledApp(
            bundleIdentifier: "app.demo.agent",
            installedApps: [],
            includeUserData: false,
            crashReporterPaths: matchedCrash,
            disposition: .directDelete
        )
        XCTAssertEqual(keepDataRes.removedItems.count, 3)
        XCTAssertFalse(fm.fileExists(atPath: cachesDir))
        XCTAssertFalse(fm.fileExists(atPath: savedStateDir))
        XCTAssertFalse(fm.fileExists(atPath: appCrash))
        XCTAssertTrue(fm.fileExists(atPath: mainPref))
        XCTAssertTrue(fm.fileExists(atPath: subPref))
        XCTAssertTrue(fm.fileExists(atPath: nodeCrash))

        // Thorough mode removes remaining user-data preferences while still protecting unrelated CrashReporter plists
        let fullRes = try await service.removeLeftoversForUninstalledApp(
            bundleIdentifier: "app.demo.agent",
            installedApps: [],
            includeUserData: true,
            crashReporterPaths: matchedCrash,
            disposition: .directDelete
        )
        XCTAssertEqual(fullRes.removedItems.count, 2)
        XCTAssertFalse(fm.fileExists(atPath: mainPref))
        XCTAssertFalse(fm.fileExists(atPath: subPref))
        XCTAssertTrue(fm.fileExists(atPath: nodeCrash))
    }

    @MainActor
    func testSweepStoreDefaultsIncludeUserDataOnlyInUninstallWorkspace() {
        XCTAssertTrue(SweepStore.defaultIncludeUserData(for: .uninstall))
        XCTAssertFalse(SweepStore.defaultIncludeUserData(for: .junk))
        XCTAssertFalse(SweepStore.defaultIncludeUserData(for: .recovery))
    }
}
#endif
