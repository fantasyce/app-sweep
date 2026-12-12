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
}
#endif
