import Foundation
import Darwin
@testable import AppSweepCore

/// Comprehensive native macOS acceptance suite for App Sweep v3.x cleanup & safety rules.
/// Runs directly on macOS without requiring Xcode's XCTest framework.
@MainActor func v3ParityChecks() async throws {
    let f = try OwnedFixture()
    defer { try? f.finish() }

    // 1. Platform Acceptance Unlock (no exact OS build lock)
    let stamp = try checkUnwrap(PlatformStamp.current, "PlatformStamp.current missing")
    try check(NativeAcceptance.isSupported(stamp), "Current macOS platform must be supported")
    try check(SafetyPolicy.current.executionEnabled, "SafetyPolicy.current must enable execution on current macOS \(stamp.major).\(stamp.minor).\(stamp.patch) (\(stamp.build))")
    try check(SafetyPolicy.current.limitation == nil, "No platform limitation expected on supported macOS")
    let fakeOld = PlatformStamp(major: 11, minor: 7, patch: 0, build: "20G1427", architecture: "arm64")
    try check(!NativeAcceptance.isSupported(fakeOld), "macOS 11 must remain unsupported")
    print("PASS [v3-1] Platform build lock removed; macOS \(stamp.major).\(stamp.minor).\(stamp.patch) (\(stamp.build)) enabled")

    // 2. Extended Dev Caches + AI Caches + Downloads Junk + Tier A Direct Delete (immediately frees space)
    let cargoBucket = f.home + "/.cargo/registry/cache/index.crates.io-native"
    try fm.createDirectory(atPath: cargoBucket, withIntermediateDirectories: true)
    try Data(repeating: 0x41, count: 128 * 1024).write(to: URL(fileURLWithPath: cargoBucket + "/tokio-1.0.crate"))

    let claudeDebug = f.home + "/.claude/debug/session-old.log"
    try fm.createDirectory(atPath: f.home + "/.claude/debug", withIntermediateDirectories: true)
    try Data(repeating: 0x42, count: 64 * 1024).write(to: URL(fileURLWithPath: claudeDebug))

    let downloads = f.home + "/Downloads"
    try fm.createDirectory(atPath: downloads, withIntermediateDirectories: true)
    let oldDMG = downloads + "/LegacyTool.dmg"
    let broken = downloads + "/aborted.crdownload"
    try Data(repeating: 0x43, count: 96 * 1024).write(to: URL(fileURLWithPath: oldDMG))
    try Data(repeating: 0x44, count: 32 * 1024).write(to: URL(fileURLWithPath: broken))
    try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-40 * 86400)], ofItemAtPath: oldDMG)
    try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-36 * 3600)], ofItemAtPath: broken)

    let engine = try f.engine(rules: NativeAcceptance.allUserRules)
    let report = try await engine.scanJunk()
    let cargoCand = try checkUnwrap(report.candidates.first { $0.path == cargoBucket }, "Cargo cache not discovered")
    let aiCand = try checkUnwrap(report.candidates.first { $0.path == claudeDebug }, "AI cache not discovered")
    let dmgCand = try checkUnwrap(report.candidates.first { $0.path == oldDMG }, "Old DMG not discovered")
    let brokenCand = try checkUnwrap(report.candidates.first { $0.path == broken }, "Broken download not discovered")

    try check(cargoCand.allowed && cargoCand.isTierADirectEligible && cargoCand.selectedByDefault, "Cargo candidate must be Tier A recommended")
    try check(aiCand.allowed && aiCand.isTierADirectEligible && aiCand.selectedByDefault, "AI cache candidate must be Tier A recommended")
    try check(dmgCand.allowed && dmgCand.isTierADirectEligible && dmgCand.selectedByDefault, "Old DMG must be Tier A recommended")
    try check(brokenCand.allowed && brokenCand.isTierADirectEligible && brokenCand.selectedByDefault, "Broken fragment must be Tier A recommended")

    // TOCTOU Check: swap broken fragment into symlink after scan -> executeDirect must refuse it safely!
    let plan = try await engine.makePlan(reportID: report.id, selected: [cargoCand.id, aiCand.id, dmgCand.id, brokenCand.id], includeUserData: false)
    let decoy = f.home + "/decoy-protected.txt"
    try Data("must stay".utf8).write(to: URL(fileURLWithPath: decoy))
    try fm.removeItem(atPath: broken)
    try fm.createSymbolicLink(atPath: broken, withDestinationPath: decoy)

    let directRes = try await engine.executeDirect(planID: plan.id, disposition: .directDelete)
    try check(directRes.removedItems.count == 3, "Expected 3 valid Tier A items directly deleted, got \(directRes.removedItems.count)")
    try check(directRes.failedItems.count == 1 && directRes.failedItems[0].path == broken, "TOCTOU-swapped symlink must be rejected")
    try check(fm.fileExists(atPath: decoy), "Symlink target must remain untouched")
    try check(!fm.fileExists(atPath: cargoBucket) && !fm.fileExists(atPath: claudeDebug) && !fm.fileExists(atPath: oldDMG), "Valid Tier A targets must be immediately deleted")
    try check(directRes.freedBytes >= Int64(288 * 1024), "Freed bytes must reflect removed sizes")
    try check(!fm.fileExists(atPath: f.home + "/Library/Application Support/App Sweep/Recovery"), "Tier A direct delete must not bloat Recovery vault")
    print("PASS [v3-2] Tier A direct delete freed \(directRes.freedBytes) bytes immediately & blocked TOCTOU symlink escape")

    // 3. Space Lens DiskTreeScanner (speed, accuracy, symlink loop guard, removal)
    let spaceDir = f.home + "/SpaceLensTest"
    try fm.createDirectory(atPath: spaceDir + "/Deep", withIntermediateDirectories: true)
    try Data(repeating: 0x55, count: 2 * 1024 * 1024).write(to: URL(fileURLWithPath: spaceDir + "/Deep/movie.mp4"))
    try fm.createSymbolicLink(atPath: spaceDir + "/Deep/loop", withDestinationPath: f.home)
    let policy = SafetyPolicy(home: f.home, acceptedPlatform: true, validatedRules: NativeAcceptance.allUserRules)
    let diskScanner = DiskTreeScanner(policy: policy)
    let tree = try await diskScanner.scan(root: f.home, maxDepth: 4)
    let foundNode = try checkUnwrap(tree.children.first { $0.name == "SpaceLensTest" }, "SpaceLensTest missing from tree")
    try check(foundNode.bytes >= Int64(2 * 1024 * 1024), "SpaceLens physical bytes mismatch")
    let lensRemove = try await diskScanner.remove(paths: [spaceDir], disposition: .directDelete)
    try check(lensRemove.removedItems.count == 1 && !fm.fileExists(atPath: spaceDir), "SpaceLens removal failed")
    print("PASS [v3-3] Space Lens DiskTreeScanner scanned, ignored symlink loop, and cleaned cleanly")

    // 4. My Clutter: Project Artifacts (mo purge) + 3-stage Duplicates (with hard-link protection) + Large Files
    let proj = f.home + "/Projects/SampleApp"
    try fm.createDirectory(atPath: proj + "/node_modules", withIntermediateDirectories: true)
    try Data("{\"name\":\"sample\"}".utf8).write(to: URL(fileURLWithPath: proj + "/package.json"))
    try Data(repeating: 0x66, count: 2 * 1024 * 1024).write(to: URL(fileURLWithPath: proj + "/node_modules/chunk.js"))
    try fm.setAttributes([.modificationDate: Date().addingTimeInterval(-30 * 86400)], ofItemAtPath: proj + "/package.json")

    let docs = f.home + "/Documents"
    try fm.createDirectory(atPath: docs, withIntermediateDirectories: true)
    let dupPayload = Data(repeating: 0x77, count: 2 * 1024 * 1024)
    try dupPayload.write(to: URL(fileURLWithPath: docs + "/a.bin"))
    try dupPayload.write(to: URL(fileURLWithPath: docs + "/b.bin"))
    try fm.linkItem(atPath: docs + "/a.bin", toPath: docs + "/a-hardlink.bin")

    let clutter = ClutterScanner(policy: policy)
    let artifacts = try await clutter.scanProjectArtifacts(roots: [f.home + "/Projects"])
    try check(artifacts.count == 1 && artifacts[0].artifactName == "node_modules" && artifacts[0].recommendedByDefault, "Project artifact detection failed")
    let dups = try await clutter.scanDuplicates(roots: [docs], minBytes: 1_048_576)
    try check(dups.count == 1 && dups[0].items.count == 2, "Duplicate detection must find 2 exact copies and ignore hard link")
    let large = try await clutter.scanLargeOldFiles(roots: [docs], minBytes: 1_048_576)
    try check(large.count == 2, "Large files detection failed")
    let purgeRes = try await clutter.clean(paths: [artifacts[0].artifactPath], disposition: .directDelete)
    try check(purgeRes.removedItems.count == 1 && !fm.fileExists(atPath: proj + "/node_modules"), "Project artifact purge failed")
    print("PASS [v3-4] My Clutter (project purge, 3-stage SHA-256 duplicates + hard-link guard, large files)")

    // 5. Applications v3: Orphan Leftovers + App Reset (preserves .app and signature!)
    let orphanDir = f.home + "/Library/Caches/com.removed.legacyapp"
    let appleDir = f.home + "/Library/Caches/com.apple.neverdelete"
    try fm.createDirectory(atPath: orphanDir, withIntermediateDirectories: true)
    try fm.createDirectory(atPath: appleDir, withIntermediateDirectories: true)
    try Data(repeating: 0x88, count: 16 * 1024).write(to: URL(fileURLWithPath: orphanDir + "/blob"))
    try Data(repeating: 0x99, count: 16 * 1024).write(to: URL(fileURLWithPath: appleDir + "/blob"))

    let appManager = ApplicationManagementService(policy: policy)
    let leftovers = try await appManager.scanOrphanLeftovers(installedApps: [])
    try check(leftovers.count == 1 && leftovers[0].bundleIdentifier == "com.removed.legacyapp", "Orphan leftover scanner missed or misclassified target")
    let leftClean = try await appManager.removeLeftoverPaths(leftovers[0].items.map(\.path), disposition: .directDelete)
    try check(leftClean.removedItems.count == 1 && !fm.fileExists(atPath: orphanDir) && fm.fileExists(atPath: appleDir), "Orphan cleanup must remove leftover and keep Apple dir")

    // Reset our signed OwnedFixture app: must wipe its cache/prefs while keeping f.app intact & valid!
    let appCache = f.home + "/Library/Caches/" + f.identifier
    try fm.createDirectory(atPath: appCache, withIntermediateDirectories: true)
    try Data(repeating: 0xAA, count: 16 * 1024).write(to: URL(fileURLWithPath: appCache + "/cache.db"))
    let resetRes = try await appManager.resetApplication(at: f.app, disposition: .directDelete)
    try check(resetRes.clearedCount == 1 && fm.fileExists(atPath: f.app) && !fm.fileExists(atPath: appCache), "App Reset must clear app data and keep .app intact")
    try check(AppInspector.signatureMatches(path: f.app, identifier: f.identifier), "App Reset must not break code signature")
    print("PASS [v3-5] Orphan leftovers cleanup & App Reset preserved signed .app bundle")

    // 6. Performance Maintenance + Privacy Audit + Telemetry
    let maint = MaintenanceEngine(policy: policy)
    let maintRes = await maint.run(tasks: [.verifySpotlightStatus])
    try check(maintRes.count == 1, "Maintenance task execution failed")
    let privacy = PrivacyAuditEngine(policy: policy)
    let privReport = await privacy.scanAll()
    try check(privReport.scannedAt <= Date(), "Privacy audit failed")
    let telemetry = SystemTelemetryMonitor()
    let snap = await telemetry.sample(includeTopProcesses: true)
    try check(snap.diskTotalBytes > 0 && snap.memoryTotalBytes > 0 && snap.memoryUsedBytes > 0, "Telemetry must capture real hardware stats")
    print("PASS [v3-6] Performance maintenance, privacy audit & live hardware telemetry verified")

    // 7. General Cleanup Rules (GeneralUserCacheRule, ElectronAppCacheRule, GeneralUserLogRule)
    let geoDir = f.home + "/Library/Caches/GeoServices"
    let thirdPartyCacheDir = f.home + "/Library/Caches/SampleThirdPartyTool"
    let tccDir = f.home + "/Library/Caches/com.apple.TCC"
    let electronCodeCache = f.home + "/Library/Application Support/TestElectron/Code Cache"
    let electronUserData = f.home + "/Library/Application Support/TestElectron/UserData"
    let logsDir = f.home + "/Library/Logs"
    let sampleLog = logsDir + "/sample-app.log"
    let activeLog = logsDir + "/active-open.log"

    for dir in [geoDir, thirdPartyCacheDir, tccDir, electronCodeCache, electronUserData, logsDir] {
        try fm.createDirectory(atPath: dir, withIntermediateDirectories: true)
    }
    try Data(repeating: 0x11, count: 64 * 1024).write(to: URL(fileURLWithPath: geoDir + "/tiles.dat"))
    try Data(repeating: 0x22, count: 64 * 1024).write(to: URL(fileURLWithPath: thirdPartyCacheDir + "/index.cache"))
    try Data(repeating: 0x33, count: 16 * 1024).write(to: URL(fileURLWithPath: tccDir + "/sensitive.db"))
    try Data(repeating: 0x44, count: 64 * 1024).write(to: URL(fileURLWithPath: electronCodeCache + "/js.bin"))
    try Data("{\"token\":\"keep\"}".utf8).write(to: URL(fileURLWithPath: electronUserData + "/profile.json"))
    try Data(repeating: 0x55, count: 32 * 1024).write(to: URL(fileURLWithPath: sampleLog))
    try Data(repeating: 0x66, count: 32 * 1024).write(to: URL(fileURLWithPath: activeLog))

    // Hold an open file descriptor on activeLog so BusyInspector blocks it during execution/scan
    let openFD = Darwin.open(activeLog, O_RDWR)
    try check(openFD >= 0, "Failed to open activeLog for BusyInspector test")
    defer { Darwin.close(openFD) }

    let parityReport = try await engine.scanJunk()
    let geoCand = try checkUnwrap(parityReport.candidates.first { $0.path == geoDir }, "Safe Apple cache GeoServices not discovered")
    let thirdPartyCand = try checkUnwrap(parityReport.candidates.first { $0.path == thirdPartyCacheDir }, "Third-party cache SampleThirdPartyTool not discovered")
    let electronCand = try checkUnwrap(parityReport.candidates.first { $0.path == electronCodeCache }, "Electron Code Cache not discovered")
    let logCand = try checkUnwrap(parityReport.candidates.first { $0.path == sampleLog }, "General user log sample-app.log not discovered")

    if let tccCand = parityReport.candidates.first(where: { $0.path == tccDir }) {
        try check(!tccCand.allowed && !tccCand.executionAllowed && tccCand.rule != GeneralUserCacheRule.name, "Protected com.apple.TCC cache must NEVER be allowed for cleanup")
    }
    try check(parityReport.candidates.first { $0.path == electronUserData } == nil, "Electron UserData must NEVER be discovered")
    try check(geoCand.allowed && geoCand.isTierADirectEligible && geoCand.selectedByDefault, "GeoServices must be Tier A recommended")
    try check(thirdPartyCand.allowed && thirdPartyCand.isTierADirectEligible && thirdPartyCand.selectedByDefault, "Third-party cache must be Tier A recommended")
    try check(electronCand.allowed && electronCand.isTierADirectEligible && electronCand.selectedByDefault, "Electron Code Cache must be Tier A recommended")
    try check(logCand.allowed && logCand.isTierADirectEligible && logCand.selectedByDefault, "Sample log must be Tier A recommended")

    // Active open log must either be retained at scan or rejected at executeDirect
    var paritySelection: Set<UUID> = [geoCand.id, thirdPartyCand.id, electronCand.id, logCand.id]
    if let activeCand = parityReport.candidates.first(where: { $0.path == activeLog }), activeCand.allowed {
        paritySelection.insert(activeCand.id)
    }
    let parityPlan = try await engine.makePlan(reportID: parityReport.id, selected: paritySelection, includeUserData: false)
    let parityExec = try await engine.executeDirect(planID: parityPlan.id, disposition: .directDelete)
    try check(parityExec.removedItems.count == 4, "Expected 4 general cleanup items directly deleted, got \(parityExec.removedItems.count)")
    try check(!fm.fileExists(atPath: geoDir) && !fm.fileExists(atPath: thirdPartyCacheDir) && !fm.fileExists(atPath: electronCodeCache) && !fm.fileExists(atPath: sampleLog), "Cleanup targets must be directly deleted")
    try check(fm.fileExists(atPath: tccDir + "/sensitive.db"), "Protected com.apple.TCC must remain intact")
    try check(fm.fileExists(atPath: electronUserData + "/profile.json"), "Electron UserData must remain intact")
    try check(fm.fileExists(atPath: activeLog), "Actively open log file must remain untouched")
    print("PASS [v3-7] General cleanup rules (GeneralUserCache, ElectronAppCache, GeneralUserLog) verified with protection & open-file guards")

    // 8. v3.1 Granular File-Level Cleanup (safe partial cleanup skipping open files & SQLite DBs)
    let granGeo = f.home + "/Library/Caches/GeoServices"
    let granResources = granGeo + "/Resources"
    let granManifest = granGeo + "/ResourceManifest.pbd"
    let granDB = granGeo + "/Cache.db"
    try fm.createDirectory(atPath: granResources, withIntermediateDirectories: true)
    try Data(repeating: 0x31, count: 128 * 1024).write(to: URL(fileURLWithPath: granResources + "/tile.dat"))
    try Data(repeating: 0x32, count: 8 * 1024).write(to: URL(fileURLWithPath: granManifest))
    try Data(repeating: 0x33, count: 8 * 1024).write(to: URL(fileURLWithPath: granDB))
    let manifestFD = Darwin.open(granManifest, O_RDWR)
    try check(manifestFD >= 0, "Failed to open GeoServices manifest for granular test")
    defer { Darwin.close(manifestFD) }

    let granLogDir = f.home + "/Library/Logs/BusyAppLogs"
    let granLiveLog = granLogDir + "/live.log"
    let granOldLog = granLogDir + "/rotated-2026.log"
    try fm.createDirectory(atPath: granLogDir, withIntermediateDirectories: true)
    try Data(repeating: 0x34, count: 16 * 1024).write(to: URL(fileURLWithPath: granLiveLog))
    try Data(repeating: 0x35, count: 32 * 1024).write(to: URL(fileURLWithPath: granOldLog))
    let liveLogFD = Darwin.open(granLiveLog, O_RDWR)
    try check(liveLogFD >= 0, "Failed to open live.log for granular log test")
    defer { Darwin.close(liveLogFD) }

    let granReport = try await engine.scanJunk()
    let granResCand = try checkUnwrap(granReport.candidates.first { $0.path == granResources }, "Granular idle GeoServices/Resources must be discovered")
    let granOldLogCand = try checkUnwrap(granReport.candidates.first { $0.path == granOldLog }, "Granular idle rotated-2026.log must be discovered")
    try check(granReport.candidates.first { $0.path == granManifest && $0.allowed } == nil, "Open ResourceManifest.pbd must NOT be allowed")
    try check(granReport.candidates.first { $0.path == granDB && $0.allowed } == nil, "GeoServices Cache.db must NEVER be allowed in granular mode")
    try check(granReport.candidates.first { $0.path == granLiveLog && $0.allowed } == nil, "Open live.log must NOT be allowed")

    let granPlan = try await engine.makePlan(reportID: granReport.id, selected: [granResCand.id, granOldLogCand.id], includeUserData: false)
    let granExec = try await engine.executeDirect(planID: granPlan.id, disposition: .directDelete)
    try check(granExec.removedItems.count == 2, "Expected 2 granular idle items cleaned, got \(granExec.removedItems.count)")
    try check(!fm.fileExists(atPath: granResources) && !fm.fileExists(atPath: granOldLog), "Granular idle items must be deleted")
    try check(fm.fileExists(atPath: granManifest) && fm.fileExists(atPath: granDB) && fm.fileExists(atPath: granLiveLog), "Open files and DBs must remain 100% intact")
    print("PASS [v3-8] File-level granular cleanup cleaned idle caches/logs while preserving open handles & SQLite DBs")

    // 9. v3.1 Chat/Media Cache Rule (WeChat/Telegram temp caches cleaned; Message DB & received docs strictly protected!)
    let wcAcc = f.home + "/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/2.0/0123456789abcdef"
    let wcTemp = wcAcc + "/Temp"
    let wcMsg = wcAcc + "/Message"
    let wcDocs = wcAcc + "/FileStorage/File"
    let tgMedia = f.home + "/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/account-1/postbox/media-cache"
    let tgDB = f.home + "/Library/Group Containers/6N38VWS5BX.ru.keepcoder.Telegram/account-1/postbox/db"
    for d in [wcTemp, wcMsg, wcDocs, tgMedia, tgDB] { try fm.createDirectory(atPath: d, withIntermediateDirectories: true) }
    try Data(repeating: 0x41, count: 64 * 1024).write(to: URL(fileURLWithPath: wcTemp + "/preview.tmp"))
    try Data("chat-history".utf8).write(to: URL(fileURLWithPath: wcMsg + "/msg_0.db"))
    try Data("important-pdf".utf8).write(to: URL(fileURLWithPath: wcDocs + "/contract.pdf"))
    try Data(repeating: 0x42, count: 64 * 1024).write(to: URL(fileURLWithPath: tgMedia + "/photo.jpg"))
    try Data("tg-db".utf8).write(to: URL(fileURLWithPath: tgDB + "/db_sqlite"))

    let chatReport = try await engine.scanJunk()
    let wcTempCand = try checkUnwrap(chatReport.candidates.first { $0.path == wcTemp }, "WeChat Temp cache not discovered")
    let tgMediaCand = try checkUnwrap(chatReport.candidates.first { $0.path == tgMedia }, "Telegram media-cache not discovered")
    try check(chatReport.candidates.first { $0.path.contains("/Message") || $0.path.contains("/FileStorage") || $0.path.hasSuffix("/db") } == nil, "Chat DBs and received documents must NEVER be discovered")
    let chatPlan = try await engine.makePlan(reportID: chatReport.id, selected: [wcTempCand.id, tgMediaCand.id], includeUserData: false)
    let chatExec = try await engine.executeDirect(planID: chatPlan.id, disposition: .directDelete)
    try check(chatExec.removedItems.count == 2 && !fm.fileExists(atPath: wcTemp) && !fm.fileExists(atPath: tgMedia), "Chat temp caches must be deleted")
    try check(fm.fileExists(atPath: wcMsg + "/msg_0.db") && fm.fileExists(atPath: wcDocs + "/contract.pdf") && fm.fileExists(atPath: tgDB + "/db_sqlite"), "Chat DBs & user docs must remain 100% intact")
    print("PASS [v3-9] ChatMediaCacheRule cleaned WeChat/Telegram temp caches & strictly preserved chat DBs and received files")

    // 10. v3.1 Extensions Manager + Trash Uninstall Sentinel
    let mockExtVer = f.home + "/Library/Application Support/Google/Chrome/Default/Extensions/mockext123/1.2.0"
    try fm.createDirectory(atPath: mockExtVer, withIntermediateDirectories: true)
    try Data("{\"name\":\"Sample Helper Ext\",\"version\":\"1.2.0\",\"description\":\"Demo\"}".utf8).write(to: URL(fileURLWithPath: mockExtVer + "/manifest.json"))
    let extManager = ExtensionsManager(policy: policy)
    let listedExts = await extManager.listAll()
    let foundExt = try checkUnwrap(listedExts.first { $0.name == "Sample Helper Ext" && $0.version == "1.2.0" }, "Mock Chrome extension manifest parsing failed")
    try check(foundExt.canRemove && foundExt.userOwned, "User Chrome extension must be marked removable")

    let trashedApp = f.home + "/.Trash/LegacySentinelDemo.app"
    try fm.createDirectory(atPath: trashedApp + "/Contents", withIntermediateDirectories: true)
    let infoPlist: [String: Any] = ["CFBundleIdentifier": "com.demo.sentinelfixture", "CFBundleName": "LegacySentinelDemo"]
    try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0).write(to: URL(fileURLWithPath: trashedApp + "/Contents/Info.plist"))
    let sentinelLeftover = f.home + "/Library/Caches/com.demo.sentinelfixture"
    try fm.createDirectory(atPath: sentinelLeftover, withIntermediateDirectories: true)
    try Data(repeating: 0x77, count: 32 * 1024).write(to: URL(fileURLWithPath: sentinelLeftover + "/blob.bin"))

    let sentinelAlert = try checkUnwrap(TrashSentinelMonitor.inspectTrashedApp(at: trashedApp, policy: policy), "TrashSentinel must detect trashed app leftovers")
    try check(sentinelAlert.bundleIdentifier == "com.demo.sentinelfixture" && sentinelAlert.leftoverPaths.contains(sentinelLeftover), "TrashSentinel leftover mismatch")
    // Duplicate install guard: if same bundle ID exists in ~/Applications, Sentinel must NOT alert!
    let installedCopy = f.home + "/Applications/LegacySentinelDemo.app"
    try fm.createDirectory(atPath: installedCopy + "/Contents", withIntermediateDirectories: true)
    try PropertyListSerialization.data(fromPropertyList: infoPlist, format: .xml, options: 0).write(to: URL(fileURLWithPath: installedCopy + "/Contents/Info.plist"))
    try check(TrashSentinelMonitor.inspectTrashedApp(at: trashedApp, policy: policy) == nil, "TrashSentinel must suppress alert when another copy of app is still installed")
    print("PASS [v3-10] ExtensionsManager & TrashSentinelMonitor (including duplicate-install guard) verified")

    // 11. v3.2.2 Privileged helper visibility, Library support updater classification & Group Containers orphan detection
    let supportUpdater = f.home + "/Library/Application Support/CleanMyMac_5/CleanMyMac_5_Updater.app"
    try fm.createDirectory(atPath: supportUpdater + "/Contents", withIntermediateDirectories: true)
    let updaterPlist: [String: Any] = ["CFBundleIdentifier": "com.macpaw.CleanMyMac5.Updater", "CFBundleName": "CleanMyMac_5_Updater", "CFBundleExecutable": "CleanMyMac_5_Updater"]
    try PropertyListSerialization.data(fromPropertyList: updaterPlist, format: .xml, options: 0).write(to: URL(fileURLWithPath: supportUpdater + "/Contents/Info.plist"))
    let invWithUpdater = try AppInspector.inventorySnapshot(home: f.home, registryLookup: { _ in [] }, indexLookup: { _ in [supportUpdater] })
    let foundUpdater = try checkUnwrap(invWithUpdater.applications.first { $0.path == supportUpdater }, "Support updater must still be indexed for ownership safety")
    try check(foundUpdater.protectedReason == AppInspector.librarySupportAppProtectionReason && !foundUpdater.isVisibleByDefaultInCatalog, "Support updater in ~/Library must be hidden by default")

    let privApp = ApplicationIdentity(path: "/Applications/CleanMyMac_5.app", name: "CleanMyMac_5", bundleIdentifier: "com.macpaw.CleanMyMac5", signed: true, protectedReason: AppInspector.privilegedHelperProtectionReason)
    try check(privApp.requiresPrerequisiteReview && privApp.isVisibleByDefaultInCatalog, "Standard /Applications app with privileged helper must stay visible by default")

    let orphanGroup = f.home + "/Library/Group Containers/S8EX82NJP6.com.macpaw.CleanMyMac5"
    let orphanCookies = f.home + "/Library/HTTPStorages/com.macpaw.CleanMyMac5.binarycookies"
    try fm.createDirectory(atPath: orphanGroup, withIntermediateDirectories: true)
    try fm.createDirectory(atPath: f.home + "/Library/HTTPStorages", withIntermediateDirectories: true)
    try Data(repeating: 0x33, count: 16 * 1024).write(to: URL(fileURLWithPath: orphanGroup + "/store.db"))
    try Data(repeating: 0x44, count: 8 * 1024).write(to: URL(fileURLWithPath: orphanCookies))
    let appMgmt = ApplicationManagementService(policy: policy)
    let orphanGroups = try await appMgmt.scanOrphanLeftovers(installedApps: [foundUpdater])
    let macpawOrphan = try checkUnwrap(orphanGroups.first { $0.bundleIdentifier == "com.macpaw.CleanMyMac5" }, "Leftover updater in ~/Library must not mask uninstalled parent app orphans")
    let orphanPaths = Set(macpawOrphan.items.map(\.path))
    try check(orphanPaths.contains(orphanGroup) && orphanPaths.contains(orphanCookies), "Orphan scanner must detect TeamID-prefixed Group Containers and .binarycookies")
    let orphanGroupsWithMain = try await appMgmt.scanOrphanLeftovers(installedApps: [privApp, foundUpdater])
    try check(!orphanGroupsWithMain.contains { $0.bundleIdentifier == "com.macpaw.CleanMyMac5" }, "Installed parent app must suppress its own Group Containers from orphan list")
    print("PASS [v3-11] Privileged helper catalog visibility, Library support updater guard & Group Containers/binarycookies orphan detection verified")

    // 12. v3.2.3 Duplicate app disambiguation labels & safe process termination guards
    let stdCopy = ApplicationIdentity(path: "/Applications/Demo.app", name: "Demo", bundleIdentifier: "com.example.demo", signed: true, protectedReason: nil)
    let backupCopy = ApplicationIdentity(path: "/Users/alice/.demo/backups/2026-09-25/rollback/Demo.app", name: "Demo", bundleIdentifier: "com.example.demo", signed: true, protectedReason: nil)
    try check(stdCopy.isInStandardApplicationsFolder && stdCopy.compactLocationLabel == "应用程序", "Standard /Applications label mismatch")
    try check(!backupCopy.isInStandardApplicationsFolder && backupCopy.compactLocationLabel == "~/.demo/…/rollback", "Non-standard backup location label mismatch")
    try check(ActivityInspector.runningProcesses(bundleID: "org.appsweep.app", applicationPath: "/Applications/App Sweep.app").isEmpty, "Must never list App Sweep as terminable target")
    var blockedApple = false
    do { _ = try await ActivityInspector.terminateProcesses(for: "com.apple.Finder", applicationPath: "/System/Library/CoreServices/Finder.app") } catch is SweepError { blockedApple = true }
    try check(blockedApple, "Must refuse terminating Apple system apps")
    print("PASS [v3-12] Duplicate app disambiguation labels & process-stop safety guards verified")

    // 13. v3.3.0 On-demand privileged helper discovery & shell-safety guards
    let fakeLib = f.home + "/FakeSystemLibrary"
    try fm.createDirectory(atPath: fakeLib + "/PrivilegedHelperTools", withIntermediateDirectories: true)
    try fm.createDirectory(atPath: fakeLib + "/LaunchDaemons", withIntermediateDirectories: true)
    let helperApp = f.home + "/Applications/HelperDemo.app"
    try fm.createDirectory(atPath: helperApp + "/Contents", withIntermediateDirectories: true)
    let helperInfo: [String: Any] = [
        "CFBundleIdentifier": "com.example.helperdemo",
        "CFBundleName": "HelperDemo",
        "CFBundleExecutable": "HelperDemo",
        "SMPrivilegedExecutables": ["com.example.helperdemo.Agent": "identifier \"com.example.helperdemo.Agent\""]
    ]
    try PropertyListSerialization.data(fromPropertyList: helperInfo, format: .xml, options: 0).write(to: URL(fileURLWithPath: helperApp + "/Contents/Info.plist"))
    try Data("bin".utf8).write(to: URL(fileURLWithPath: fakeLib + "/PrivilegedHelperTools/com.example.helperdemo.Agent"))
    try Data("plist".utf8).write(to: URL(fileURLWithPath: fakeLib + "/LaunchDaemons/com.example.helperdemo.Agent.plist"))
    let detectedHelpers = InstalledPrivilegedHelperInspector.installedHelpers(for: helperApp, libraryRoot: fakeLib)
    try check(detectedHelpers.count == 1 && detectedHelpers[0].existingPaths.count == 2, "Must detect both PrivilegedHelperTools binary and LaunchDaemons plist")
    try check(!InstalledPrivilegedHelperInspector.isSafeRemovableLabel("com.apple.helper") && !InstalledPrivilegedHelperInspector.isSafeRemovableLabel("com.bad;rm -rf /"), "Helper allowlist must block Apple and shell-injection labels")
    let (osaStatus, osaOut) = try InstalledPrivilegedHelperInspector.runInteractiveOsascript("return \"ok\"")
    try check(osaStatus == 0 && osaOut.trimmingCharacters(in: .whitespacesAndNewlines) == "ok", "Interactive osascript runner failed")
    print("PASS [v3-13] On-demand privileged helper discovery, label allowlist & interactive osascript runner verified")
}

private func checkUnwrap<T>(_ value: T?, _ message: String) throws -> T {
    guard let value else { throw CheckFailure(message) }
    return value
}
