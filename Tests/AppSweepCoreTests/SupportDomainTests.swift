#if os(macOS)
import Darwin
import Foundation
import XCTest
@testable import AppSweepCore

final class SupportDomainTests: XCTestCase, @unchecked Sendable {
    private let rule = "support-exact-domain-v1"
    private let identifier = "org.example.sweepfixture"
    private func fixture() throws -> NativeAcceptanceTests.NativeFixture {
        try .init(additionalRules: [ChosenApplicationRule.name, rule])
    }
    func testExplicitDataChoiceIncludesWholeDomainAndRestoresEveryFile() async throws {
        let f = try fixture(); defer { try? f.clean() }; try f.generate()
        let root = f.home + "/Library/Application Support/" + identifier
        let neighbour = f.home + "/Library/Application Support/org.example"
        try FileManager.default.createDirectory(atPath: root + "/plugins", withIntermediateDirectories: true)
        try FileManager.default.createDirectory(atPath: neighbour, withIntermediateDirectories: true)
        let bytes = Data((0..<10000).map { UInt8($0 % 256) })
        try bytes.write(to: URL(fileURLWithPath: root + "/personal.db"))
        try Data("own plugin".utf8).write(to: URL(fileURLWithPath: root + "/plugins/custom.plugin"))
        try Data("shared vendor data".utf8).write(to: URL(fileURLWithPath: neighbour + "/keep"))
        let before = try SafeFilesystem.snapshot(root)
        let report = try await f.engine.scanApplication(f.app)
        let support = try XCTUnwrap(report.selectableCandidates(includeUserData: true).first { $0.path == root })
        XCTAssertEqual(support.rule, rule)
        XCTAssertTrue(support.userData)
        XCTAssertFalse(support.selectedByDefault)
        XCTAssertFalse(report.selectableCandidates(includeUserData: false).contains { $0.path == root })
        do { _ = try await f.engine.makePlan(reportID: report.id, selected: [support.id], includeUserData: false); XCTFail("Data choice is mandatory") } catch { }
        let selected = Set(report.selectableCandidates(includeUserData: true).map(\.id))
        let plan = try await f.engine.makePlan(reportID: report.id, selected: selected, includeUserData: true)
        XCTAssertTrue(plan.items.contains { $0.id == support.id })
        let moved = try await f.engine.execute(planID: plan.id)
        XCTAssertEqual(moved.status, .isolated, moved.issue ?? "")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root))
        XCTAssertEqual(try String(contentsOfFile: neighbour + "/keep", encoding: .utf8), "shared vendor data")
        let restored = try await f.restoreWhenUnused(moved)
        XCTAssertEqual(restored.status, .restored, restored.entries.compactMap(\.message).joined(separator: "; "))
        let after = try SafeFilesystem.snapshot(root)
        XCTAssertTrue(after.identity.sameObject(as: before.identity))
        XCTAssertEqual(after.tree, before.tree)
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: root + "/personal.db")), bytes)
    }
    func testUnsignedOrSharedApplicationCannotClaimTheDomain() async throws {
        for mode in ["unsigned", "duplicate"] {
            let f = try fixture(); defer { try? f.clean() }
            let root = f.home + "/Library/Application Support/" + identifier
            try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
            try Data("user data".utf8).write(to: URL(fileURLWithPath: root + "/keep"))
            if mode == "unsigned" {
                _ = try BoundedProcess.run("/usr/bin/codesign", arguments: ["--remove-signature", f.app], timeout: 10)
            } else {
                try FileManager.default.copyItem(atPath: f.app, toPath: f.home + "/Applications/Second.app")
            }
            let report = try await f.engine.scanApplication(f.app)
            let item = try XCTUnwrap(report.candidates.first { $0.path == root })
            XCTAssertFalse(item.allowed, mode)
            XCTAssertEqual(try String(contentsOfFile: root + "/keep", encoding: .utf8), "user data")
        }
    }
    func testLinksAndHardLinkedContentDoNotAuthorizeOutsideFiles() async throws {
        for mode in ["root-link", "child-link", "hard-link"] {
            let f = try fixture(); defer { try? f.clean() }
            let root = f.home + "/Library/Application Support/" + identifier
            let outside = f.home + "/outside.txt"
            try Data("preserve".utf8).write(to: URL(fileURLWithPath: outside))
            if mode == "root-link" {
                try FileManager.default.createSymbolicLink(atPath: root, withDestinationPath: outside)
            } else {
                try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
                if mode == "child-link" { try FileManager.default.createSymbolicLink(atPath: root + "/alien", withDestinationPath: outside) }
                else { try FileManager.default.linkItem(atPath: outside, toPath: root + "/alien") }
            }
            let report = try await f.engine.scanApplication(f.app)
            let item = try XCTUnwrap(report.candidates.first { $0.path == root })
            XCTAssertFalse(item.allowed, mode)
            do { _ = try await f.engine.makePlan(reportID: report.id, selected: [item.id], includeUserData: true); XCTFail("Unconfirmed namespace entered a plan") } catch { }
            XCTAssertEqual(try String(contentsOfFile: outside, encoding: .utf8), "preserve")
        }
    }
    func testKeychainInsideSupportDomainIsRetained() async throws {
        let f = try fixture(); defer { try? f.clean() }
        let root = f.home + "/Library/Application Support/" + identifier
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
        try Data("preserve keychain".utf8).write(to: URL(fileURLWithPath: root + "/Credentials.keychain-db"))
        let report = try await f.engine.scanApplication(f.app)
        let item = try XCTUnwrap(report.candidates.first { $0.path == root })
        XCTAssertFalse(item.allowed)
        XCTAssertEqual(try String(contentsOfFile: root + "/Credentials.keychain-db", encoding: .utf8), "preserve keychain")
    }
    func testRuleCannotBeReusedForAVendorDirectory() async throws {
        let f = try fixture(); defer { try? f.clean() }
        let vendor = f.home + "/Library/Application Support/org.example"
        try FileManager.default.createDirectory(atPath: vendor, withIntermediateDirectories: true)
        try Data("shared".utf8).write(to: URL(fileURLWithPath: vendor + "/keep"))
        let snapshot = try SafeFilesystem.snapshot(vendor)
        var item = Candidate(id: UUID(), path: vendor, category: .userData, bundleIdentifier: identifier,
                             evidence: [.init(kind: .validatedRule, detail: "forged namespace", verified: true)],
                             rule: rule, identity: snapshot.identity, bytes: snapshot.bytes, retentionReason: nil)
        item.applicationPath = f.app
        let report = await f.engine.adoptFixture([item], snapshots: [item.id: snapshot], applicationPath: nil)
        do { _ = try await f.engine.makePlan(reportID: report.id, selected: [item.id], includeUserData: true); XCTFail("The rule must not authorize a shared vendor directory") } catch { }
        XCTAssertEqual(try String(contentsOfFile: vendor + "/keep", encoding: .utf8), "shared")
    }
    func testAppNameSupportDirectoryWith0700AndUnixSocketIsolatesAndRestores() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(additionalRules: [ChosenApplicationRule.name, SupportDomainRule.name, SupportApplicationNameRule.name])
        defer { try? f.clean() }
        try f.generate()
        let appName = URL(fileURLWithPath: f.app).deletingPathExtension().lastPathComponent
        let root = f.home + "/Library/Application Support/" + appName
        let sessionDir = root + "/Identity/default"
        try FileManager.default.createDirectory(atPath: sessionDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: root)
        let sessionData = Data(repeating: 0x4B, count: 195)
        try sessionData.write(to: URL(fileURLWithPath: sessionDir + "/session"))

        let sockPath = root + "/agent-status.sock"
        let savedCwd = Darwin.open(".", O_RDONLY | O_DIRECTORY)
        XCTAssertGreaterThanOrEqual(savedCwd, 0)
        defer { _ = Darwin.fchdir(savedCwd); Darwin.close(savedCwd) }
        XCTAssertEqual(Darwin.chdir(root), 0)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        defer { Darwin.close(fd) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let sockBytes = Array("agent-status.sock".utf8CString)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in sockBytes.enumerated() { raw[i] = UInt8(bitPattern: b) }
        }
        let len = socklen_t(MemoryLayout<sa_family_t>.size + sockBytes.count)
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, len) }
        }
        XCTAssertEqual(bound, 0)

        let report = try await f.engine.scanApplication(f.app)
        let support = try XCTUnwrap(report.selectableCandidates(includeUserData: true).first { $0.path == root })
        XCTAssertEqual(support.rule, SupportApplicationNameRule.name)
        XCTAssertTrue(support.userData)
        XCTAssertFalse(support.selectedByDefault)

        let selected = Set(report.selectableCandidates(includeUserData: true).map(\.id))
        let plan = try await f.engine.makePlan(reportID: report.id, selected: selected, includeUserData: true)
        let moved = try await f.engine.execute(planID: plan.id)
        XCTAssertEqual(moved.status, .isolated, moved.issue ?? "")
        XCTAssertFalse(FileManager.default.fileExists(atPath: root))

        let restored = try await f.restoreWhenUnused(moved)
        XCTAssertEqual(restored.status, .restored, restored.entries.compactMap(\.message).joined(separator: "; "))
        XCTAssertTrue(FileManager.default.fileExists(atPath: sockPath))
        XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: sessionDir + "/session")), sessionData)
    }
    func testAppNameSupportDirectoryRejectsSymlinksAndDuplicateApps() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(additionalRules: [ChosenApplicationRule.name, SupportApplicationNameRule.name])
        defer { try? f.clean() }
        try f.generate()
        let appName = URL(fileURLWithPath: f.app).deletingPathExtension().lastPathComponent
        let root = f.home + "/Library/Application Support/" + appName
        let outside = f.home + "/outside.txt"
        try Data("keep".utf8).write(to: URL(fileURLWithPath: outside))
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(atPath: root + "/link", withDestinationPath: outside)
        let report = try await f.engine.scanApplication(f.app)
        let item = try XCTUnwrap(report.candidates.first { $0.path == root })
        XCTAssertFalse(item.allowed)
        XCTAssertEqual(try String(contentsOfFile: outside, encoding: .utf8), "keep")
    }
    func testLocalizedAndElectronSupportDirectoryWithSingletonLinks() async throws {
        let f = try NativeAcceptanceTests.NativeFixture(additionalRules: [ChosenApplicationRule.name, SupportApplicationNameRule.name])
        defer { try? f.clean() }
        try f.generate()
        let fm = FileManager.default
        let lproj = f.app + "/Contents/Resources/zh_CN.lproj"
        let unpacked = f.app + "/Contents/Resources/app.asar.unpacked"
        try fm.createDirectory(atPath: lproj, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: unpacked, withIntermediateDirectories: true)
        try Data("\"CFBundleDisplayName\" = \"测试工具\";\n\"CFBundleName\" = \"测试工具\";\n".utf8)
            .write(to: URL(fileURLWithPath: lproj + "/InfoPlist.strings"))
        try Data("{\"name\":\"测试工具\",\"productName\":\"测试工具\",\"appname\":\"demoapp\"}".utf8)
            .write(to: URL(fileURLWithPath: unpacked + "/package.json"))
        // Re-sign after adding bundle resources
        _ = try BoundedProcess.run("/usr/bin/codesign", arguments: ["--force", "--sign", "-", "--identifier", identifier, f.app], timeout: 10)

        let localizedSupport = f.home + "/Library/Application Support/测试工具"
        let genericElectronSupport = f.home + "/Library/Application Support/Electron"
        try fm.createDirectory(atPath: localizedSupport, withIntermediateDirectories: true)
        try fm.createDirectory(atPath: genericElectronSupport, withIntermediateDirectories: true)
        try Data("cookies".utf8).write(to: URL(fileURLWithPath: localizedSupport + "/Cookies"))
        try fm.createSymbolicLink(atPath: localizedSupport + "/SingletonLock", withDestinationPath: "localhost-12345")
        try Data("keep".utf8).write(to: URL(fileURLWithPath: genericElectronSupport + "/keep"))

        let report = try await f.engine.scanApplication(f.app)
        let matched = try XCTUnwrap(report.selectableCandidates(includeUserData: true).first { $0.path == localizedSupport })
        XCTAssertEqual(matched.rule, SupportApplicationNameRule.name)
        XCTAssertNil(report.candidates.first { $0.path == genericElectronSupport })

        let plan = try await f.engine.makePlan(
            reportID: report.id,
            selected: Set(report.selectableCandidates(includeUserData: true).map(\.id)),
            includeUserData: true
        )
        let moved = try await f.engine.execute(planID: plan.id)
        XCTAssertEqual(moved.status, .isolated, moved.issue ?? "")
        XCTAssertFalse(fm.fileExists(atPath: localizedSupport))
        XCTAssertTrue(fm.fileExists(atPath: genericElectronSupport))

        let restored = try await f.restoreWhenUnused(moved)
        XCTAssertEqual(restored.status, .restored, restored.entries.compactMap(\.message).joined(separator: "; "))
        XCTAssertEqual(try fm.destinationOfSymbolicLink(atPath: localizedSupport + "/SingletonLock"), "localhost-12345")
    }
    func testPackedASARExtractsProductNameAndGuardsGenericNames() throws {
        let f = try NativeAcceptanceTests.NativeFixture()
        defer { try? f.clean() }
        let fm = FileManager.default
        let resources = f.app + "/Contents/Resources"
        try fm.createDirectory(atPath: resources, withIntermediateDirectories: true)
        let pkgBytes = Data("{\"productName\":\"示例应用\",\"name\":\"electron\"}".utf8)
        let headerJSON = Data("{\"files\":{\"package.json\":{\"size\":\(pkgBytes.count),\"offset\":\"0\"}}}".utf8)
        func le32(_ value: UInt32) -> Data {
            var v = value.littleEndian
            return Data(bytes: &v, count: 4)
        }
        let alignedJSONLen = UInt32(headerJSON.count)
        let headerObjectSize = alignedJSONLen + 4
        let headerSize = headerObjectSize + 4
        var asar = Data()
        asar.append(le32(4))
        asar.append(le32(headerSize))
        asar.append(le32(headerObjectSize))
        asar.append(le32(alignedJSONLen))
        asar.append(headerJSON)
        asar.append(pkgBytes)
        try asar.write(to: URL(fileURLWithPath: resources + "/app.asar"))

        let names = SupportApplicationNameRule.candidateFolderNames(appPath: f.app, appName: "Electron", identifier: "com.example.packed")
        XCTAssertTrue(names.contains("示例应用"))
        XCTAssertFalse(names.contains(where: { $0.lowercased() == "electron" }))
    }
}
#endif
