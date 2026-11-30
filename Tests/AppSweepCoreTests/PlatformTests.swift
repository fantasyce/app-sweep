import XCTest
@testable import AppSweepCore

final class PlatformTests: XCTestCase {
    func testSupportedMacOSVersionsUnlockAllUserAndSystemRulesWithoutBuildLock() {
        let armNew = PlatformStamp(major: 27, minor: 2, patch: 1, build: "26B131", architecture: "arm64")
        let armOld = PlatformStamp(major: 15, minor: 4, patch: 0, build: "24E248", architecture: "arm64")
        let intel = PlatformStamp(major: 13, minor: 7, patch: 8, build: "22H730", architecture: "x86_64")
        let unsupportedOS = PlatformStamp(major: 11, minor: 7, patch: 0, build: "20G1427", architecture: "arm64")
        let unsupportedArch = PlatformStamp(major: 27, minor: 2, patch: 1, build: "26B131", architecture: "riscv64")

        for supported in [armNew, armOld, intel] {
            XCTAssertTrue(NativeAcceptance.isSupported(supported))
            let rules = NativeAcceptance.rules(for: supported)
            XCTAssertTrue(rules.contains(GodotCacheRule.name))
            XCTAssertTrue(rules.contains(ExtendedToolCacheRule.name))
            XCTAssertTrue(rules.contains(AICacheRule.name))
            XCTAssertTrue(rules.contains(DownloadsJunkRule.name))
            XCTAssertTrue(rules.contains(DownloadsJunkRule.brokenName))
            XCTAssertTrue(rules.contains(ChromiumCacheRule.name))
            XCTAssertTrue(rules.contains(ApplicationAgentRule.name))
            XCTAssertFalse(rules.contains("exclusive-installed-system-helper-v1"), "Root-only rule must stay out of user matrix")
            XCTAssertFalse(rules.contains("deleted-user-archive-v1"), "Root-only rule must stay out of user matrix")
            XCTAssertEqual(NativeAcceptance.systemRules(for: supported), NativeAcceptance.allSystemRules)
        }

        for unsupported in [unsupportedOS, unsupportedArch] {
            XCTAssertFalse(NativeAcceptance.isSupported(unsupported))
            XCTAssertTrue(NativeAcceptance.rules(for: unsupported).isEmpty)
            XCTAssertTrue(NativeAcceptance.systemRules(for: unsupported).isEmpty)
        }
        XCTAssertTrue(NativeAcceptance.rules(for: nil).isEmpty)
        XCTAssertTrue(NativeAcceptance.systemRules(for: nil).isEmpty)
    }
    func testPlatformAcceptanceExactStampMatcherStillWorks() {
        let accepted = PlatformStamp(major: 13, minor: 7, patch: 8, build: "22H730", architecture: "x86_64")
        XCTAssertTrue(NativeAcceptance.matches(accepted, accepted: [accepted]))
        XCTAssertFalse(NativeAcceptance.matches(PlatformStamp(major: 13, minor: 7, patch: 9, build: "22H731", architecture: "x86_64"), accepted: [accepted]))
        XCTAssertFalse(NativeAcceptance.matches(PlatformStamp(major: 13, minor: 7, patch: 8, build: "22H730", architecture: "arm64"), accepted: [accepted]))
        XCTAssertFalse(NativeAcceptance.matches(accepted, accepted: []))
    }
    func testCurrentHomeComesFromAccountIdentity() throws {
        XCTAssertEqual(SafetyPolicy.current.home, try SystemIdentity.home())
        #if os(Linux)
        XCTAssertNotEqual(SafetyPolicy.current.home, "/tmp/test-home", "The container test deliberately sets HOME to a different path")
        #endif
    }
}
