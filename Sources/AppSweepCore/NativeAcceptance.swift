import Foundation
import CFSafety
#if os(macOS)
import Darwin
#endif

struct PlatformStamp: Codable, Sendable, Hashable {
    let major: Int
    let minor: Int
    let patch: Int
    let build: String
    let architecture: String
    static var current: PlatformStamp? {
        #if os(macOS)
        var bytes = [UInt8](repeating: 0, count: 128); var count = bytes.count
        let result = bytes.withUnsafeMutableBytes { sysctlbyname("kern.osversion", $0.baseAddress, &count, nil, 0) }
        guard result == 0, count > 1, count <= bytes.count, let build = String(bytes: bytes.prefix(count - 1), encoding: .utf8) else { return nil }
        let version = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let architecture = "arm64"
        #elseif arch(x86_64)
        let architecture = "x86_64"
        #else
        return nil
        #endif
        return PlatformStamp(major: version.majorVersion, minor: version.minorVersion, patch: version.patchVersion, build: build, architecture: architecture)
        #else
        return nil
        #endif
    }
}
enum NativeAcceptance {
    // v3.0: Support macOS 12+ on Apple Silicon and Intel without locking to
    // exact OS patch/build numbers. Per-rule structural, signature, ownership
    // and runtime occupancy checks remain enforced on every execution.
    private static let arm = PlatformStamp(major: 27, minor: 0, patch: 1, build: "26A434", architecture: "arm64")
    private static let intel = PlatformStamp(major: 13, minor: 7, patch: 8, build: "22H730", architecture: "x86_64")
    private static let common: Set<String> = [ChosenApplicationRule.name, ChosenApplicationRule.largeName, SelectedApplicationRule.name, SupportDomainRule.name, SupportApplicationNameRule.name, CacheDomainRule.name, LegacyCrashRule.name, "signed-application-v1", "cfpreferences-exact-domain-v1", "ips-third-party-30d-v1"]
    static let platforms: [PlatformStamp] = [arm, intel]
    static let allUserRules: Set<String> = common.union([
        FirefoxRule.name, FirefoxFormatRule.name, CacheRule.name, ApplicationLogRule.name, XcodeRule.name,
        PreferenceRecoveryRecord.rule, ApplicationOptimizationEngine.rule, ApplicationOptimizationEngine.languageRule,
        ApplicationOptimizationEngine.purgeRule, GodotCacheRule.name, UserCacheNamespaceRule.name,
        ApplicationLogRule.currentName, ApplicationCacheRule.appleName, ApplicationCacheRule.containerName,
        XcodeGeneratedRule.name, DarwinCacheRule.name, XcodeArchiveRule.name, XcodeDeviceSupportRule.name,
        ContainerDataRule.name, ApplicationScriptsRule.name, ApplicationGroupRule.name, StaleUserAgentRule.name,
        CorruptPreferenceRule.name, DeviceBackupRule.name, DeviceBackupRule.largeName, DocumentVersionRule.name,
        ApplicationAgentRule.name, SimulatorCacheRule.name, ToolCacheRule.name, ChromiumCacheRule.name,
        ChromiumProfileRule.name, LocalizedResourceReader.name, NamedApplicationRule.cacheName,
        NamedApplicationRule.dataName, WebKitCacheRule.name, ToolCacheRule.homebrewName,
        ApplicationStorageRule.name, ToolCacheRule.npmName, ToolCacheRule.pnpmName,
        DownloadCacheRule.electronName, DownloadCacheRule.builderName, WebKitTemporaryRule.name,
        TrivyCacheRule.name, TrashEntryRule.name, MailDownloadRule.name, AIStorageRule.name, AIDiagnosticRule.name,
        ExtendedToolCacheRule.name, AICacheRule.name, DownloadsJunkRule.name, DownloadsJunkRule.brokenName,
        GeneralUserCacheRule.name, ElectronAppCacheRule.name, GeneralUserLogRule.name, ChatMediaCacheRule.name
    ])
    static let allSystemRules: Set<String> = [
        SystemDiagnosticRule.name, SystemDomainRule.cacheName, SystemDomainRule.logName,
        SystemDomainRule.currentLogName, DeletedUserArchiveRule.name, InstalledSystemHelperRule.name
    ]
    static let validatedRules: [PlatformStamp: Set<String>] = [arm: allUserRules, intel: allUserRules]
    static func matches(_ stamp: PlatformStamp, accepted: [PlatformStamp]) -> Bool { accepted.contains(stamp) }
    static func isSupported(_ stamp: PlatformStamp) -> Bool {
        stamp.major >= 12 && (stamp.architecture == "arm64" || stamp.architecture == "x86_64")
    }
    static func rules(for stamp: PlatformStamp?) -> Set<String> {
        guard let stamp, isSupported(stamp) else { return [] }
        return allUserRules
    }
    static func systemRules(for stamp: PlatformStamp?) -> Set<String> {
        guard let stamp, isSupported(stamp) else { return [] }
        return allSystemRules
    }
}
enum SystemIdentity {
    static func home() throws -> String {
        var bytes = [CChar](repeating: 0, count: 4096)
        guard as_home_directory(&bytes, bytes.count) == 0 else { throw SweepError.denied("当前用户目录未确认") }
        let data = bytes.withUnsafeBytes { Data($0.prefix { $0 != 0 }) }
        guard let home = String(data: data, encoding: .utf8), home.hasPrefix("/"), home != "/" else { throw SweepError.denied("当前用户目录无效") }
        return home
    }
}
