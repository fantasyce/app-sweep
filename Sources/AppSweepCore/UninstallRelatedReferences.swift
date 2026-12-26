import Foundation
import CFSafety
#if os(macOS)
import Security
#endif

/// Read-only lifecycle references. No rule here has a recovery registration or
/// an executable action. Shared settings never become a file deletion target.
enum UninstallRelatedReferences {
    struct Reference {
        let path: String
        let category: CandidateCategory
        let title: String
        let reason: String
    }
    struct Inspection {
        var references:[Reference]=[]
        var issues:[(path:String,message:String)]=[]
    }
    static func webKitNames(identifier: String) -> [String] {
        guard AppInspector.validIdentifier(identifier),!identifier.lowercased().hasPrefix("com.apple.") else{return []}
        return ["GPU","Networking","WebContent"].map{"com.apple.WebKit." + $0 + "+" + identifier}
    }
    static func dockReferences(_ data: Data, application: String) throws -> Bool {
        guard let values=try PropertyListSerialization.propertyList(from:data,format:nil) as? [String:Any],
              let tiles=values["persistent-apps"] as? [[String:Any]],tiles.count<=1000 else{return false}
        return tiles.contains { tile in
            guard let metadata=tile["tile-data"] as? [String:Any],let file=metadata["file-data"] as? [String:Any],
                  let text=file["_CFURLString"] as? String,let url=URL(string:text),url.isFileURL,url.host == nil || url.host == "localhost" else{return false}
            return url.standardizedFileURL.path == application
        }
    }
    static func keychainReferences(
        identifier: String,
        home: String,
        itemsProvider: (() -> [[String: Any]]?)? = nil
    ) -> [Reference] {
        guard AppInspector.validIdentifier(identifier),
              !identifier.lowercased().hasPrefix("com.apple."),
              !identifier.lowercased().contains("appsweep") else { return [] }
        #if os(macOS)
        let rawItems: [[String: Any]]?
        if let itemsProvider {
            rawItems = itemsProvider()
        } else {
            guard (try? SystemIdentity.home()) == home else { return [] }
            let query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecReturnAttributes as String: true,
                kSecMatchLimit as String: kSecMatchLimitAll
            ]
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            guard status == errSecSuccess, let attrs = result as? [[String: Any]] else { return [] }
            rawItems = attrs
        }
        guard let rawItems else { return [] }
        let lowerID = identifier.lowercased()
        var matchedServices = Set<String>()
        for attrs in rawItems {
            let service = (attrs[kSecAttrService as String] as? String) ?? ""
            let label = (attrs[kSecAttrLabel as String] as? String) ?? ""
            let account = (attrs[kSecAttrAccount as String] as? String) ?? ""
            let candidates = [service, label, account].filter { !$0.isEmpty }
            if let hit = candidates.first(where: {
                let low = $0.lowercased()
                return low == lowerID || low.hasPrefix(lowerID + ".") || low.hasPrefix(lowerID + ":") || low.hasPrefix(lowerID + "/")
            }) {
                matchedServices.insert(service.isEmpty ? hit : service)
            }
        }
        guard !matchedServices.isEmpty else { return [] }
        let sorted = matchedServices.sorted()
        let preview = sorted.prefix(3).joined(separator: "、") + (sorted.count > 3 ? " 等 \(sorted.count) 项" : "")
        let keychainPath = home + "/Library/Keychains/login.keychain-db"
        return [.init(
            path: keychainPath,
            category: .protected,
            title: "钥匙串凭据提示 · \(sorted.count) 条",
            reason: "检测到 login.keychain-db 中存在 \(sorted.count) 条匹配应用标识前缀的通用密码条目（\(preview)）；为避免误删凭据，始终保留，请按需在「钥匙串访问」中手动核对清理"
        )]
        #else
        return []
        #endif
    }
    static func developerPreferenceHints(appPath: String, appName: String, identifier: String, home: String) -> [Reference] {
        guard AppInspector.validIdentifier(identifier),
              !identifier.lowercased().hasPrefix("com.apple."),
              !identifier.lowercased().contains("appsweep") else { return [] }
        let prefsDir = home + "/Library/Preferences"
        guard let homeDev = try? SafeDirectory(path: home).ownIdentity.device,
              let listed = FastDirectoryReader.list(prefsDir),
              listed.device == homeDev else { return [] }
        let rawStems = [
            appPath.isEmpty ? "" : URL(fileURLWithPath: appPath).deletingPathExtension().lastPathComponent,
            appName
        ].map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
            .filter { $0.count >= 5 && !SupportApplicationNameRule.isProtectedOrGenericName($0) }
        let stems = Array(Set(rawStems)).sorted()
        guard !stems.isEmpty else { return [] }
        let lowerID = identifier.lowercased()
        var matchedFiles: [String] = []
        for entry in listed.entries where entry.entry.device == homeDev && entry.entry.is_link == 0 {
            let name = entry.name
            guard name.hasSuffix(".plist") else { continue }
            let stem = String(name.dropLast(".plist".count)).lowercased()
            if stem == lowerID || stem.hasPrefix(lowerID + ".") { continue }
            if stems.contains(where: { stem.hasPrefix($0 + "-") || stem.hasPrefix($0 + "_") }) {
                matchedFiles.append(name)
            }
        }
        matchedFiles.sort()
        guard let first = matchedFiles.first else { return [] }
        let preview = matchedFiles.prefix(3).joined(separator: "、") + (matchedFiles.count > 3 ? " 等 \(matchedFiles.count) 个" : "")
        return [.init(
            path: prefsDir + "/" + first,
            category: .protected,
            title: "自定义偏好提示 · \(matchedFiles.count) 个",
            reason: "发现 \(matchedFiles.count) 个名称前缀匹配的非标准偏好文件（\(preview)），可能为开发或测试阶段自定义域残留；为防误伤默认保留，请按需手动核对清理"
        )]
    }
    static func cliSymlinkReferences(
        forApplicationAt appPath: String,
        home: String,
        binDirectories: [String]? = nil
    ) -> [Reference] {
        guard !appPath.isEmpty, appPath.hasSuffix(".app") else { return [] }
        let links = CLISymlinkInspector.symlinks(forApplicationAt: appPath, home: home, binDirectories: binDirectories)
        return links.filter { !$0.isUserWritable }.map { link in
            Reference(
                path: link.path,
                category: .protected,
                title: "CLI 软链接（需管理员）· \(URL(fileURLWithPath: link.path).lastPathComponent)",
                reason: "指向该应用包内工具（\(link.targetPath)），但所在目录需要管理员权限；可执行 `\(link.suggestedCommand)` 或在卸载时追加 --remove-helpers 移除"
            )
        }
    }
    static func installerReceiptReferences(
        forApplicationAt appPath: String,
        home: String,
        receiptsDirectory: String? = nil,
        cliSymlinks: [MatchedCLISymlink] = []
    ) -> [Reference] {
        guard !appPath.isEmpty, appPath.hasSuffix(".app") else { return [] }
        let effectiveDir: String
        if let receiptsDirectory {
            effectiveDir = receiptsDirectory
        } else {
            guard (try? SystemIdentity.home()) == home, appPath.hasPrefix("/Applications/") else { return [] }
            effectiveDir = "/private/var/db/receipts"
        }
        let receipts = InstallerReceiptInspector.receipts(forApplicationAt: appPath, receiptsDirectory: effectiveDir, cliSymlinks: cliSymlinks)
        return receipts.map { receipt in
            let exclusivity = receipt.isExclusiveToApplication ? "仅包含此应用（可遗忘收据）" : "含其他共享组件，建议手动核对"
            return Reference(
                path: receipt.plistPath,
                category: .protected,
                title: "安装包收据 · \(receipt.packageIdentifier)",
                reason: "发现 macOS Installer 收据（\(exclusivity)）；卸载后可执行 `\(receipt.suggestedCommand)` 清除记录"
            )
        }
    }
    static func locations(app: ApplicationIdentity, home: String, darwin: DarwinCacheScope?) throws -> Inspection {
        var result:[Reference]=[]
        var issues:[(path:String,message:String)]=[]
        let (info,_)=try AppInspector.metadata(app.path,component:false)
        for label in try UninstallDependencies.declaredLabels(info:info) {
            for path in ["/Library/PrivilegedHelperTools/" + label,"/Library/LaunchDaemons/" + label + ".plist"] {
                result.append(.init(path:path,category:.backgroundComponent,title:"系统组件 · " + label,reason:"应用声明的系统依赖；请先使用“核对独占系统组件”，不能直接移动此文件"))
            }
        }
        if let darwin {
            do {
                try darwin.verify()
                let temp=URL(fileURLWithPath:darwin.root).deletingLastPathComponent().appendingPathComponent("T").path
                for base in [darwin.root,temp] {
                    for name in webKitNames(identifier:app.bundleIdentifier) {
                        result.append(.init(path:base + "/" + name,category:.cache,title:base == temp ? "WebKit 临时数据 · " + name : "WebKit 派生缓存 · " + name,
                            reason:"按当前账户和精确应用标识发现的 WebKit 关联项；独立执行规则尚未验证，保留"))
                    }
                }
            }
            catch is CancellationError {throw CancellationError()}
            catch {issues.append((darwin.root,error.localizedDescription))}
        }
        // These fixed locations are retained clues, not ownership claims. A
        // repeated publisher/signature walk cannot grant them any action.
        if app.bundleIdentifier == "com.google.Chrome" {
            for path in [home + "/Library/Preferences/com.google.Keystone.Agent.plist",home + "/Library/LaunchAgents/com.google.keystone.agent.plist"] {
                result.append(.init(path:path,category:.backgroundComponent,title:"Google 更新组件",reason:"历史更新组件可能被其他 Google 应用共享，不能随 Chrome 删除"))
            }
            result.append(.init(path:home + "/Library/Google/Google Chrome Brand.plist",category:.userData,title:"Chrome 安装品牌记录",reason:"Chrome 各安装渠道共用的品牌记录；无法证明当前应用独占，保留"))
        }
        if app.bundleIdentifier == "com.docker.docker" {
            result.append(.init(path:"/Library/LaunchDaemons/com.docker.socket.plist",category:.backgroundComponent,title:"Docker socket 服务",reason:"Docker 系统登录服务；需核对完整生命周期，不能只移走此文件"))
        }
        let dock=home + "/Library/Preferences/com.apple.dock.plist"
        do {
            if try SafeFilesystem.presence(dock),try dockReferences(SafeFilesystem.readMetadata(dock,maximumBytes:2*1024*1024),application:app.path) {
                result.append(.init(path:dock,category:.protected,title:"Dock 中的此应用引用",reason:"仅提示精确应用引用；共享 Dock 配置始终保留，可在 Dock 中手动移除此图标"))
            }
        }
        catch is CancellationError {throw CancellationError()}
        catch {issues.append((dock,error.localizedDescription))}
        result.append(contentsOf: keychainReferences(identifier: app.bundleIdentifier, home: home))
        result.append(contentsOf: developerPreferenceHints(appPath: app.path, appName: app.name, identifier: app.bundleIdentifier, home: home))
        let matchedLinks = CLISymlinkInspector.symlinks(forApplicationAt: app.path, home: home)
        result.append(contentsOf: cliSymlinkReferences(forApplicationAt: app.path, home: home))
        result.append(contentsOf: installerReceiptReferences(forApplicationAt: app.path, home: home, cliSymlinks: matchedLinks))
        return Inspection(references:result,issues:issues)
    }
}
