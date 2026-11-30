import AppKit
import SwiftUI

enum SweepMenuNotification {
    static let openAccess = Notification.Name("org.appsweep.menu.openAccess")
    static let openIgnores = Notification.Name("org.appsweep.menu.openIgnores")
    static let openStatusDetails = Notification.Name("org.appsweep.menu.openStatusDetails")
}

@main
@MainActor
struct AppSweepApp: App {
    @NSApplicationDelegateAdaptor(SweepDelegate.self) private var delegate

    init() {
        SketchFont.register()
    }

    var body: some Scene {
        // Menu-Bar-first architecture: NO window is created or opened on launch.
        // The main window is created lazily and shown ONLY when the user clicks
        // "主界面" / quick actions inside the Menu Bar popover.
        Settings {
            EmptyView()
        }
    }
}

@MainActor
private struct MainWindowRootView: View {
    @ObservedObject var store: SweepStore
    @AppStorage("appearance") private var appearance = "system"

    var body: some View {
        SweepWindow()
            .environmentObject(store)
            .font(SketchFont.body())
            .preferredColorScheme(appearance == "system" ? nil : (appearance == "dark" ? .dark : .light))
            .frame(minWidth: 1020, idealWidth: 1140, minHeight: 660, idealHeight: 740)
    }
}

@MainActor
final class SweepDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    private var menuBar: MenuBarController?
    private var mainWindow: NSWindow?
    private var store: SweepStore?
    private var keyMonitor: Any?
    private var installedMainMenu: NSMenu?
    private var workspaceItems: [NSMenuItem] = []
    private var appearanceItems: [String: NSMenuItem] = [:]
    private var metricCleanItem: NSMenuItem?
    private var metricItems: [MenuBarMetric: NSMenuItem] = [:]

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Stay cleanly resident in Menu Bar only on launch — never open main window.
        NSApp.setActivationPolicy(.accessory)
        installMainMenu()
        // Re-apply once after SwiftUI finishes setting up its default Settings scene menu.
        DispatchQueue.main.async { [weak self] in
            self?.ensureMainMenuInstalled()
        }

        let model = SweepStore()
        model.workspace = .smartCare
        // Require one-time Full Disk Access onboarding only when FDA is not currently granted.
        if model.hasFullDiskAccess {
            UserDefaults.standard.set(false, forKey: "accessSettingsRequested")
            model.preparationRequired = false
        } else {
            model.preparationRequired = true
        }
        self.store = model

        let controller = MenuBarController(
            onOpenApp: { [weak self] workspace in
                self?.openMainWindow(workspace: workspace)
            },
            onQuit: {
                NSApp.terminate(nil)
            },
            hasVisibleMainWindow: { [weak self] in
                self?.mainWindow?.isVisible == true
            }
        )
        controller.setEnabled(true)
        self.menuBar = controller

        // Keyboard lifecycle guard:
        // - Cmd + W: closes ONLY the main window (never quits app; Menu Bar stays resident)
        // - Cmd + Q: quits the entire app (works from both main window and Menu Bar popover)
        keyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            guard flags == .command, let chars = event.charactersIgnoringModifiers?.lowercased() else {
                return event
            }
            if chars == "q" {
                NSApp.terminate(nil)
                return nil
            }
            if chars == "w" {
                if let win = self?.mainWindow, win.isVisible, win.isKeyWindow || win.isMainWindow {
                    self?.hideMainWindow()
                    return nil
                }
            }
            return event
        }
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        if mainWindow?.isVisible == true {
            ensureMainMenuInstalled()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if let win = mainWindow, win.isMiniaturized {
            win.deminiaturize(nil)
            return true
        }
        // Do not auto-open main window unless user explicitly clicks the Menu Bar button.
        return false
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        hideMainWindow()
        return false
    }

    func openMainWindow(workspace: SweepStore.Workspace) {
        guard let store else { return }
        store.switchWorkspace(workspace)

        if mainWindow == nil {
            let hosting = NSHostingController(rootView: MainWindowRootView(store: store))
            let window = NSWindow(
                contentRect: NSRect(x: 0, y: 0, width: 1140, height: 740),
                styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                backing: .buffered,
                defer: false
            )
            window.title = "App Sweep"
            window.titleVisibility = .hidden
            window.titlebarAppearsTransparent = true
            window.isMovableByWindowBackground = false
            window.isReleasedWhenClosed = false
            window.minSize = NSSize(width: 1020, height: 660)
            window.contentViewController = hosting
            window.delegate = self
            if let screen = NSScreen.main {
                let avail = screen.visibleFrame
                let w = min(1140, avail.width - 40)
                let h = min(740, avail.height - 80)
                window.setContentSize(NSSize(width: w, height: h))
            }
            window.center()
            mainWindow = window
        }

        NSApp.setActivationPolicy(.regular)
        ensureMainMenuInstalled()
        mainWindow?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.async { [weak self] in
            self?.ensureMainMenuInstalled()
        }
    }

    func hideMainWindow() {
        mainWindow?.orderOut(nil)
        NSApp.setActivationPolicy(.accessory)
    }

    private func ensureMainMenuInstalled() {
        if installedMainMenu == nil {
            installMainMenu()
        } else if NSApp.mainMenu !== installedMainMenu {
            NSApp.mainMenu = installedMainMenu
        }
        syncDynamicMenuStates()
    }

    private func installMainMenu() {
        let mainMenu = NSMenu(title: "MainMenu")

        // 1. App Sweep (Application Menu)
        let appItem = NSMenuItem()
        let appMenu = NSMenu(title: "App Sweep")
        appMenu.addItem(withTitle: "关于 App Sweep", action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())

        let accessItem = NSMenuItem(title: "偏好设置…", action: #selector(openPreferencesAction), keyEquivalent: ",")
        accessItem.target = self
        appMenu.addItem(accessItem)

        let ignoreItem = NSMenuItem(title: "保留列表…", action: #selector(openIgnoresAction), keyEquivalent: "")
        ignoreItem.target = self
        appMenu.addItem(ignoreItem)

        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "隐藏 App Sweep", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = NSMenuItem(title: "隐藏其他", action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        appMenu.addItem(hideOthers)
        appMenu.addItem(withTitle: "全部显示", action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "退出 App Sweep", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        mainMenu.addItem(appItem)

        // 2. 文件 (File)
        let fileItem = NSMenuItem()
        let fileMenu = NSMenu(title: "文件")
        let scanCurrent = NSMenuItem(title: "重新扫描当前模块", action: #selector(scanCurrentWorkspaceAction), keyEquivalent: "r")
        scanCurrent.target = self
        fileMenu.addItem(scanCurrent)

        let scanAll = NSMenuItem(title: "运行智能体检扫描", action: #selector(runSmartCareAction), keyEquivalent: "r")
        scanAll.keyEquivalentModifierMask = [.command, .shift]
        scanAll.target = self
        fileMenu.addItem(scanAll)

        fileMenu.addItem(.separator())
        let openApps = NSMenuItem(title: "在访达中打开「应用程序」", action: #selector(openApplicationsFolderAction), keyEquivalent: "")
        openApps.target = self
        fileMenu.addItem(openApps)

        fileMenu.addItem(.separator())
        let closeItem = NSMenuItem(title: "关闭主界面", action: #selector(closeMainWindowAction), keyEquivalent: "w")
        closeItem.target = self
        fileMenu.addItem(closeItem)
        fileItem.submenu = fileMenu
        mainMenu.addItem(fileItem)

        // 3. 编辑 (Edit)
        let editItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        let redo = NSMenuItem(title: "重做", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redo)
        editMenu.addItem(.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = editMenu
        mainMenu.addItem(editItem)

        // 4. 显示 (View)
        let viewItem = NSMenuItem()
        let viewMenu = NSMenu(title: "显示")
        viewMenu.delegate = self

        workspaceItems.removeAll()
        for (idx, space) in SweepStore.Workspace.allCases.enumerated() {
            let item = NSMenuItem(title: space.rawValue, action: #selector(switchWorkspaceMenuAction(_:)), keyEquivalent: String(idx + 1))
            item.tag = idx
            item.target = self
            viewMenu.addItem(item)
            workspaceItems.append(item)
        }

        viewMenu.addItem(.separator())

        // 外观 submenu
        let appearanceRoot = NSMenuItem(title: "外观", action: nil, keyEquivalent: "")
        let appearanceMenu = NSMenu(title: "外观")
        appearanceMenu.delegate = self
        appearanceItems.removeAll()
        for (key, title) in [("system", "跟随系统"), ("light", "浅色外观"), ("dark", "深色外观")] {
            let item = NSMenuItem(title: title, action: #selector(setAppearanceAction(_:)), keyEquivalent: "")
            item.representedObject = key
            item.target = self
            appearanceMenu.addItem(item)
            appearanceItems[key] = item
        }
        appearanceRoot.submenu = appearanceMenu
        viewMenu.addItem(appearanceRoot)

        // 顶部状态栏指标 submenu
        let statusRoot = NSMenuItem(title: "顶部状态栏显示", action: nil, keyEquivalent: "")
        let statusMenu = NSMenu(title: "顶部状态栏显示")
        statusMenu.delegate = self
        let cleanItem = NSMenuItem(title: "仅显示图标（极简）", action: #selector(clearMenuBarMetricsAction), keyEquivalent: "")
        cleanItem.target = self
        statusMenu.addItem(cleanItem)
        metricCleanItem = cleanItem
        statusMenu.addItem(.separator())
        metricItems.removeAll()
        for metric in MenuBarMetric.allCases {
            let item = NSMenuItem(title: metric.title, action: #selector(toggleMenuBarMetricAction(_:)), keyEquivalent: "")
            item.representedObject = metric.rawValue
            item.target = self
            statusMenu.addItem(item)
            metricItems[metric] = item
        }
        statusRoot.submenu = statusMenu
        viewMenu.addItem(statusRoot)

        viewMenu.addItem(.separator())
        let fullScreenItem = NSMenuItem(title: "进入全屏幕", action: #selector(NSWindow.toggleFullScreen(_:)), keyEquivalent: "f")
        fullScreenItem.keyEquivalentModifierMask = [.command, .control]
        viewMenu.addItem(fullScreenItem)

        viewItem.submenu = viewMenu
        mainMenu.addItem(viewItem)

        // 5. 窗口 (Window)
        let windowItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenu.addItem(withTitle: "缩放", action: #selector(NSWindow.performZoom(_:)), keyEquivalent: "")
        windowMenu.addItem(.separator())
        let showMain = NSMenuItem(title: "显示 App Sweep 主界面", action: #selector(showMainWindowAction), keyEquivalent: "0")
        showMain.target = self
        windowMenu.addItem(showMain)
        windowMenu.addItem(.separator())
        windowMenu.addItem(withTitle: "前置全部窗口", action: #selector(NSApplication.arrangeInFront(_:)), keyEquivalent: "")
        windowItem.submenu = windowMenu
        mainMenu.addItem(windowItem)

        // 6. 帮助 (Help)
        let helpItem = NSMenuItem()
        let helpMenu = NSMenu(title: "帮助")
        let statusDiag = NSMenuItem(title: "运行状态与系统服务诊断…", action: #selector(openStatusDetailsAction), keyEquivalent: "")
        statusDiag.target = self
        helpMenu.addItem(statusDiag)
        let permGuide = NSMenuItem(title: "权限与安全访问引导…", action: #selector(openAccessSettingsAction), keyEquivalent: "")
        permGuide.target = self
        helpMenu.addItem(permGuide)
        helpItem.submenu = helpMenu
        mainMenu.addItem(helpItem)

        installedMainMenu = mainMenu
        NSApp.mainMenu = mainMenu
        NSApp.windowsMenu = windowMenu
        NSApp.helpMenu = helpMenu
        syncDynamicMenuStates()
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        syncDynamicMenuStates()
    }

    private func syncDynamicMenuStates() {
        let currentWS = store?.workspace ?? .smartCare
        let allWS = SweepStore.Workspace.allCases
        for (idx, item) in workspaceItems.enumerated() where idx < allWS.count {
            item.state = (allWS[idx] == currentWS) ? .on : .off
        }

        let currentAppearance = UserDefaults.standard.string(forKey: "appearance") ?? "system"
        for (key, item) in appearanceItems {
            item.state = (key == currentAppearance) ? .on : .off
        }

        let activeMetrics = MenuBarPreferences.loadMetrics()
        metricCleanItem?.state = activeMetrics.isEmpty ? .on : .off
        for (metric, item) in metricItems {
            item.state = activeMetrics.contains(metric) ? .on : .off
        }
    }

    // MARK: - Menu Actions

    @objc private func closeMainWindowAction() {
        hideMainWindow()
    }

    @objc private func showMainWindowAction() {
        openMainWindow(workspace: store?.workspace ?? .smartCare)
    }

    @objc private func openPreferencesAction() {
        openMainWindow(workspace: .preferences)
    }

    @objc private func openAccessSettingsAction() {
        openMainWindow(workspace: store?.workspace ?? .smartCare)
        NotificationCenter.default.post(name: SweepMenuNotification.openAccess, object: nil)
    }

    @objc private func openIgnoresAction() {
        openMainWindow(workspace: store?.workspace ?? .smartCare)
        NotificationCenter.default.post(name: SweepMenuNotification.openIgnores, object: nil)
    }

    @objc private func openStatusDetailsAction() {
        openMainWindow(workspace: store?.workspace ?? .smartCare)
        NotificationCenter.default.post(name: SweepMenuNotification.openStatusDetails, object: nil)
    }

    @objc private func scanCurrentWorkspaceAction() {
        guard let store, !store.busy else { return }
        openMainWindow(workspace: store.workspace)
        switch store.workspace {
        case .smartCare: store.runSmartCareScan()
        case .junk: store.scan()
        case .spaceLens: store.scanSpaceLens(root: NSHomeDirectory())
        case .clutter: store.scanClutter()
        case .performance: store.refreshPerformance()
        case .uninstall: store.scanOrphanLeftovers()
        case .protection: store.scanProtection()
        case .recovery, .preferences: break
        }
    }

    @objc private func runSmartCareAction() {
        guard let store, !store.busy else { return }
        openMainWindow(workspace: .smartCare)
        store.runSmartCareScan()
    }

    @objc private func openApplicationsFolderAction() {
        NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications"))
    }

    @objc private func switchWorkspaceMenuAction(_ sender: NSMenuItem) {
        let all = SweepStore.Workspace.allCases
        guard sender.tag >= 0, sender.tag < all.count else { return }
        openMainWindow(workspace: all[sender.tag])
    }

    @objc private func setAppearanceAction(_ sender: NSMenuItem) {
        guard let key = sender.representedObject as? String else { return }
        UserDefaults.standard.set(key, forKey: "appearance")
        syncDynamicMenuStates()
    }

    @objc private func clearMenuBarMetricsAction() {
        _ = MenuBarPreferences.clearAll()
        syncDynamicMenuStates()
    }

    @objc private func toggleMenuBarMetricAction(_ sender: NSMenuItem) {
        guard let raw = sender.representedObject as? String, let metric = MenuBarMetric(rawValue: raw) else { return }
        _ = MenuBarPreferences.toggle(metric)
        syncDynamicMenuStates()
    }
}
