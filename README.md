# App Sweep 3.6.0

A native macOS cleaning, storage-analysis, maintenance, and uninstallation suite built with Swift 6, SwiftUI, and hardened C filesystem safety (`CFSafety`) — 100% local, open source, and zero telemetry.

## Highlights in v3.6.0

- **Generic App-Name & Localized/Electron `Application Support` Coverage (`support-app-name-v1`)**: Discovers `~/Library/Application Support/<AppName>` folders from standard bundle sources — `.app` stem, `Info.plist`, `*.lproj/InfoPlist.strings`, and Electron `package.json` (unpacked and packed `app.asar` header) — while strictly protecting generic/framework names (such as `Electron`, vendor roots, and system directories), rejecting duplicate/conflicting owners, and blocking external symlinks. Supports `0700` directories, single-link Unix domain sockets (`S_IFSOCK`), Chromium `SingletonLock`/`SingletonCookie`/`SingletonSocket` sentinels, and large `.managedData` recovery trees.
- **Case-Insensitive `ApplicationRecentDocuments/*.sfl*` & Corroborated Orphan Families**: Scans and cleans orphaned third-party `.sfl*` recent-document records with case-insensitive bundle ID matching and family merging (while protecting `com.apple.*` and `org.appsweep.*`), and corroborates non-reverse-DNS `Application Support/<AppName>` directories from existing orphan groups, Recovery Vault manifests (including isolated `.app` localized/Electron names), and orphaned `CrashReporter` entries.
- **CLI Symlink & macOS Installer `.pkg` Receipt Inspectors**: Scans `/usr/local/bin`, `/opt/homebrew/bin`, and `~/.local/bin` for symlinks resolving inside uninstalled `.app` bundles (automatically unlinking user-writable links and reporting root-owned links with exact `sudo rm -f` commands), and cross-references `/private/var/db/receipts/*.plist` + `*.bom` to surface `PackageIdentifier` and exclusive `sudo pkgutil --forget` advisories (plus opt-in elevation via `--remove-helpers`).
- **Read-Only Keychain & Developer Preference Advisories**: Safely queries `login.keychain-db` attributes only (zero password prompts, zero silent deletion) for generic password entries matching the uninstalled bundle ID prefix, and reports non-reverse-DNS custom preference plists (`<stem>-*.plist` / `<stem>_*.plist`) as read-only hints.

## Highlights in v3.5.0

- **One-Shot Thorough Uninstall by Default (GUI & CLI)**: Uninstalling an app now defaults to thorough cleanup (including preferences, support directories, containers, dynamic sub-domain plists, `Saved Application State`, and exact `<Executable>_<UUID>.plist` CrashReporter entries for the uninstalled bundle), with an explicit opt-out toggle in the GUI and `--keep-user-data` in the CLI. The uninstall view, footer, `PlanSheet`, and `uninstall-app --dry-run` transparently preview all exclusive remnants that will be swept to Trash right after the `.app` is isolated, and surface any partial cleanup issues instead of silently swallowing them.
- **Ancestor-Safe CLI Process Checks**: `ActivityInspector.ensureStopped` and `runningProcesses` now walk `ppid` ancestors so shell wrappers like `zsh -c` / `sh -c` invoking `app-sweep` never self-block on their own command arguments, while keeping `NSRunningApplication` identity checks unconditional, preserving non-ancestor external process blocking, and reporting exact process name & PID in refusal messages (with a `--stop-processes` CLI hint).
- **Family-Grouped Orphan Leftovers & `Saved Application State` Coverage**: `scanOrphanLeftovers` collapses child/sub-domain remnants under their main bundle ID family (with safe fallback folding when the root plist is absent, while keeping distinct 4-segment apps separate), picks readable product names for `displayName` instead of trailing timestamps/hashes, and restores `~/Library/Saved Application State` orphan detection.

## Highlights in v3.4.0

- **100% Agent-Operable CLI Parity（CLI 与 GUI 功能 100% 对齐，全面支持 `--dry-run` 与 `--json`）**: Every GUI workspace is now scriptable and agent-operable through `/Applications/App Sweep.app/Contents/MacOS/app-sweep`:
  - `smart-care` (parallel full-system health scan & one-click recommended cleanup)
  - `apps`, `stop-app`, `uninstall-app` (including `--stop-processes`, `--remove-helpers`, `--include-user-data`, and automatic post-uninstall leftover sweep), `slim` (language/architecture optimization), `leftovers`, `reset`
  - `duplicates`, `similar-images`, `large-files`, `purge`, `analyze`
  - `launch-agents` (list / `--enable` / `--disable` / `--remove`), `extensions --remove`, `privacy --yes`, `optimize`, `status`, `recovery`, `restore`, `purge-batch`, `recovery-purge-all`

- **Accurate Extensions Filtering**: Restricts Spotlight, QuickLook, PreferencePanes, and Audio/Internet plugin discovery to genuine bundle extensions (`.mdimporter`, `.qlgenerator`, `.prefPane`, `.component`, `.vst3`, `.plugin`), preventing cache files like `ExtensionsCache` from appearing as removable extensions.
- **Reliable One-Shot CPU Telemetry**: Adds a normalized `getloadavg` fallback when kernel CPU tick counters have not yet advanced during short CLI `status` intervals, eliminating `0.0%` CPU readings under active load.
- **Consistent CLI Empty-State Output**: `clean --dry-run` and `purge --dry-run` now print concise empty-state messages when zero items are found.

- **Zero-Residue Orphan Leftover Detection（孤儿残留扫描补全 3 项盲区）**:
  - **Orphan LaunchAgents + Referenced Support Folders**: Detects orphaned `~/Library/LaunchAgents/*.plist` entries whose `AssociatedBundleIdentifiers` belong to an uninstalled app, and traces their `ProgramArguments` to remove exclusive `~/Library/Application Support/<AppFolder>` standalone updater directories.
  - **Empty Leftover Directory Cleanup**: No longer skips `0 B` empty leftover folders in `Application Scripts`, `Caches`, and related Library locations.
  - **Eliminated Generic Component Name Collisions**: Embedded helpers named `Updater`, `Helper`, `Agent`, etc. inside other apps no longer falsely mask uninstalled `*.Updater` / `*.Helper` leftovers.

- **Seamless Post-Uninstall Leftover Sweep（卸载时同步清理同应用子组件与容器残留）**: When uninstalling an app with "同时清理用户数据" enabled, App Sweep now automatically sweeps that app's remaining exclusive child-component caches, preferences, HTTPStorages, and TeamID-prefixed Group Containers right inside the same uninstall flow (moved safely to Trash), eliminating the need to run a separate global orphan scan afterward.
- **Window Focus Preservation After Admin Prompt**: Immediately brings the App Sweep window back to the foreground after the macOS Touch ID / Admin Password dialog completes so the app never disappears behind other windows.
- **Live Uninstall Progress & Elapsed Timer**: Displays an explicit stage message and live elapsed timer while fingerprinting and moving large application bundles into the Recovery vault.

- **Interactive Admin Prompt Reliability**: Fixed `"子进程参数无效"` when invoking macOS native Touch ID / Admin Password authorization for `/Library` helper removal by running interactive `osascript` via `Foundation.Process` outside `BoundedProcess`'s 30s background-probe timeout cap.
- **Cleaner Status Banner & Details Popover**: Only shows `"查看说明"` when there are retained items/issues or long messages, sizes the popover dynamically instead of leaving empty vertical space, and adds a quick dismiss button.

- **One-Click Unlock & On-Demand Admin Helper Removal（按需管理员授权移除系统辅助组件，无需安装后台服务）**: Apps with `/Library/PrivilegedHelperTools` or `/Library/LaunchDaemons` (such as CleanMyMac, Docker, etc.) no longer hit a dead-end requiring a separate `.pkg` root daemon. App Sweep now surfaces a unified readiness banner listing both running processes and `/Library` helpers, and lets you stop processes + remove exclusive helpers via a single native macOS Touch ID / Admin Password prompt, then immediately unlocks and pre-selects the app for uninstall.
- **Instant Uninstall Pre-Selection（卸载自动预选）**: Ready-to-uninstall applications automatically pre-select the app bundle and safe caches on scan (and checking "同时清理用户数据" immediately selects verified user data), eliminating tedious manual checkbox hunting.

- **Stop Running App Processes & Re-scan（关停运行中进程并重新扫描卸载）**: When an application or its embedded background components (such as LoginItems or Finder extensions) are running and blocking uninstall, the Uninstaller detail view now surfaces a prominent banner listing the exact running process names and PIDs, with an explicit warning confirmation dialog to terminate them, clear user-session respawn jobs, and immediately re-scan the uninstall plan.
- **Duplicate App Disambiguation（重复应用版本与位置区分）**: Clearly differentiates multiple copies of the same application in both the sidebar and detail header using version/build numbers, last-modified timestamps, and compact location tags (`正式安装 · 应用程序` vs `副本 · ~/.…/rollback`).

- **Smarter Application Catalog & Helper Visibility（应用目录与后台组件可见性优化）**: Third-party applications installed in `/Applications` or `~/Applications` that declare `SMPrivilegedExecutables` or system extensions now remain visible in the default Uninstaller list with a clear `含后台组件` indicator so users can inspect them and run prerequisite verification, while nested helper/updater `.app` bundles under `~/Library/Application Support/` are classified as support components instead of masquerading as standalone apps.
- **Expanded Orphan Leftovers Coverage（孤儿残留扫描增强）**: Prevents leftover helper `.app` bundles in `~/Library/` from masking uninstalled parent apps, and adds detection/cleanup for TeamID- and `group.`-prefixed `Group Containers`, `Application Scripts`, and `HTTPStorages/*.binarycookies`.

- **Dedicated Preferences Page（独立偏好设置页面）**: Replaces the flat dropdown menu with a unified Nordic Studio card-based Preferences workspace (`⌘,`), organizing cleanup disposition, live multi-select menu-bar metrics, Full Disk Access status, ignore list, appearance, and Trash Sentinel into clean sections.
- **Accurate Full Disk Access Readiness**: Treats user-level Full Disk Access as the sole readiness gate for everyday cleaning — eliminating false "restricted access" notices when the optional root system daemon is not installed, with zero boot auto-start.

- **Menu-Bar-First Architecture**: Launches quietly into the macOS Menu Bar without popping open a main window or cluttering the Dock (`LSUIElement = true`). Clicking the status icon opens a compact live telemetry popover; closing the main window (`×` or `⌘W`) returns to Menu-Bar-only residency, while `⌘Q` exits completely.
- **Minimal, Configurable Menu Bar**: Clean monochrome template icon by default (zero text clutter), with optional 1 or 2 user-selected live metrics (`Free Disk`, `Memory %`, `CPU %`, `Network Speed`) rendered in compact tabular digits.
- **Smart Care（智能体检）**: One-click parallel health scan across system/developer caches, stale project build artifacts, uninstalled app leftovers, maintenance checks, and privacy/security auditing.
- **Cleanup（系统与开发清理）**:
  - **Tiered Disposition**: Rebuildable caches, logs, compiler/package caches (Xcode, Darwin Clang/Swift `ModuleCache`, Cargo, Go, SwiftPM, Gradle, CocoaPods, Homebrew downloads & API index, npm/pnpm/Yarn/Bun, `uv`, JetBrains, Playwright), AI tool caches, messaging/media temp caches (strictly protecting chat databases and user files), and stale downloads free disk space immediately — while high-risk user data and application uninstalls remain undoable in the Recovery vault.
  - **File-Level Granular Safety**: Automatically skips actively open file descriptors, running browsers/processes, and SQLite (`-wal`/`-shm`/`-journal`) lock files while safely reclaiming idle sibling caches and logs.
- **Space Lens（空间透镜）**: High-speed concurrent single-volume directory analyzer with proportional bubble visualization, breadcrumb drill-down, Finder reveal, and safe cleanup.
- **My Clutter（我的杂项）**:
  - **Project Build Artifacts (`purge`)**: Detects stale `node_modules`, `target/`, `.build/`, `Pods/`, `.next/`, `dist/`, `.venv/`, and `__pycache__`.
  - **Exact Duplicates**: 3-stage deduplication (size → edge hash → full SHA-256) with hard-link protection.
  - **Similar Images**: On-device `Vision.framework` feature-print clustering with best-photo selection.
  - **Large & Old Files**: Filter by file category and last-accessed age.
- **Performance & Extensions（性能与扩展）**: DNS flush, QuickLook reset, LaunchServices rebuild, user font cache reset, local APFS snapshot thinning, `LaunchAgents` / `LaunchDaemons` inspection, and unified macOS / browser Extensions management.
- **Applications（应用管理）**: Deep uninstaller, one-click **App Reset** (clears caches & preferences while preserving `.app`), automatic **Orphan Leftovers** scanner, zero-polling **Trash Sentinel** (detects trashed apps with duplicate-install protection), and architecture/language optimization.
- **Protection（隐私与安全）**: Browser privacy cleanup (Safari, Chrome, Firefox, Arc, Edge, Brave with running-browser protection), recent document lists, `crontab` & shell persistence inspection, and code-signature auditing.
- **One-Time Full Disk Access Guidance**: Detects actual Full Disk Access readiness on launch and guides one-time authorization to avoid repetitive per-folder macOS permission dialogs.
- **Native CLI (`app-sweep`)**: Scriptable `clean`, `purge`, `analyze`, `optimize`, `extensions`, `status`, `leftovers`, `reset`, and `privacy` commands (`--dry-run` by default, `--json` for automation).

## Requirements & Build

- **macOS 12+** on **Apple Silicon (`arm64`)** and **Intel (`x86_64`)**
- **Swift 6** / Xcode or macOS Command Line Tools

Build from source:
```bash
swift build -c release
```

Package `App Sweep.app` locally (ad-hoc signed, source-first open-source build):
```bash
APP_SWEEP_BUILD_HOST=local APP_SWEEP_BUILD_MODE=development bash script/build_guest.sh
```

> Note: App Sweep is distributed as a source-first open-source project without a paid Apple Developer ID notarization pipeline. Local builds are ad-hoc signed. After upgrading a local build, re-enable **Full Disk Access** once in **System Settings → Privacy & Security → Full Disk Access** to avoid per-folder prompts.

## License & Security

- [MIT License](LICENSE)
- [Security Policy](SECURITY.md)
- [Third-Party Notices](THIRD_PARTY_NOTICES.md)
