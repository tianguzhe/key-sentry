import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import QuartzCore
import SwiftUI

@MainActor
final class KeySentryAppDelegate: NSObject, NSApplicationDelegate {
    var prepareToQuit: (@MainActor () async -> Bool)?
    private var preparingToQuit = false
    var onReopenMainWindow: (@MainActor () -> Void)?
    var onUserActivity: (@MainActor () -> Void)?
    /// Receives a `.keysentry` file opened from Finder. Files opened at launch arrive before the SwiftUI scene
    /// wires this up, so the last one is held until then.
    var onOpenBackupFile: (@MainActor (URL) -> Void)? {
        didSet {
            if let onOpenBackupFile, let url = bufferedBackupFile {
                bufferedBackupFile = nil
                onOpenBackupFile(url)
            }
        }
    }

    private var bufferedBackupFile: URL?
    /// Only true when the user clicks "退出 KeySentry" in the Menu Bar (or macOS is shutting down/logging out).
    var allowExplicitQuit: Bool = false
    private var powerOffObserver: NSObjectProtocol?
    private var windowCloseObserver: NSObjectProtocol?
    private var activityMonitor: Any?

    func applicationDidFinishLaunching(_: Notification) {
        applyBrandIcon()
        activityMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]) { [weak self] event in
            MainActor.assumeIsolated { self?.onUserActivity?() }
            return event
        }
        powerOffObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willPowerOffNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.allowExplicitQuit = true
            }
        }
        windowCloseObserver = NotificationCenter.default.addObserver(
            forName: NSWindow.willCloseNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                // Wait one tick so the closing window is no longer visible, then hide from Dock (Surge-style).
                try? await Task.sleep(for: .milliseconds(50))
                self?.syncDockVisibility()
            }
        }
    }

    func application(_: NSApplication, open urls: [URL]) {
        // One backup at a time: each needs its own password sheet.
        guard let url = urls.last(where: \.isKeySentryBackup) else { return }
        showInDockAndOpenMainWindow()
        if let onOpenBackupFile { onOpenBackupFile(url) } else { bufferedBackupFile = url }
    }

    func applicationWillTerminate(_: Notification) {
        if let activityMonitor { NSEvent.removeMonitor(activityMonitor) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool {
        // Closing the main window keeps KeySentry running in the Menu Bar so SSH Agent stays alive.
        false
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if allowExplicitQuit {
            guard let prepareToQuit else { return .terminateNow }
            if !preparingToQuit {
                preparingToQuit = true
                Task {
                    let ready = await prepareToQuit()
                    preparingToQuit = false
                    if !ready {
                        allowExplicitQuit = false
                        showInDockAndOpenMainWindow()
                    }
                    sender.reply(toApplicationShouldTerminate: ready)
                }
            }
            return .terminateLater
        }
        // Hide/close the main window to the Menu Bar instead of killing the background SSH Agent.
        closeMainWindowsToBackground()
        return .terminateCancel
    }

    func applicationShouldHandleReopen(_: NSApplication, hasVisibleWindows _: Bool) -> Bool {
        showInDockAndOpenMainWindow()
        return true
    }

    func showInDockAndOpenMainWindow() {
        if NSApp.activationPolicy() != .regular {
            NSApp.setActivationPolicy(.regular)
            applyBrandIcon()
        }
        onReopenMainWindow?()
        for window in NSApp.windows where isMainWindow(window) {
            window.makeKeyAndOrderFront(nil)
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    func closeMainWindowsToBackground() {
        for window in NSApp.windows where isAppWindow(window) {
            if window.isVisible {
                window.close()
            }
        }
        if NSApp.activationPolicy() != .accessory {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func syncDockVisibility() {
        let hasVisibleWindow = NSApp.windows.contains { isAppWindow($0) && $0.isVisible }
        if hasVisibleWindow {
            if NSApp.activationPolicy() != .regular {
                NSApp.setActivationPolicy(.regular)
                applyBrandIcon()
            }
        } else if NSApp.activationPolicy() != .accessory {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func quitFromMenuBar() {
        allowExplicitQuit = true
        NSApp.terminate(nil)
    }

    /// The main window or the Settings window: either one keeps the app in the Dock.
    private func isAppWindow(_ window: NSWindow) -> Bool {
        !(window is NSPanel) && window.styleMask.contains(.titled)
    }

    /// SwiftUI keeps a closed Settings window in `NSApp.windows`, so it must not be brought back with the main window.
    private func isMainWindow(_ window: NSWindow) -> Bool {
        isAppWindow(window) && window.identifier?.rawValue.contains("Settings") != true
    }

    private func applyBrandIcon() {
        if let icon = NSImage(named: "BrandIcon") {
            NSApp.applicationIconImage = icon
        }
    }
}

@main
struct KeySentryApp: App {
    @NSApplicationDelegateAdaptor(KeySentryAppDelegate.self) private var appDelegate
    @Environment(\.openWindow) private var openWindow
    @State private var appState: AppState

    init() {
        let current = NSRunningApplication.current
        let earlier = Bundle.main.bundleIdentifier.flatMap { identifier in
            NSRunningApplication.runningApplications(withBundleIdentifier: identifier)
                .filter { app in
                    guard !app.isTerminated, app.processIdentifier != current.processIdentifier else { return false }
                    return (app.launchDate ?? .distantPast, app.processIdentifier) < (current.launchDate ?? .distantFuture, current.processIdentifier)
                }
                .first
        }
        let state = AppState(startServices: earlier == nil)
        if let earlier {
            if let url = earlier.bundleURL {
                let configuration = NSWorkspace.OpenConfiguration()
                configuration.createsNewApplicationInstance = false
                configuration.activates = true
                NSWorkspace.shared.openApplication(at: url, configuration: configuration) { _, _ in exit(EXIT_SUCCESS) }
            } else {
                earlier.activate(options: [])
                exit(EXIT_SUCCESS)
            }
        }
        state.onUnlockPromptChanged = { prompt in
            SigningApprovalPanelController.shared.syncUnlock(prompt: prompt, appState: state) { id in
                state.dismissUnlockPrompt(id)
            }
        }
        state.onPendingApprovalChanged = { req in
            SigningApprovalPanelController.shared.sync(request: req, appState: state) { decision, id in
                state.resolvePendingApproval(decision, requestID: id)
            }
        }
        _appState = State(initialValue: state)
    }

    var body: some Scene {
        Window("KeySentry", id: "main") {
            RootContainerView(appState: appState)
                .frame(minWidth: 980, minHeight: 640)
                .disclosureGroupStyle(WorkspaceDisclosureGroupStyle())
                .onAppear {
                    wireAppDelegate()
                }
        }
        .defaultSize(width: 1200, height: 760)
        .windowResizability(.contentMinSize)
        // The navigation bar (MainWorkspaceView) or brand panel (VaultGateView) acts as the title bar.
        .windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(replacing: .appTermination) {
                Button("隐藏主窗口到菜单栏") {
                    appDelegate.closeMainWindowsToBackground()
                }
                .keyboardShortcut("q", modifiers: .command)
            }
        }

        Settings {
            SettingsView(appState: appState)
                .disclosureGroupStyle(WorkspaceDisclosureGroupStyle())
        }

        MenuBarExtra {
            MenuBarContentView(
                appState: appState,
                onOpenMainWindow: { appDelegate.showInDockAndOpenMainWindow() },
                onExplicitQuit: { appDelegate.quitFromMenuBar() }
            )
            .disclosureGroupStyle(WorkspaceDisclosureGroupStyle())
            .onAppear {
                wireAppDelegate()
            }
        } label: {
            HStack(spacing: 4) {
                Image(nsImage: KeySentryMenuBarIcon.image(for: menuBarState))
                    .accessibilityLabel(menuBarAccessibilityLabel)
                if appState.pendingApproval != nil {
                    Text("审批")
                }
            }
        }
        .menuBarExtraStyle(.window)
    }

    private func wireAppDelegate() {
        appDelegate.prepareToQuit = { [appState] in
            await appState.shutdown()
        }
        appDelegate.onReopenMainWindow = {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        appDelegate.onUserActivity = { [appState] in appState.noteVaultActivity() }
        appDelegate.onOpenBackupFile = { [appState] url in appState.openBackupFile(url) }
    }

    private var menuBarState: KeySentryMenuBarIcon.State {
        if appState.pendingApproval != nil {
            return .pendingApproval
        }
        if !appState.isUnlocked {
            return .locked
        }
        if appState.scanReport.criticalCount > 0 {
            return .warning
        }
        return .unlocked
    }

    private var menuBarAccessibilityLabel: String {
        switch menuBarState {
        case .unlocked: "KeySentry（已解锁）"
        case .locked: "KeySentry（已锁定）"
        case .pendingApproval: "KeySentry（等待审批）"
        case .warning: "KeySentry（存在高危风险）"
        }
    }
}

/// Crisp macOS template menu bar icon echoing KeySentry's SSH terminal (`>_`) + key silhouette.
enum KeySentryMenuBarIcon {
    enum State: Hashable {
        case unlocked
        case locked
        case pendingApproval
        case warning
    }

    @MainActor
    private static var cache: [State: NSImage] = [:]

    @MainActor
    static func image(for state: State) -> NSImage {
        if let cached = cache[state] {
            return cached
        }
        let size = NSSize(width: 18, height: 18)
        let img = NSImage(size: size, flipped: true) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            ctx.setShouldAntialias(true)
            ctx.setAllowsAntialiasing(true)
            let ink = NSColor.black.cgColor
            ctx.setStrokeColor(ink)
            ctx.setFillColor(ink)
            ctx.setLineCap(.round)
            ctx.setLineJoin(.round)

            // 1. Rounded terminal bezel (cut out bottom-right corner cleanly for the key/lock badge)
            let frameRect = CGRect(x: 1.5, y: 2.0, width: 13.0, height: 11.5)
            let framePath = CGPath(roundedRect: frameRect, cornerWidth: 2.6, cornerHeight: 2.6, transform: nil)
            ctx.saveGState()
            // Clip out badge cutout so the key/lock breaks across the terminal corner cleanly like the app icon
            let cutout = CGRect(x: 9.2, y: 7.4, width: 8.8, height: 10.6)
            let clipPath = CGMutablePath()
            clipPath.addRect(rect)
            clipPath.addRoundedRect(in: cutout, cornerWidth: 2.6, cornerHeight: 2.6)
            ctx.addPath(clipPath)
            ctx.clip(using: .evenOdd)

            ctx.addPath(framePath)
            ctx.setLineWidth(1.45)
            ctx.strokePath()
            ctx.restoreGState()

            // 2. Iconic SSH prompt `>_` inside top-left of terminal
            ctx.setLineWidth(1.45)
            ctx.beginPath()
            ctx.move(to: CGPoint(x: 4.3, y: 5.1))
            ctx.addLine(to: CGPoint(x: 6.7, y: 7.1))
            ctx.addLine(to: CGPoint(x: 4.3, y: 9.1))
            ctx.strokePath()

            ctx.beginPath()
            ctx.move(to: CGPoint(x: 7.5, y: 9.5))
            ctx.addLine(to: CGPoint(x: 9.6, y: 9.5))
            ctx.strokePath()

            // 3. Bottom-right motif by state (key when active, padlock when locked, alert dot when warning)
            switch state {
            case .unlocked, .pendingApproval:
                // Minimalist diagonal key matching the Dock app icon
                let ringCenter = CGPoint(x: 14.3, y: 10.5)
                ctx.setLineWidth(1.45)
                ctx.addEllipse(in: CGRect(x: ringCenter.x - 2.1, y: ringCenter.y - 2.1, width: 4.2, height: 4.2))
                ctx.strokePath()

                // Key shaft going down-left + 2 crisp teeth
                ctx.beginPath()
                ctx.move(to: CGPoint(x: 12.7, y: 12.1))
                ctx.addLine(to: CGPoint(x: 9.5, y: 15.3))
                ctx.move(to: CGPoint(x: 11.5, y: 13.3))
                ctx.addLine(to: CGPoint(x: 12.7, y: 14.5))
                ctx.move(to: CGPoint(x: 10.3, y: 14.5))
                ctx.addLine(to: CGPoint(x: 11.4, y: 15.6))
                ctx.strokePath()

            case .locked:
                // Crisp small padlock at bottom-right when vault is locked
                let shackle = CGMutablePath()
                shackle.addArc(center: CGPoint(x: 13.6, y: 11.1), radius: 1.75, startAngle: .pi, endAngle: 0, clockwise: false)
                ctx.addPath(shackle)
                ctx.setLineWidth(1.35)
                ctx.strokePath()

                let body = CGRect(x: 10.8, y: 11.2, width: 5.6, height: 4.6)
                ctx.addPath(CGPath(roundedRect: body, cornerWidth: 1.2, cornerHeight: 1.2, transform: nil))
                ctx.fillPath()

            case .warning:
                // Exclamation badge at bottom-right when critical risks exist
                ctx.setLineWidth(1.6)
                ctx.beginPath()
                ctx.move(to: CGPoint(x: 13.8, y: 9.2))
                ctx.addLine(to: CGPoint(x: 13.8, y: 12.8))
                ctx.strokePath()
                ctx.fillEllipse(in: CGRect(x: 12.9, y: 14.2, width: 1.8, height: 1.8))
            }
            return true
        }
        img.isTemplate = true
        cache[state] = img
        return img
    }
}

@MainActor
final class SigningApprovalPanelController: NSObject, NSWindowDelegate {
    static let shared = SigningApprovalPanelController()

    /// What the panel shows. Approvals need an unlocked vault and unlock prompts a locked one, so they never
    /// compete; tracking the kind keeps one flow from dismissing the other's panel.
    private enum Content: Equatable {
        case approval(UUID)
        case unlock(UUID)
    }

    private var panel: NSPanel?
    private var current: Content?
    private var onCloseDeny: (() -> Void)?
    private var pinnedTopY: CGFloat?

    func sync(
        request: ApprovalRequest?,
        appState: AppState,
        resolve: @escaping @MainActor (ApprovalDecision, UUID) -> Void
    ) {
        guard let request else {
            if case .approval = current { dismiss() }
            return
        }
        present(.approval(request.id), takesKeyboard: false, onClose: { resolve(.deny, request.id) }) { arrowCenterX in
            ApprovalPromptModal(request: request, appState: appState, arrowCenterX: arrowCenterX) { decision in
                resolve(decision, request.id)
            }
        }
    }

    /// Shows or withdraws the master-password prompt for a client waiting on the locked vault.
    func syncUnlock(prompt: UnlockPrompt?, appState: AppState, close: @escaping @MainActor (UUID) -> Void) {
        guard let prompt else {
            if case .unlock = current { dismiss() }
            return
        }
        present(.unlock(prompt.id), takesKeyboard: true, onClose: { close(prompt.id) }) { arrowCenterX in
            AgentUnlockPrompt(request: prompt.agentRequest, appState: appState, arrowCenterX: arrowCenterX) { close(prompt.id) }
        }
    }

    private func present(
        _ content: Content,
        takesKeyboard: Bool,
        onClose: @escaping () -> Void,
        @ViewBuilder body: (CGFloat) -> some View
    ) {
        if current == content, let panel {
            positionUnderMenuBar(panel)
            panel.orderFrontRegardless()
            return
        }
        dismiss()

        let placement = computePlacement(panelWidth: 430)

        // The panel follows the content's height (forwarded-agent warning, host-key rows, "请求详情"), but SwiftUI must
        // not resize the window itself: built against the macOS 27 SDK it animates the window from inside the layout
        // pass, and expanding "请求详情" then recursed until the stack overflowed. Measure here and resize in
        // `contentSizeChanged` instead. The outer frame absorbs the moment when window and content differ.
        let hosting = NSHostingController(rootView: body(placement.arrowCenterX)
            .fixedSize()
            .onGeometryChange(for: CGSize.self) { $0.size } action: { [weak self] size in
                self?.contentSizeChanged(size, for: content)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top))
        hosting.sizingOptions = []
        let newPanel = ApprovalPopoverPanel(
            contentRect: .zero,
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        newPanel.contentViewController = hosting
        newPanel.isOpaque = false
        newPanel.backgroundColor = .clear
        newPanel.hasShadow = true
        newPanel.isFloatingPanel = true
        newPanel.level = .statusBar
        newPanel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        newPanel.hidesOnDeactivate = false
        newPanel.isReleasedWhenClosed = false
        newPanel.isMovableByWindowBackground = true
        newPanel.delegate = self

        // The flexible outer frame fills any height it is offered, so offer the minimum to get the content's own height.
        let initialSize = hosting.sizeThatFits(in: NSSize(width: 430, height: 1))
        if initialSize.width > 0, initialSize.height > 0 {
            newPanel.setContentSize(initialSize)
        }
        positionUnderMenuBar(newPanel)

        panel = newPanel
        current = content
        onCloseDeny = onClose

        // Subtle QuietLock-style drop-in from just beneath the menu bar.
        let targetFrame = newPanel.frame
        var startFrame = targetFrame
        startFrame.origin.y += 8
        newPanel.setFrame(startFrame, display: false)
        newPanel.alphaValue = 0
        if takesKeyboard {
            // Typing a password needs key focus; the panel stays non-activating, so the user's app keeps its place.
            newPanel.makeKeyAndOrderFront(nil)
        } else {
            newPanel.orderFrontRegardless()
        }

        NSAnimationContext.runAnimationGroup { ctx in
            ctx.duration = 0.16
            ctx.timingFunction = CAMediaTimingFunction(name: .easeOut)
            newPanel.animator().alphaValue = 1
            newPanel.animator().setFrame(targetFrame, display: true)
        }
    }

    func dismiss() {
        onCloseDeny = nil
        current = nil
        pinnedTopY = nil
        if let panel {
            panel.delegate = nil
            panel.orderOut(nil)
            panel.close()
        }
        panel = nil
    }

    /// Resizes the panel with its top edge pinned below the menu bar. Deferred because it is reported during layout,
    /// where changing the window's frame would re-enter layout.
    private func contentSizeChanged(_ size: CGSize, for content: Content) {
        DispatchQueue.main.async { [weak self] in
            guard let self, current == content, let panel, let topY = pinnedTopY,
                  size.height > 0, abs(panel.frame.height - size.height) > 0.5 else { return }
            let minY = (panel.screen?.visibleFrame ?? NSScreen.main?.visibleFrame)?.minY ?? 0
            var frame = panel.frame
            frame.size.height = size.height
            frame.origin.y = max(minY + 12, topY - size.height)
            panel.setFrame(frame, display: true)
        }
    }

    func windowWillClose(_: Notification) {
        let deny = onCloseDeny
        onCloseDeny = nil
        current = nil
        pinnedTopY = nil
        panel = nil
        deny?()
    }

    private func computePlacement(panelWidth: CGFloat) -> (originX: CGFloat, topY: CGFloat, arrowCenterX: CGFloat) {
        let statusBarWindow = NSApp.windows.first { win in
            let typeName = String(describing: type(of: win))
            return typeName.contains("StatusBar") && win.isVisible && win.frame.width > 0
        }
        let screen = statusBarWindow?.screen ?? NSScreen.main ?? NSScreen.screens.first
        guard let visible = screen?.visibleFrame else {
            return (0, 0, panelWidth / 2)
        }

        let margin: CGFloat = 12
        let topGap: CGFloat = 2
        let topY = visible.maxY - topGap

        let idealX: CGFloat = if let statusFrame = statusBarWindow?.frame {
            statusFrame.midX - panelWidth / 2
        } else {
            visible.maxX - panelWidth - margin
        }
        let clampedX = min(max(idealX, visible.minX + margin), visible.maxX - panelWidth - margin)
        let arrowX: CGFloat = if let statusFrame = statusBarWindow?.frame {
            statusFrame.midX - clampedX
        } else {
            panelWidth - 40
        }
        return (round(clampedX), round(topY), arrowX)
    }

    private func positionUnderMenuBar(_ panel: NSPanel) {
        let size = panel.frame.size
        let placement = computePlacement(panelWidth: size.width > 0 ? size.width : 430)
        guard placement.topY > 0 else { return }
        pinnedTopY = placement.topY
        panel.setFrameOrigin(NSPoint(x: placement.originX, y: round(placement.topY - size.height)))
    }
}

/// Borderless non-activating panel that still accepts button clicks and Escape-to-deny without stealing app focus.
private final class ApprovalPopoverPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

struct RootContainerView: View {
    @Bindable var appState: AppState

    var body: some View {
        ZStack {
            if appState.isUnlocked {
                MainWorkspaceView(appState: appState)
            } else {
                VaultGateView(appState: appState)
            }
        }
        .font(.ksBody)
        // Native switches and checkboxes would otherwise follow the user's system accent color.
        .tint(Color.ksAction)
    }
}

struct MenuBarContentView: View {
    @Bindable var appState: AppState
    var onOpenMainWindow: () -> Void
    var onExplicitQuit: () -> Void

    @Environment(\.dismiss) private var dismiss
    @State private var signingGrants: [ActiveSigningGrant] = []
    @State private var backgroundGitKeys: [BackgroundGitKey] = []
    @State private var pausedSources: [PausedUnlockSource] = []

    private func dismissMenuBarPopover() {
        dismiss()
        for window in NSApp.windows where window.isVisible {
            let className = NSStringFromClass(type(of: window))
            if className.contains("MenuBarExtra") {
                window.close()
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: appState.isUnlocked ? "lock.open" : "lock")
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(Color.ksAccent)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(appState.isUnlocked ? "保险库已解锁" : "保险库已锁定")
                        .font(.ksSectionTitle)
                        .foregroundStyle(Color.ksInk)
                    Label(appState.isAgentRunning ? "Agent 运行中" : "Agent 未启动",
                          systemImage: appState.isAgentRunning ? "checkmark.circle" : "exclamationmark.circle")
                        .font(.ksDetail)
                        .foregroundStyle(appState.isAgentRunning ? Color.ksSuccess : Color.ksDanger)
                }
                Spacer(minLength: 0)
            }

            if let request = appState.pendingApproval {
                Divider()
                VStack(alignment: .leading, spacing: 9) {
                    Label("待处理的请求（\(appState.queuedApprovalCount)）", systemImage: "hourglass")
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksWarning)
                    Text(verbatim: request.menuBarSummary)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksInk)
                        .lineLimit(2)
                    HStack(spacing: 8) {
                        Button("查看请求") {
                            dismissMenuBarPopover()
                            SigningApprovalPanelController.shared.sync(request: request, appState: appState) { decision, id in
                                appState.resolvePendingApproval(decision, requestID: id)
                            }
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        Button("拒绝", role: .destructive) {
                            appState.resolvePendingApproval(.deny, requestID: request.id)
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                    }
                }
            }

            if !backgroundGitKeys.isEmpty {
                Divider()
                backgroundGitNotice
            }

            if !appState.isUnlocked, !pausedSources.isEmpty {
                Divider()
                pausedSourceList
            }

            if appState.isUnlocked, !signingGrants.isEmpty {
                Divider()
                signingGrantList
            }

            if appState.isUnlocked {
                TimelineView(.periodic(from: .now, by: 60)) { context in
                    certificateReminders(at: context.date)
                }
            }

            if appState.isUnlocked, let backupReminder {
                Divider()
                Button {
                    appState.openSecurity(.backup)
                    dismissMenuBarPopover()
                    onOpenMainWindow()
                } label: {
                    Label(backupReminder, systemImage: "externaldrive.badge.exclamationmark")
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksWarning)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 5)
                        .padding(.horizontal, Self.rowHighlightOutset)
                }
                .buttonStyle(WorkspaceSelectionStyle(selected: false))
                .padding(.horizontal, -Self.rowHighlightOutset)
                .help("打开「安全中心 › 备份与恢复」")
            }

            if appState.isUnlocked {
                Divider()
                recentSigningList
            }

            menuBarFooter
        }
        .padding(.horizontal, 18)
        .padding(.top, 18)
        .padding(.bottom, 10)
        .frame(width: Self.menuBarPopoverWidth)
        .background(Color.ksSurface)
        // Grants live in the agent and expire on their own, so poll only while the popover is open; the task is
        // cancelled when it closes. Locking clears the agent's cache, and the list is hidden while locked.
        .task(id: appState.isUnlocked) {
            while !Task.isCancelled {
                await refreshAgentSession()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    private func refreshAgentSession() async {
        let coordinator = appState.agentServer.coordinator
        signingGrants = appState.isUnlocked ? await coordinator.activeSigningGrants() : []
        backgroundGitKeys = await coordinator.backgroundGitKeys()
        pausedSources = await coordinator.pausedUnlockSources()
    }

    /// Shown in both vault states: these keys keep signing after a lock, which nothing else on screen would reveal.
    private var backgroundGitNotice: some View {
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: "bolt.circle")
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(Color.ksWarning)
                .frame(width: 28, height: 28)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text("\(backgroundGitKeys.count) 把密钥自动放行 Git")
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksInk)
                Text(verbatim: "\(appState.isUnlocked ? "锁定后仍有效" : "锁定期间仍有效")：\(backgroundGitKeys.map(\.name).joined(separator: "、"))")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(2)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Button("全部关闭") {
                Task {
                    await appState.revokeBackgroundGit()
                    await refreshAgentSession()
                }
            }
            .buttonStyle(WorkspaceTextActionStyle(color: .ksDanger))
            .help("之后推送和拉取需重新确认，锁定期间不再使用任何密钥")
        }
    }

    private var pausedSourceList: some View {
        ForEach(pausedSources) { paused in
            HStack(spacing: 9) {
                Image(systemName: "bell.slash")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.ksMuted)
                    .frame(width: 28, height: 28)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: "已暂停询问「\(paused.source)」")
                        .font(.ksBody.weight(.semibold))
                        .foregroundStyle(Color.ksInk)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Text("期间它的请求会直接失败 · \(Text(timerInterval: Date.now ... max(Date.now, paused.resumesAt), countsDown: true).monospacedDigit())")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Button("恢复询问") {
                    Task {
                        await appState.agentServer.coordinator.resumeUnlockPrompts(for: paused.source)
                        await refreshAgentSession()
                    }
                }
                .buttonStyle(WorkspaceTextActionStyle(color: .ksAccent))
            }
        }
    }

    private var backupReminder: String? {
        let unbacked = appState.unbackedKeyIDsToRemind
        if !unbacked.isEmpty { return "\(unbacked.count) 把密钥尚未备份" }
        return appState.backupStalenessToRemind == nil ? nil : "备份已过期，建议重新导出"
    }

    private var menuBarFooter: some View {
        VStack(spacing: 0) {
            Rectangle().fill(Color.ksLine).frame(height: 1).accessibilityHidden(true)
            HStack(spacing: 8) {
                Menu("更多", systemImage: "ellipsis.circle") {
                    Button("退出 KeySentry") {
                        onExplicitQuit()
                    }
                }
                .labelStyle(.iconOnly)
                .menuStyle(.borderlessButton)
                .fixedSize()
                .accessibilityLabel("更多操作")
                Spacer(minLength: 0)

                if appState.isUnlocked {
                    Button("锁定", systemImage: "lock") {
                        Task { await appState.lockVault(reason: "已手动锁定保险库") }
                    }
                    .buttonStyle(WorkspaceTextActionStyle(color: .ksInk))
                } else if appState.isInitialized {
                    Button("解锁…", systemImage: "lock.open") {
                        dismissMenuBarPopover()
                        appState.showUnlockPrompt()
                    }
                    .buttonStyle(WorkspaceTextActionStyle(color: .ksInk))
                }

                Button("打开 KeySentry") {
                    dismissMenuBarPopover()
                    onOpenMainWindow()
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            }
            .buttonStyle(WorkspaceButtonStyle())
            .padding(.top, 7)
        }
    }

    private static let menuBarPopoverWidth: CGFloat = 400
    private static let recentSigningLimit = 5
    private static let rowHighlightOutset: CGFloat = 8

    /// The latest signing requests, so "who just used my key" is answered without opening the main window.
    private var recentSigningList: some View {
        let runs = SigningAuditRun.runs(from: appState.auditEntries, limit: Self.recentSigningLimit)
        return VStack(alignment: .leading, spacing: 3) {
            MenuBarSectionHeader(title: "最近签名", icon: "clock.arrow.circlepath") {
                if !runs.isEmpty {
                    Button("全部记录") { openSigningLog() }
                        .buttonStyle(WorkspaceTextActionStyle(color: .ksAccent))
                }
            }
            if runs.isEmpty {
                Text("还没有签名请求。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            } else {
                ForEach(runs) { run in
                    Button { openSigningLog(focusing: run.latest.id) } label: {
                        MenuBarSigningRow(entry: run.latest, repeatCount: run.entries.count, showsDivider: run.id != runs.last?.id)
                            .padding(.horizontal, Self.rowHighlightOutset)
                    }
                    .buttonStyle(WorkspaceSelectionStyle(selected: false))
                    // Bleed the hover highlight past the text column so content keeps its alignment with the
                    // section header while the highlight no longer hugs the icon and timestamp.
                    .padding(.horizontal, -Self.rowHighlightOutset)
                }
            }
        }
    }

    private func openSigningLog(focusing entryID: UUID? = nil) {
        appState.focusedSigningLogEntryID = entryID
        appState.selectedSection = .logs
        dismissMenuBarPopover()
        onOpenMainWindow()
    }

    private var signingGrantList: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 7) {
                Image(systemName: "timer")
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.ksWarning)
                    .frame(width: 22)
                    .accessibilityHidden(true)
                Text("\(signingGrants.count.formatted()) 个授权")
                    .font(.ksDetail.weight(.semibold))
                    .foregroundStyle(Color.ksMuted)
                Spacer(minLength: 0)
                if signingGrants.count > 1 {
                    Button("全部撤销") { revokeSigningGrants(nil) }
                        .buttonStyle(WorkspaceTextActionStyle(color: .ksDanger))
                }
            }
            .frame(minHeight: 28)
            ForEach(signingGrants) { grant in
                MenuBarSigningGrantRow(grant: grant, showsDivider: grant.id != signingGrants.last?.id) {
                    revokeSigningGrants([grant.id])
                }
            }
        }
    }

    private func revokeSigningGrants(_ ids: Set<UUID>?) {
        Task {
            await appState.agentServer.coordinator.revokeSigningGrants(ids)
            signingGrants = await appState.agentServer.coordinator.activeSigningGrants()
        }
    }

    @ViewBuilder
    private func certificateReminders(at date: Date) -> some View {
        let reminders = appState.payload.keys.compactMap { key -> (key: ManagedSSHKey, certificate: CertificateInfo)? in
            guard let certificate = key.certificate else { return nil }
            let validity = certificate.validity(at: date)
            guard validity == .expiring || validity == .expired else { return nil }
            return (key, certificate)
        }.sorted { $0.certificate.validBefore < $1.certificate.validBefore }
        if !reminders.isEmpty {
            Divider()
            DisclosureGroup {
                ScrollView {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(reminders, id: \.key.id) { reminder in
                            let hosts = appState.payload.hosts.filter { $0.keyID == reminder.key.id }.map(\.alias)
                            let routes = appState.payload.gitRoutes.filter { $0.keyID == reminder.key.id }.map(\.displayPattern)
                            Button {
                                appState.selectedKeyID = reminder.key.id
                                appState.selectedSection = .keys
                                dismissMenuBarPopover()
                                onOpenMainWindow()
                            } label: {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(verbatim: reminder.key.name).font(.ksLabel)
                                    Text("\(reminder.certificate.validity(at: date).rawValue) · \(WorkspaceFormat.dateTime(reminder.certificate.validBefore))")
                                    if !(hosts + routes).isEmpty {
                                        Text(verbatim: (hosts + routes).joined(separator: "、")).lineLimit(2)
                                    }
                                }
                                .font(.ksDetail)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.vertical, 5)
                                // Inset rather than bleed: the ScrollView clips anything drawn past its edges.
                                .padding(.horizontal, Self.rowHighlightOutset)
                            }
                            .buttonStyle(WorkspaceSelectionStyle(selected: false))
                        }
                    }
                }
                .frame(maxHeight: 150)
            } label: {
                Label("证书到期提醒（\(reminders.count)）", systemImage: "clock.badge.exclamationmark")
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksWarning)
            }
        }
    }
}

/// Two-line signing entry sized for the menu bar popover. The source application stays prominent on the second
/// line, while the timestamp occupies a fixed trailing column so rows scan consistently.
private struct MenuBarSigningRow: View {
    let entry: SigningAuditEntry
    let repeatCount: Int
    let showsDivider: Bool

    var body: some View {
        let detail = entry.parsedDetail
        let flagged = !entry.decision.wasAllowed || detail.isForwarded
        let tint = flagged ? Color.ksDanger : Self.tint(for: detail.actionKind)
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: detail.isForwarded ? "exclamationmark.shield" : detail.actionKind.icon)
                .font(.system(size: 15, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: 28, height: 28)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                HStack(alignment: .firstTextBaseline, spacing: 6) {
                    Text(detail.actionKind.shortTitle)
                        .font(.ksBody.weight(.semibold))
                        .foregroundStyle(Color.ksInk)
                        .fixedSize()
                    if let target = detail.primaryTarget {
                        Text(verbatim: target)
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksInk.opacity(0.78))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    if repeatCount > 1 {
                        Text("\(repeatCount) 次").font(.ksDetail.monospacedDigit()).foregroundStyle(Color.ksMuted).fixedSize()
                    }
                    Spacer(minLength: 4)
                    Text(timestamp)
                        .font(.ksDetail.monospacedDigit())
                        .foregroundStyle(Color.ksMuted)
                        .fixedSize()
                        .frame(width: 52, alignment: .trailing)
                }
                HStack(spacing: 5) {
                    SigningSourceIcon(name: detail.sourceDisplayName, size: 15)
                    Text(verbatim: detail.sourceDisplayName)
                        .font(.ksDetail.weight(.semibold))
                        .foregroundStyle(Color.ksInk)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Text("·").foregroundStyle(Color.ksMuted.opacity(0.55))
                    Image(systemName: "key.fill")
                        .font(.system(size: 9))
                        .foregroundStyle(Color.ksMuted.opacity(0.8))
                        .accessibilityHidden(true)
                    Text(verbatim: entry.keyName)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                    if detail.isForwarded {
                        flag("转发")
                    }
                    if !entry.decision.wasAllowed || entry.decision == .approvedAuto {
                        flag(entry.decision.shortLabel, color: entry.decision.statusColor)
                    }
                }
                .foregroundStyle(Color.ksMuted)
                .lineLimit(1)
            }
        }
        .padding(.vertical, 9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(alignment: .bottom) {
            if showsDivider {
                Rectangle().fill(Color.ksLine.opacity(0.6)).frame(height: 1)
            }
        }
        .contentShape(Rectangle())
        .help(detail.processChain.joined(separator: " ← "))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(detail.actionKind.shortTitle) \(detail.primaryTarget ?? "")，来源 \(detail.sourceDisplayName)，密钥 \(entry.keyName)，\(entry.decision.shortLabel)，\(repeatCount > 1 ? "\(repeatCount) 次，" : "")\(timestamp)")
    }

    /// Clock time alone is ambiguous across days; older entries say how long ago instead.
    private var timestamp: String {
        Calendar.current.isDateInToday(entry.timestamp)
            ? WorkspaceFormat.time(entry.timestamp) : WorkspaceFormat.relative(entry.timestamp)
    }

    private func flag(_ title: String, color: Color = .ksDanger) -> some View {
        Text(title)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 1.5)
            .background(color.opacity(0.13), in: Capsule())
            .fixedSize()
    }

    /// Color by what the key was used for: code going out, code coming in, server access, signatures.
    private static func tint(for kind: SigningAuditActionKind) -> Color {
        switch kind {
        case .gitPush, .gitSignature, .fileSignature, .otherSignature: .ksAccent
        case .gitFetch, .gitTest, .git, .ageDecrypt: .ksInfo
        case .login, .remoteCommand, .transfer: .ksSuccess
        case .forwarded: .ksDanger
        case .unknown: .ksMuted
        }
    }
}

private struct MenuBarSectionHeader<Action: View>: View {
    let title: String
    let icon: String
    @ViewBuilder let action: () -> Action

    var body: some View {
        HStack(spacing: 8) {
            HStack(spacing: 7) {
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.ksAccent)
                    .frame(width: 24, height: 24)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksMuted)
            }
            Spacer(minLength: 0)
            action()
        }
        .frame(minHeight: 28)
    }
}

private struct MenuBarSigningGrantRow: View {
    let grant: ActiveSigningGrant
    let showsDivider: Bool
    let revoke: () -> Void

    var body: some View {
        HStack(spacing: 9) {
            Image(systemName: "timer")
                .font(.system(size: 13, weight: .semibold))
                .foregroundStyle(Color.ksWarning)
                .frame(width: 28, height: 28)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: grant.keyName)
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksInk)
                    .lineLimit(1)
                HStack(spacing: 5) {
                    Text(verbatim: "\(grant.processName) → \(grant.target)")
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
            }
            .layoutPriority(1)

            Spacer(minLength: 2)

            HStack(spacing: 8) {
                Text(timerInterval: Date.now ... max(Date.now, grant.expiresAt), countsDown: true)
                    .font(.ksDetail.monospacedDigit())
                    .foregroundStyle(Color.ksMuted)
                    .fixedSize()
                    .frame(width: 52, alignment: .trailing)
                Rectangle()
                    .fill(Color.ksLine)
                    .frame(width: 1, height: 16)
                    .accessibilityHidden(true)
                Button("撤销", action: revoke)
                    .buttonStyle(WorkspaceTextActionStyle(color: .ksDanger))
                    .help("撤销后，下次请求会重新询问")
                    .accessibilityLabel("撤销临时放行")
            }
            // The text column has layout priority, so a long target would otherwise squeeze the button to "…".
            .fixedSize()
        }
        .padding(.vertical, 9)
        .overlay(alignment: .bottom) {
            if showsDivider {
                Rectangle().fill(Color.ksLine.opacity(0.6)).frame(height: 1)
            }
        }
    }
}
