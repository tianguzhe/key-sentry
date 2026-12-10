import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import SwiftUI

@MainActor
final class KeySentryAppDelegate: NSObject, NSApplicationDelegate {
    var onWillTerminate: (@MainActor () -> Void)?

    func applicationWillTerminate(_ notification: Notification) {
        onWillTerminate?()
    }
}

@main
struct KeySentryApp: App {
    @NSApplicationDelegateAdaptor(KeySentryAppDelegate.self) private var appDelegate
    @State private var appState: AppState

    init() {
        let state = AppState()
        state.onPendingApprovalChanged = { req in
            SigningApprovalPanelController.shared.sync(request: req, configuredHost: req.flatMap { state.configuredHost(for: $0) }) { outcome, id in
                state.resolvePendingApproval(outcome, requestID: id)
            }
        }
        _appState = State(initialValue: state)
    }

    var body: some Scene {
        WindowGroup("KeySentry", id: "main") {
            RootContainerView(appState: appState)
                .frame(minWidth: 980, minHeight: 640)
                .onAppear {
                    appDelegate.onWillTerminate = { [appState] in
                        appState.shutdown()
                    }
                }
        }
        .defaultSize(width: 1200, height: 760)
        .windowResizability(.contentMinSize)

        MenuBarExtra {
            MenuBarContentView(appState: appState)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: menuBarIconName)
                if appState.pendingApproval != nil {
                    Text("审批")
                }
            }
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarIconName: String {
        if appState.pendingApproval != nil {
            return "exclamationmark.shield.fill"
        }
        if !appState.isUnlocked {
            return "lock.shield"
        }
        if appState.scanReport.criticalCount > 0 {
            return "exclamationmark.shield"
        }
        return "checkmark.shield.fill"
    }
}

@MainActor
final class SigningApprovalPanelController: NSObject, NSWindowDelegate {
    static let shared = SigningApprovalPanelController()

    private var panel: NSPanel?
    private var currentRequestID: UUID?
    private var onCloseDeny: (() -> Void)?

    func sync(
        request: SigningApprovalRequest?,
        configuredHost: ParsedSSHHostEntry? = nil,
        resolve: @escaping @MainActor (SigningApprovalOutcome, UUID) -> Void
    ) {
        guard let request else {
            dismiss()
            return
        }
        if currentRequestID == request.id, let panel {
            panel.orderFrontRegardless()
            return
        }
        dismiss()

        let hosting = NSHostingController(
            rootView: SigningApprovalModal(request: request, configuredHost: configuredHost) { outcome in
                resolve(outcome, request.id)
            }
        )
        // Size the panel from the SwiftUI content: the forwarded-agent warning and host-key rows make its height vary.
        hosting.sizingOptions = [.preferredContentSize]
        let newPanel = NSPanel(
            contentRect: .zero,
            styleMask: [.titled, .closable, .utilityWindow, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        newPanel.contentViewController = hosting
        newPanel.title = "KeySentry · SSH 授权"
        newPanel.isFloatingPanel = true
        newPanel.level = .floating
        newPanel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        newPanel.hidesOnDeactivate = false
        newPanel.isReleasedWhenClosed = false
        newPanel.delegate = self
        newPanel.center()

        self.panel = newPanel
        self.currentRequestID = request.id
        self.onCloseDeny = { resolve(.deny, request.id) }

        newPanel.orderFrontRegardless()
    }

    func dismiss() {
        onCloseDeny = nil
        currentRequestID = nil
        if let panel {
            panel.delegate = nil
            panel.orderOut(nil)
            panel.close()
        }
        panel = nil
    }

    func windowWillClose(_ notification: Notification) {
        let deny = onCloseDeny
        onCloseDeny = nil
        currentRequestID = nil
        panel = nil
        deny?()
    }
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
    }
}

struct MenuBarContentView: View {
    @Bindable var appState: AppState
    @Environment(\.openWindow) private var openWindow

    @State private var copiedKeyID: UUID?

    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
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
                    Text(verbatim: request.keyName)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksInk)
                        .lineLimit(2)
                    HStack(spacing: 8) {
                        Button("查看请求") {
                            SigningApprovalPanelController.shared.sync(request: request, configuredHost: appState.configuredHost(for: request)) { outcome, id in
                                appState.resolvePendingApproval(outcome, requestID: id)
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

            if appState.isUnlocked && !appState.payload.keys.isEmpty {
                Divider()
                VStack(alignment: .leading, spacing: 3) {
                    Text("复制公钥")
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksMuted)
                        .padding(.bottom, 3)
                    ForEach(appState.payload.keys.prefix(4)) { key in
                        Button {
                            NSPasteboard.general.clearContents()
                            if NSPasteboard.general.setString(key.publicKeyLine, forType: .string) {
                                copiedKeyID = key.id
                            }
                        } label: {
                            HStack(spacing: 8) {
                                Text(verbatim: key.name)
                                    .font(.ksDetail)
                                    .lineLimit(1)
                                    .foregroundStyle(Color.ksInk)
                                Spacer(minLength: 0)
                                Image(systemName: copiedKeyID == key.id ? "checkmark" : "document.on.document")
                                    .foregroundStyle(copiedKeyID == key.id ? Color.ksSuccess : Color.ksAccent)
                            }
                            .padding(.horizontal, 7)
                            .frame(height: 33)
                        }
                        .buttonStyle(WorkspaceSelectionStyle(selected: false))
                        .accessibilityLabel(copiedKeyID == key.id ? "已复制 \(key.name) 的公钥" : "复制 \(key.name) 的公钥")
                    }
                }
            }

            WorkspaceSheetFooter {
                Menu("更多", systemImage: "ellipsis.circle") {
                    Button("退出 KeySentry") {
                        appState.shutdown()
                        NSApp.terminate(nil)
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
                    .buttonStyle(WorkspaceButtonStyle())
                }

                Button("打开 KeySentry") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            }
        }
        .padding(18)
        .frame(width: 332)
        .background(Color.ksSurface)
        .onAppear { copiedKeyID = nil }
    }
}
