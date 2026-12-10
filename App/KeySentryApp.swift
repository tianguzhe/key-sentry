import AppKit
import KeySentryAgent
import KeySentryCore
import SwiftUI

@main
struct KeySentryApp: App {
    @State private var appState: AppState

    init() {
        let state = AppState()
        state.onPendingApprovalChanged = { req in
            SigningApprovalPanelController.shared.sync(request: req) { outcome, id in
                state.resolvePendingApproval(outcome, requestID: id)
            }
        }
        _appState = State(initialValue: state)
    }

    var body: some Scene {
        WindowGroup("KeySentry · SSH 密钥安全托管", id: "main") {
            RootContainerView(appState: appState)
                .frame(minWidth: 980, minHeight: 640)
        }
        .defaultSize(width: 1100, height: 720)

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
            return "shield.lefthalf.filled.trianglebadge.exclamationmark"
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

    func sync(request: SigningApprovalRequest?, resolve: @escaping @MainActor (SigningApprovalOutcome, UUID) -> Void) {
        guard let request else {
            dismiss()
            return
        }
        if currentRequestID == request.id, let panel {
            panel.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        dismiss()

        let hosting = NSHostingController(
            rootView: SigningApprovalModal(request: request) { outcome in
                resolve(outcome, request.id)
            }
        )
        // Size the panel from the SwiftUI content: the forwarded-agent warning and host-key rows make its height vary.
        hosting.sizingOptions = [.preferredContentSize]
        let newPanel = NSPanel(contentViewController: hosting)
        newPanel.title = "KeySentry · SSH 签名授权"
        newPanel.styleMask = [.titled, .closable, .utilityWindow]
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

        NSApp.activate(ignoringOtherApps: true)
        newPanel.makeKeyAndOrderFront(nil)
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
        .onChange(of: appState.pendingApproval?.id) { _, _ in
            SigningApprovalPanelController.shared.sync(request: appState.pendingApproval) { outcome, id in
                appState.resolvePendingApproval(outcome, requestID: id)
            }
        }
        .onAppear {
            SigningApprovalPanelController.shared.sync(request: appState.pendingApproval) { outcome, id in
                appState.resolvePendingApproval(outcome, requestID: id)
            }
        }
    }
}

struct MenuBarContentView: View {
    @Bindable var appState: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: appState.isUnlocked ? "checkmark.shield.fill" : "lock.shield")
                    .foregroundStyle(appState.isUnlocked ? Color.ksAccent : .secondary)
                    .font(.title3)
                VStack(alignment: .leading, spacing: 2) {
                    Text("KeySentry")
                        .font(.headline)
                    Text(appState.isUnlocked ? "已解锁 · 托管 \(appState.payload.keys.count) 把密钥" : "保险库已锁定（已从内存释放私钥）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            Divider()

            HStack {
                Label(appState.isAgentRunning ? "SSH Agent 运行中" : "SSH Agent 未启动",
                      systemImage: appState.isAgentRunning ? "circle.fill" : "circle")
                    .font(.caption)
                    .foregroundStyle(appState.isAgentRunning ? Color.ksAccent : .red)
                Spacer()
                Text(appState.scanReport.isZeroPlaintextAchieved ? "磁盘 0 明文" : "残余 \(appState.scanReport.localPrivateKeys.count) 明文")
                    .font(.caption2.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(appState.scanReport.isZeroPlaintextAchieved ? Color.ksAccent.opacity(0.15) : Color.red.opacity(0.15))
                    .foregroundStyle(appState.scanReport.isZeroPlaintextAchieved ? Color.ksAccent : .red)
                    .clipShape(Capsule())
            }

            if let req = appState.pendingApproval {
                VStack(alignment: .leading, spacing: 6) {
                    Text(appState.queuedApprovalCount > 1 ? "⚠️ 待审批签名请求（共 \(appState.queuedApprovalCount) 个）" : "⚠️ 待审批签名请求")
                        .font(.caption.bold())
                        .foregroundStyle(.orange)
                    Text("\(req.caller.chainDescription) → \(req.keyName)")
                        .font(.caption2)
                        .lineLimit(2)
                    HStack {
                        Button("批准一次") { appState.resolvePendingApproval(.approveOnce, requestID: req.id) }
                            .buttonStyle(.borderedProminent)
                            .tint(Color.ksAccent)
                        Button("拒绝", role: .destructive) { appState.resolvePendingApproval(.deny, requestID: req.id) }
                            .buttonStyle(.bordered)
                    }
                    .controlSize(.small)
                }
                .padding(8)
                .background(Color.orange.opacity(0.12))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if appState.isUnlocked && !appState.payload.keys.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("快速复制公钥")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                    ForEach(appState.payload.keys.prefix(4)) { key in
                        Button {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(key.publicKeyLine, forType: .string)
                        } label: {
                            HStack {
                                Image(systemName: "key.fill")
                                    .font(.caption2)
                                Text(key.name)
                                    .lineLimit(1)
                                Spacer()
                                Text(key.algorithm.displayName)
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .buttonStyle(.plain)
                        .padding(.vertical, 3)
                    }
                }
            }

            Divider()

            HStack {
                Button("打开主窗口") {
                    openWindow(id: "main")
                    NSApp.activate(ignoringOtherApps: true)
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)

                Spacer()

                if appState.isUnlocked {
                    Button("立即锁定") {
                        Task { await appState.lockVault(reason: "已手动锁定") }
                    }
                    .buttonStyle(.bordered)
                }

                Button("退出") {
                    appState.agentServer.stop()
                    NSApp.terminate(nil)
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .font(.caption)
            }
        }
        .padding(14)
        .frame(width: 300)
    }
}

extension Color {
    static let ksAccent = Color(red: 0.09, green: 0.48, blue: 0.36)
}
