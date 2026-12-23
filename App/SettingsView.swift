import AppKit
import KeySentryCore
import SwiftUI

/// The standard Settings window (⌘,), also opened from the Agent status in the navigation bar.
struct SettingsView: View {
    @Bindable var appState: AppState
    @State private var confirmGlobalAgent = false
    @State private var showDiagnostics = false
    @State private var showEnableTouchID = false

    var body: some View {
        Form {
            // Results of these actions would otherwise only show in the main window, which may be closed.
            if let error = appState.errorBanner {
                BannerBar(text: error, isError: true) { appState.errorBanner = nil }
            } else if let status = appState.statusBanner {
                BannerBar(text: status, isError: false, revealFile: appState.statusBannerFileURL) { appState.statusBanner = nil }
            }
            if !appState.isUnlocked {
                Label("保险库已锁定。部分设置需解锁后才能修改。", systemImage: "lock").foregroundStyle(Color.ksMuted)
            }
            connectionSection
            securitySection
            Section("通用") {
                Toggle(appState.launchAtLoginStatus == .requiresApproval ? "登录时启动（待系统批准）" : "登录时启动", isOn: Binding(
                    get: { appState.launchAtLoginStatus == .enabled || appState.launchAtLoginStatus == .requiresApproval },
                    set: { appState.setLaunchAtLogin($0) }
                ))
            }
        }
        .formStyle(.grouped)
        .toggleStyle(.switch)
        .font(.ksBody)
        .tint(Color.ksAction)
        .frame(width: 520)
        .frame(minHeight: 420, idealHeight: 540)
        .sheet(isPresented: $showDiagnostics) { AgentDiagnosticsView(appState: appState) }
        .sheet(isPresented: $showEnableTouchID) { EnableTouchIDSheet(appState: appState) }
        .alert("启用全局接管？", isPresented: $confirmGlobalAgent) {
            Button("取消", role: .cancel) {}
            Button("启用全局接管", role: .destructive) { Task { await appState.setGlobalAgent(true) } }
        } message: {
            Text(globalAgentWarning)
        }
        .onAppear { appState.refreshManagedSSHConfigStatus() }
    }

    private var connectionSection: some View {
        Section("SSH 连接") {
            LabeledContent {
                if appState.isAgentRunning {
                    Text("运行中").foregroundStyle(Color.ksSuccess)
                } else {
                    Button("重启 Agent") { Task { await appState.restartAgent() } }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                }
            } label: {
                caption("SSH Agent", appState.isAgentRunning ? nil : "未启动，ssh 无法使用保险库中的密钥。")
            }

            LabeledContent {
                HStack(spacing: 8) {
                    if !appState.isTakeoverEnabled {
                        ConnectSSHButton(appState: appState, kind: .primary)
                    }
                    if appState.hasManagedSSHConfig {
                        ConnectSSHButton(appState: appState, title: "停用…", disconnect: true)
                    }
                }
            } label: {
                caption("SSH 接入", connectionDetail)
            }

            Toggle(isOn: Binding(
                get: { appState.isGlobalAgentEnabled },
                set: { enabled in
                    if enabled {
                        appState.refreshAgentConflicts()
                        confirmGlobalAgent = true
                    } else {
                        Task { await appState.setGlobalAgent(false) }
                    }
                }
            )) {
                caption("将 KeySentry 用作默认 Agent", "为没有指定 Agent 的 SSH 连接提供 KeySentry。")
            }
            .disabled(!appState.hasManagedSSHConfig)

            LabeledContent {
                Button("开始自检…") {
                    appState.refreshManagedSSHConfigStatus()
                    showDiagnostics = true
                }
                .buttonStyle(WorkspaceButtonStyle())
            } label: {
                caption("SSH Agent 自检", "检查连接路径，并按需验证主机。")
            }
        }
    }

    private var connectionDetail: String {
        if appState.isTakeoverEnabled { return "已接入，ssh 和 git 会使用 KeySentry。" }
        return appState.hasManagedSSHConfig ? "托管配置已生成，但 ~/.ssh/config 尚未载入。" : "尚未接入，ssh 和 git 不会使用保险库中的密钥。"
    }

    private var securitySection: some View {
        Section("安全") {
            Picker("空闲自动锁定", selection: Binding(
                get: { appState.idleLockMinutes },
                set: { appState.setIdleLockMinutes($0) }
            )) {
                ForEach(AppState.idleLockChoices, id: \.self) { minutes in
                    Text(minutes == 0 ? "关闭" : "\(minutes) 分钟").tag(minutes)
                }
            }

            let availability = BiometricAvailability.current
            Toggle(isOn: Binding(
                get: { appState.isTouchIDUnlockEnabled },
                set: { enabled in
                    if enabled { showEnableTouchID = true } else { Task { await appState.disableTouchIDUnlock() } }
                }
            )) {
                if case let .unavailable(reason) = availability, !appState.isTouchIDUnlockEnabled {
                    caption("使用 Touch ID 解锁", reason)
                } else {
                    caption("使用 Touch ID 解锁", "每次启动 KeySentry 后，首次解锁仍需输入主密码。")
                }
            }
            // Turning it off must stay possible even when the sensor is unavailable or the vault is locked.
            .disabled(!appState.isTouchIDUnlockEnabled && (availability != .available || !appState.isUnlocked))
        }
    }

    private func caption(_ title: String, _ detail: String?) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title)
            if let detail {
                Text(detail).font(.ksDetail).foregroundStyle(Color.ksMuted).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var globalAgentWarning: String {
        var message = """
        托管配置已载入时，未指定 Agent 的 SSH 连接将使用 KeySentry。保险库锁定或 KeySentry 停止运行时，依赖保险库密钥的连接可能失败。
        """
        if !appState.agentConflicts.isEmpty {
            message += "\n\n检测到其他 Agent 配置\n"
            message += appState.agentConflicts.map { "• \($0.location) · \($0.detail)" }.joined(separator: "\n")
        }
        if appState.launchAtLoginStatus != .enabled {
            message += "\n\n建议同时开启「登录时启动」。"
        }
        return message
    }
}
