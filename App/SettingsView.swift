import AppKit
import KeySentryCore
import SwiftUI

/// The standard Settings window (⌘,), also opened from the Agent status in the navigation bar.
struct SettingsView: View {
    @Bindable var appState: AppState
    @State private var confirmGlobalAgent = false
    @State private var showDiagnostics = false
    @State private var showEnableTouchID = false
    @State private var showChangePassword = false

    var body: some View {
        Form {
            // Results of these actions would otherwise only show in the main window, which may be closed.
            if let error = appState.errorBanner {
                BannerBar(text: error) { appState.errorBanner = nil }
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
        .frame(width: 540)
        .frame(minHeight: 440, idealHeight: 540)
        .statusToast(appState)
        .sheet(isPresented: $showDiagnostics) { AgentDiagnosticsView(appState: appState) }
        .sheet(isPresented: $showEnableTouchID) { EnableTouchIDSheet(appState: appState) }
        .sheet(isPresented: $showChangePassword) { ChangeMasterPasswordSheet(appState: appState) }
        .alert("设为所有 SSH 连接的默认 Agent？", isPresented: $confirmGlobalAgent) {
            Button("取消", role: .cancel) {}
            Button("确认开启", role: .destructive) { Task { await appState.setGlobalAgent(true) } }
        } message: {
            Text(globalAgentWarning)
        }
        .onAppear { appState.refreshManagedSSHConfigStatus() }
    }

    private var connectionSection: some View {
        let mode = SSHConnectionMode.current(isSSHConnected: appState.isTakeoverEnabled, isGlobalAgentEnabled: appState.isGlobalAgentEnabled)
        return Section("SSH 连接") {
            LabeledContent {
                HStack(spacing: 8) {
                    if appState.isAgentRunning {
                        Label("运行中", systemImage: "circle.fill")
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksSuccess)
                    } else {
                        Button("重启 Agent") { Task { await appState.restartAgent() } }
                            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    }
                    Button("自检…") {
                        appState.refreshManagedSSHConfigStatus()
                        showDiagnostics = true
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                }
            } label: {
                caption("SSH Agent", appState.isAgentRunning ? "监听本机 socket，按需校验连接路径。" : "未启动，ssh 无法使用保险库中的密钥。")
            }

            LabeledContent {
                HStack(spacing: 0) {
                    ZStack {
                        if appState.isTakeoverEnabled {
                            Label("已接入", systemImage: "checkmark.circle.fill")
                                .font(.ksDetail)
                                .foregroundStyle(Color.ksSuccess)
                        }
                        ConnectSSHButton(appState: appState, kind: .primary, isNeeded: !appState.isTakeoverEnabled)
                    }
                    ConnectSSHButton(appState: appState, title: "停用…", disconnect: true, isNeeded: appState.hasManagedSSHConfig)
                        .padding(.leading, appState.hasManagedSSHConfig ? 8 : 0)
                }
            } label: {
                caption("SSH 接入", connectionDetail)
            }

            if appState.isTakeoverEnabled || appState.isGlobalAgentEnabled {
                Picker(selection: Binding(
                    get: { appState.isGlobalAgentEnabled },
                    set: { enabled in
                        guard enabled != appState.isGlobalAgentEnabled else { return }
                        if enabled {
                            appState.refreshAgentConflicts()
                            confirmGlobalAgent = true
                        } else {
                            Task { await appState.setGlobalAgent(false) }
                        }
                    }
                )) {
                    Text(SSHConnectionMode.managedOnly.title).tag(false)
                    Text(SSHConnectionMode.allConnections.title).tag(true)
                } label: {
                    // The saved choice outlives a manually removed Include, so it can be on while nothing is connected.
                    caption("接入范围", appState.isTakeoverEnabled ? mode.detail : "将在重新接入 SSH 后生效。")
                }
                .disabled(!appState.hasManagedSSHConfig)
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

            LabeledContent {
                Button("修改主密码…") { showChangePassword = true }
                    .buttonStyle(WorkspaceButtonStyle())
                    .disabled(!appState.isUnlocked || appState.isBusy)
            } label: {
                caption("保险库主密码", "更新主密码会使用新密码重新加密整个保险库。")
            }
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
        开启后，所有未指定其他 Agent 的 SSH 连接都会使用 KeySentry。保险库锁定或 KeySentry 停止运行时，依赖保险库密钥的连接可能失败。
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

struct ChangeMasterPasswordSheet: View {
    @Bindable var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var currentPassword = ""
    @State private var newPassword = ""
    @State private var confirmPassword = ""
    @State private var localError: String?
    @State private var saving = false

    private var canSubmit: Bool {
        !saving && !currentPassword.isEmpty && newPassword.count >= 8 && newPassword == confirmPassword
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "修改保险库主密码", icon: "lock.rotation",
                                 detail: "修改后会用新密码重新加密整个保险库。如果已开启 Touch ID 解锁，需要重新开启。")

            WorkspaceFieldGroup(title: "当前主密码") {
                SecureField("输入当前主密码", text: $currentPassword).workspaceTextInput()
                    .accessibilityLabel("当前主密码")
            }
            WorkspaceFieldGroup(title: "新主密码") {
                SecureField("至少 8 位", text: $newPassword).workspaceTextInput()
                    .accessibilityLabel("新主密码")
            }
            PasswordStrengthLabel(password: newPassword)
            WorkspaceFieldGroup(title: "确认新主密码") {
                SecureField("再次输入新主密码", text: $confirmPassword).workspaceTextInput()
                    .accessibilityLabel("确认新主密码")
            }
            if !confirmPassword.isEmpty, newPassword != confirmPassword {
                WorkspaceErrorLabel(message: "两次输入的密码不一致")
            }
            if let localError {
                WorkspaceErrorLabel(message: localError)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("更新主密码", action: submit)
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSubmit)
            }
        }
        .disabled(saving)
        .interactiveDismissDisabled(saving)
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
        .onChange(of: appState.isUnlocked) { _, unlocked in if !unlocked { dismiss() } }
    }

    private func submit() {
        guard canSubmit else { return }
        let current = currentPassword
        let next = newPassword
        currentPassword = ""
        newPassword = ""
        confirmPassword = ""
        localError = nil
        saving = true
        Task {
            let ok = await appState.changeMasterPassword(currentPassword: current, newPassword: next)
            saving = false
            if ok {
                dismiss()
            } else {
                localError = appState.errorBanner ?? "修改主密码失败"
            }
        }
    }
}
