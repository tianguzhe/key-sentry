import AppKit
import KeySentryCore
import SwiftUI
import UniformTypeIdentifiers

struct VaultGateView: View {
    @Bindable var appState: AppState
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var restoreFile: BackupFile?
    @FocusState private var passwordFocused: Bool

    var body: some View {
        HStack(spacing: 0) {
            brandPanel
            formColumn
        }
        // Same full-bleed layout as the workspace: the brand panel runs under the hidden title bar.
        .ignoresSafeArea(edges: .top)
        .onAppear { passwordFocused = true }
        .onChange(of: appState.pendingBackupFile, initial: true) { _, url in
            // Once a vault exists the file is merged after unlock (see `openBackupFile`), not restored here.
            guard let url, !appState.isInitialized else { return }
            appState.pendingBackupFile = nil
            restoreFile = BackupFile(url: url)
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard !appState.isBusy, let url = urls.first(where: \.isKeySentryBackup) else { return false }
            appState.openBackupFile(url)
            return true
        }
        .sheet(item: $restoreFile) { file in
            BackupPasswordSheet(file: file.url, restoring: true) { password, master in
                try await appState.restoreVault(from: file.url, exportPassword: password, newMasterPassword: master)
            }
        }
    }

    /// Dark graphite panel with the brand key, whose bitting is derived from a fixed seed so it never changes.
    private var brandPanel: some View {
        VStack(alignment: .leading, spacing: 22) {
            Spacer()
            KeyBitting(fingerprint: "SHA256:S2V5U2VudHJ5IGd1YXJkcyB5b3VyIFNTSCBrZXlz", color: .ksBrass)
                .frame(width: 236, height: 84)
            VStack(alignment: .leading, spacing: 10) {
                Text("KeySentry")
                    .font(.system(size: 36, weight: .semibold))
                    .foregroundStyle(Color.ksInk)
                    .accessibilityAddTraits(.isHeader)
                Text("SSH 私钥加密锁在这台 Mac 上。\n每一次签名，都要经过你的同意。")
                    .font(.system(size: 15))
                    .lineSpacing(5)
                    .foregroundStyle(Color.ksMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            Spacer()
        }
        .padding(.horizontal, 56)
        .frame(width: 440)
        .frame(maxHeight: .infinity, alignment: .leading)
        .background(Color.ksCabinet)
        // In dark mode the form beside it is nearly the same shade.
        .overlay(alignment: .trailing) {
            Rectangle().fill(Color.ksLine).frame(width: 1).allowsHitTesting(false)
        }
        .environment(\.colorScheme, .dark)
    }

    private var formColumn: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 15) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(appState.isInitialized ? "解锁保险库" : "创建保险库")
                                .font(.ksTitle)
                                .foregroundStyle(Color.ksInk)
                                .accessibilityAddTraits(.isHeader)
                            Text(appState.isInitialized ? "输入主密码，访问此 Mac 上的 SSH 密钥。" : "设置主密码，加密保存此 Mac 上的 SSH 密钥。")
                                .font(.ksBody)
                                .foregroundStyle(Color.ksMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        WorkspaceFieldGroup(title: "主密码") {
                            SecureField(appState.isInitialized ? "输入主密码" : "至少 8 位", text: $password)
                                .workspaceTextInput()
                                .focused($passwordFocused)
                                .accessibilityLabel("主密码")
                        }

                        if !appState.isInitialized {
                            PasswordStrengthLabel(password: password)
                            WorkspaceFieldGroup(title: "确认主密码") {
                                SecureField("再次输入主密码", text: $confirmPassword)
                                    .workspaceTextInput()
                                    .accessibilityLabel("确认主密码")
                            }

                            if !confirmPassword.isEmpty, password != confirmPassword {
                                WorkspaceErrorLabel(message: "两次输入的密码不一致")
                            }

                            // Private keys live only in the vault, so a forgotten master password loses every key.
                            Label("主密码无法找回或重置。忘记后，保险库中的密钥将无法恢复。创建后请在「安全中心 › 备份与恢复」中导出一份备份。",
                                  systemImage: "exclamationmark.triangle")
                                .font(.ksDetail)
                                .foregroundStyle(Color.ksWarning)
                                .fixedSize(horizontal: false, vertical: true)
                        }

                        if let error = appState.gateError {
                            BannerBar(text: error, isError: true) { appState.gateError = nil }
                        } else if let status = appState.gateStatus {
                            BannerBar(text: status, isError: false) { appState.gateStatus = nil }
                        }

                        Button(action: submit) {
                            HStack(spacing: 8) {
                                if appState.isBusy {
                                    ProgressView().controlSize(.small)
                                }
                                Text(appState.isBusy ? "正在处理…" : (appState.isInitialized ? "解锁" : "创建保险库"))
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .disabled(!canSubmit)

                        if appState.canOfferTouchIDUnlock {
                            Button {
                                Task { await appState.unlockVaultWithTouchID(reason: "解锁 KeySentry 保险库") }
                            } label: {
                                Label("使用 Touch ID 解锁", systemImage: "touchid")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                            .disabled(appState.isBusy)
                        } else if appState.isInitialized, appState.isTouchIDUnlockEnabled, !appState.masterPasswordVerifiedThisLaunch {
                            Text("KeySentry 启动后首次解锁需输入主密码，之后可使用 Touch ID。")
                                .font(.ksDetail)
                                .foregroundStyle(Color.ksMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .frame(width: 340)
                    .onSubmit(submit)

                    if !appState.isInitialized {
                        Button("从加密备份恢复…", action: pickRestoreFile)
                            .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                            .disabled(appState.isBusy)
                    }

                    if !appState.scanReport.localPrivateKeys.isEmpty {
                        Label("发现 \(appState.scanReport.localPrivateKeys.count) 个本地私钥文件，可在解锁后迁移。", systemImage: "exclamationmark.circle")
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksWarning)
                            .frame(width: 340, alignment: .leading)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(40)
                .frame(maxWidth: .infinity, minHeight: geometry.size.height)
            }
        }
        .background(Color.ksCanvas)
    }

    private var canSubmit: Bool {
        guard !appState.isBusy else { return false }
        return appState.isInitialized ? !password.isEmpty : password.count >= 8 && password == confirmPassword
    }

    private func submit() {
        guard canSubmit else { return }
        let input = password
        password = ""
        confirmPassword = ""
        Task {
            if appState.isInitialized {
                await appState.unlockVault(masterPassword: input)
                if !appState.isUnlocked { passwordFocused = true }
            } else {
                await appState.createVault(masterPassword: input)
            }
        }
    }

    private func pickRestoreFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.title = "选择 .keysentry 加密备份"
        panel.allowedContentTypes = [.keySentryBackup]
        if panel.runModal() == .OK, let url = panel.url {
            restoreFile = BackupFile(url: url)
        }
    }
}

struct BackupFile: Identifiable {
    let url: URL
    var id: URL { url }
}

struct BackupPasswordSheet: View {
    let file: URL
    let restoring: Bool
    let submit: (String, String) async throws -> Void

    @Environment(\.dismiss) private var dismiss
    @FocusState private var passwordFocused: Bool
    @State private var password = ""
    @State private var newMaster = ""
    @State private var confirmNewMaster = ""
    @State private var working = false
    @State private var errorText: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: restoring ? "恢复保险库" : "合并加密备份",
                                 icon: restoring ? "arrow.clockwise" : "arrow.triangle.merge", detail: file.lastPathComponent)
            WorkspaceFieldGroup(title: "备份解密密码") {
                SecureField("输入导出备份时设置的密码", text: $password)
                    .workspaceTextInput()
                    .focused($passwordFocused)
            }
            if restoring {
                WorkspaceFieldGroup(title: "本机新主密码") {
                    SecureField("至少 8 位", text: $newMaster).workspaceTextInput()
                        .accessibilityLabel("本机新主密码")
                }
                PasswordStrengthLabel(password: newMaster)
                // The restored vault is re-encrypted with this password and it cannot be recovered, so a typo here
                // would lose every key just restored; require it twice like every other new-password form.
                WorkspaceFieldGroup(title: "确认新主密码") {
                    SecureField("再次输入新主密码", text: $confirmNewMaster).workspaceTextInput()
                        .accessibilityLabel("确认新主密码")
                }
                if !confirmNewMaster.isEmpty, newMaster != confirmNewMaster {
                    WorkspaceErrorLabel(message: "两次输入的密码不一致")
                }
            }
            if let errorText {
                Text(errorText).font(.ksDetail).foregroundStyle(Color.ksDanger)
            }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                if working {
                    ProgressView(restoring ? "正在恢复保险库…" : "正在合并备份…").controlSize(.small)
                }
                Button(restoring ? "恢复并解锁" : "合并备份") {
                    guard !working else { return }
                    working = true
                    errorText = nil
                    Task {
                        do {
                            try await submit(password, newMaster)
                            dismiss()
                        } catch {
                            errorText = error.localizedDescription
                            password = ""
                            working = false
                            passwordFocused = true
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || (restoring && (newMaster.count < 8 || newMaster != confirmNewMaster)))
            }
        }
        .disabled(working)
        .interactiveDismissDisabled(working)
        .onAppear { passwordFocused = true }
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
    }
}
