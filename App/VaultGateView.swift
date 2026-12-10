import AppKit
import KeySentryCore
import SwiftUI

struct VaultGateView: View {
    @Bindable var appState: AppState
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var showRestoreSheet = false
    @State private var restoreBundleURL: URL?
    @State private var restoreExportPassword = ""
    @State private var restoreNewMasterPassword = ""
    @FocusState private var passwordFocused: Bool

    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(spacing: 24) {
                    VStack(spacing: 10) {
                        Image(nsImage: NSApp.applicationIconImage)
                            .resizable()
                            .interpolation(.high)
                            .frame(width: 56, height: 56)
                            .accessibilityHidden(true)
                        Text("KeySentry")
                            .font(.ksHeading)
                            .foregroundStyle(Color.ksInk)
                            .accessibilityAddTraits(.isHeader)
                    }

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
                            WorkspaceFieldGroup(title: "确认主密码") {
                                SecureField("再次输入主密码", text: $confirmPassword)
                                    .workspaceTextInput()
                                    .accessibilityLabel("确认主密码")
                            }

                            if !confirmPassword.isEmpty && password != confirmPassword {
                                Label("两次输入的密码不一致", systemImage: "exclamationmark.circle")
                                    .font(.ksDetail)
                                    .foregroundStyle(Color.ksDanger)
                            }
                        }

                        if let error = appState.errorBanner {
                            BannerBar(text: error, isError: true) { appState.errorBanner = nil }
                        } else if let status = appState.statusBanner {
                            BannerBar(text: status, isError: false) { appState.statusBanner = nil }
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
                    }
                    .padding(24)
                    .frame(width: 406)
                    .workspaceSurface(cornerRadius: 12)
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
                            .frame(maxWidth: 440)
                            .multilineTextAlignment(.center)
                    }
                }
                .padding(28)
                .frame(maxWidth: .infinity, minHeight: geometry.size.height)
            }
        }
        .background(Color.ksCanvas)
        .onAppear { passwordFocused = true }
        .sheet(isPresented: $showRestoreSheet, onDismiss: {
            restoreExportPassword = ""
            restoreNewMasterPassword = ""
        }) {
            restoreSheet
        }
    }

    private var restoreSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "恢复保险库", icon: "arrow.clockwise", detail: restoreBundleURL?.lastPathComponent)
            WorkspaceFieldGroup(title: "备份解密密码") {
                SecureField("输入导出备份时设置的密码", text: $restoreExportPassword)
                    .workspaceTextInput()
            }
            WorkspaceFieldGroup(title: "本机新主密码") {
                SecureField("至少 8 位", text: $restoreNewMasterPassword)
                    .workspaceTextInput()
            }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { showRestoreSheet = false }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("恢复并解锁") {
                    guard let url = restoreBundleURL else { return }
                    let exportPassword = restoreExportPassword
                    let newMaster = restoreNewMasterPassword
                    showRestoreSheet = false
                    Task {
                        await appState.restoreVault(from: url, exportPassword: exportPassword, newMasterPassword: newMaster)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(restoreExportPassword.isEmpty || restoreNewMasterPassword.count < 8)
            }
        }
        .padding(24)
        .frame(width: 425)
        .background(Color.ksSurface)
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
        if panel.runModal() == .OK, let url = panel.url {
            restoreBundleURL = url
            showRestoreSheet = true
        }
    }
}
