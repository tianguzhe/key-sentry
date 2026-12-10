import KeySentryCore
import SwiftUI
import UniformTypeIdentifiers

struct VaultGateView: View {
    @Bindable var appState: AppState

    @State private var password: String = ""
    @State private var confirmPassword: String = ""
    @State private var showRestoreSheet: Bool = false
    @State private var restoreBundleURL: URL?
    @State private var restoreExportPassword: String = ""
    @State private var restoreNewMasterPassword: String = ""

    var body: some View {
        VStack(spacing: 24) {
            Spacer()

            VStack(spacing: 12) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 56))
                    .foregroundStyle(Color.ksAccent)

                Text("KeySentry")
                    .font(.largeTitle.bold())

                Text("零明文 SSH 密钥安全托管 · 本地 Agent 进程审批 · 风险扫描")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }

            VStack(spacing: 14) {
                if appState.isInitialized {
                    SecureField("输入保险库主密码解锁", text: $password)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit {
                            Task { await appState.unlockVault(masterPassword: password); password = "" }
                        }

                    Button {
                        Task { await appState.unlockVault(masterPassword: password); password = "" }
                    } label: {
                        Text(appState.isBusy ? "正在派生密钥并解锁..." : "解锁保险库")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ksAccent)
                    .controlSize(.large)
                    .disabled(password.isEmpty || appState.isBusy)
                } else {
                    Text("首次使用：创建本机 Argon2id + AES-256-GCM 加密保险库")
                        .font(.callout)
                        .foregroundStyle(.secondary)

                    SecureField("设置主密码（至少 8 位）", text: $password)
                        .textFieldStyle(.roundedBorder)
                    SecureField("再次确认主密码", text: $confirmPassword)
                        .textFieldStyle(.roundedBorder)
                        .onSubmit { submitCreate() }

                    Button {
                        submitCreate()
                    } label: {
                        Text(appState.isBusy ? "正在创建加密保险库..." : "创建保险库并开始迁移")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ksAccent)
                    .controlSize(.large)
                    .disabled(password.count < 8 || password != confirmPassword || appState.isBusy)

                    Button("从 .keysentry 加密迁移包恢复...") {
                        pickRestoreFile()
                    }
                    .buttonStyle(.link)
                }

                if let err = appState.errorBanner {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .multilineTextAlignment(.center)
                }
                if let msg = appState.statusBanner {
                    Text(msg)
                        .font(.caption)
                        .foregroundStyle(Color.ksAccent)
                        .multilineTextAlignment(.center)
                }
            }
            .padding(24)
            .frame(width: 380)
            .background(.background)
            .clipShape(RoundedRectangle(cornerRadius: 14))
            .shadow(color: .black.opacity(0.08), radius: 12, y: 4)

            if !appState.scanReport.localPrivateKeys.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                    Text("当前 ~/.ssh/ 检测到 \(appState.scanReport.localPrivateKeys.count) 个磁盘明文私钥，解锁后可一键安全迁移并销毁。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Color(nsColor: .windowBackgroundColor))
        .sheet(isPresented: $showRestoreSheet) {
            VStack(alignment: .leading, spacing: 14) {
                Text("从加密迁移包恢复保险库")
                    .font(.headline)
                if let url = restoreBundleURL {
                    Text("文件：\(url.lastPathComponent)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                SecureField("迁移包解密密码", text: $restoreExportPassword)
                    .textFieldStyle(.roundedBorder)
                SecureField("为本机设置新主密码（至少 8 位）", text: $restoreNewMasterPassword)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button("取消") { showRestoreSheet = false }
                    Button("恢复并解锁") {
                        guard let url = restoreBundleURL else { return }
                        let expPass = restoreExportPassword
                        let newMaster = restoreNewMasterPassword
                        restoreExportPassword = ""
                        restoreNewMasterPassword = ""
                        showRestoreSheet = false
                        Task {
                            await appState.restoreVault(
                                from: url,
                                exportPassword: expPass,
                                newMasterPassword: newMaster
                            )
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ksAccent)
                    .disabled(restoreExportPassword.isEmpty || restoreNewMasterPassword.count < 8)
                }
            }
            .padding(20)
            .frame(width: 380)
        }
    }

    private func submitCreate() {
        guard password.count >= 8, password == confirmPassword else {
            appState.errorBanner = "两次输入的主密码不一致或少于 8 位"
            return
        }
        let pwd = password
        password = ""
        confirmPassword = ""
        Task { await appState.createVault(masterPassword: pwd) }
    }

    private func pickRestoreFile() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.title = "选择 .keysentry 加密迁移包"
        if panel.runModal() == .OK, let url = panel.url {
            restoreBundleURL = url
            showRestoreSheet = true
        }
    }
}
