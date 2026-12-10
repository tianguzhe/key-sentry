import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import SwiftUI

// MARK: - Zero-Plaintext Migration Wizard

struct MigrationWizardView: View {
    @Bindable var appState: AppState
    @State private var selectedPaths: Set<String> = []
    @State private var customNames: [String: String] = [:]
    @State private var passphrases: [String: String] = [:]
    @State private var importExistingHosts: Bool = true
    @State private var showShredConfirm: Bool = false
    @State private var showConnectivityTestSheet: Bool = false

    private var localKeys: [DiscoveredLocalKey] {
        appState.scanReport.localPrivateKeys
    }

    private var readyToShredKeys: [DiscoveredLocalKey] {
        localKeys.filter(\.alreadyInVault)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                // Header Status Card
                HStack(spacing: 14) {
                    Image(systemName: appState.scanReport.isZeroPlaintextAchieved ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                        .font(.system(size: 38))
                        .foregroundStyle(appState.scanReport.isZeroPlaintextAchieved ? Color.ksAccent : .orange)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(appState.scanReport.isZeroPlaintextAchieved ? "已达成「本地 0 明文私钥」托管状态" : "零明文 SSH 迁移向导")
                            .font(.title2.bold())
                        Text(appState.scanReport.isZeroPlaintextAchieved
                             ? "~/.ssh/ 中已无任何磁盘私钥文件，所有 SSH 登录完全由 KeySentry 加密保险库与本地 Agent 托管。"
                             : "检测到 ~/.ssh/ 中仍有 \(localKeys.count) 个磁盘私钥文件。按下方 3 步安全迁入保险库、验证接管并销毁原明文文件。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("重新扫描 ~/.ssh") {
                        appState.refreshScan()
                        syncSelection()
                    }
                    .buttonStyle(.bordered)
                }
                .padding(16)
                .background((appState.scanReport.isZeroPlaintextAchieved ? Color.ksAccent : Color.orange).opacity(0.1))
                .clipShape(RoundedRectangle(cornerRadius: 12))

                // Step 1: Discover & Import into Encrypted Vault
                GroupBox("第 1 步：选择 ~/.ssh/ 私钥加密迁入保险库") {
                    VStack(alignment: .leading, spacing: 12) {
                        if localKeys.isEmpty {
                            Label("~/.ssh/ 中未发现残余私钥文件。", systemImage: "checkmark.circle.fill")
                                .foregroundStyle(Color.ksAccent)
                        } else {
                            ForEach(localKeys) { item in
                                HStack(alignment: .center, spacing: 10) {
                                    Toggle("", isOn: Binding(
                                        get: { selectedPaths.contains(item.id) },
                                        set: { isOn in
                                            if isOn { selectedPaths.insert(item.id) } else { selectedPaths.remove(item.id) }
                                        }
                                    ))
                                    .labelsHidden()
                                    .disabled(item.alreadyInVault)

                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: 6) {
                                            Text(item.fileName).font(.headline)
                                            Text(item.metadata.algorithm.displayName)
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                            RiskBadge(severity: item.metadata.algorithm.securityLevel)
                                            if item.alreadyInVault {
                                                Text("已迁入保险库")
                                                    .font(.caption2.bold())
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(Color.ksAccent.opacity(0.15))
                                                    .foregroundStyle(Color.ksAccent)
                                                    .clipShape(Capsule())
                                            }
                                        }
                                        Text("\(item.metadata.formatDescription) · 权限 \(String(format: "%04o", item.posixPermissions))\(item.metadata.comment.isEmpty ? "" : " · 注释：\(item.metadata.comment)")")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    }

                                    Spacer()

                                    if !item.alreadyInVault {
                                        TextField("迁入名称", text: Binding(
                                            get: { customNames[item.id] ?? defaultSuggestedName(for: item) },
                                            set: { customNames[item.id] = $0 }
                                        ))
                                        .textFieldStyle(.roundedBorder)
                                        .frame(width: 170)
                                    }

                                    if item.metadata.isEncrypted && !item.alreadyInVault {
                                        SecureField("输入原口令", text: Binding(
                                            get: { passphrases[item.id] ?? "" },
                                            set: { passphrases[item.id] = $0 }
                                        ))
                                        .textFieldStyle(.roundedBorder)
                                        .frame(width: 150)
                                    }
                                }
                                .padding(.vertical, 4)
                                Divider()
                            }

                            Toggle("同时导入 ~/.ssh/config 中已有 Host 并自动绑定对应密钥", isOn: $importExistingHosts)
                                .font(.caption)

                            Button {
                                let chosen = localKeys.filter { selectedPaths.contains($0.id) && !$0.alreadyInVault }
                                let capturedPassphrases = passphrases
                                passphrases.removeAll()
                                Task {
                                    _ = await appState.migrateLocalSelection(
                                        keys: chosen,
                                        customNames: customNames,
                                        passphrases: capturedPassphrases,
                                        importHosts: importExistingHosts
                                    )
                                    syncSelection()
                                }
                            } label: {
                                Text("一键迁入加密保险库并启用 Agent 接管")
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color.ksAccent)
                            .disabled(localKeys.filter { selectedPaths.contains($0.id) && !$0.alreadyInVault }.isEmpty)
                        }
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                // Step 2: Verify Takeover & Backup Before Shredding
                GroupBox("第 2 步：销毁原文件前检查（防呆保护）") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Image(systemName: appState.isAgentRunning ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(appState.isAgentRunning ? Color.ksAccent : .red)
                            Text("本地 SSH Agent 已监听：~/.keysentry/agent.sock")
                        }
                        HStack {
                            Image(systemName: appState.isTakeoverEnabled ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                .foregroundStyle(appState.isTakeoverEnabled ? Color.ksAccent : .orange)
                            Text("无侵入接管配置（~/.ssh/config.d/keysentry.conf）已启用，磁盘仅落盘公开 .pub")
                        }
                        HStack(spacing: 10) {
                            Button("前往导出 .keysentry 加密备份（推荐）") {
                                appState.selectedSection = .backup
                            }
                            .buttonStyle(.bordered)
                            Button("测试 Git / 任意 SSH 连通") {
                                showConnectivityTestSheet = true
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color.ksAccent)
                            .disabled(appState.payload.keys.isEmpty)
                            Button("前往主机页测试") {
                                appState.selectedSection = .hosts
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .font(.caption)
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                // Step 3: Securely Shred Original Plaintext Private Keys
                GroupBox("第 3 步：删除 ~/.ssh/ 中的原明文私钥") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("仅允许删除已经成功迁入 KeySentry 加密保险库的磁盘私钥。删除前会先用随机字节和零字节覆写文件内容；但 APFS 写时复制与 SSD 磨损均衡使覆写无法保证物理擦除旧数据块，请确保已开启 FileVault 全盘加密。")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Button(role: .destructive) {
                            showShredConfirm = true
                        } label: {
                            Label("安全销毁已迁入的 \(readyToShredKeys.count) 个本地明文私钥", systemImage: "flame.fill")
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .disabled(readyToShredKeys.isEmpty || !appState.isTakeoverEnabled)
                    }
                    .padding(8)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(20)
        }
        .onAppear {
            appState.refreshScan()
            syncSelection()
        }
        .sheet(isPresented: $showConnectivityTestSheet) {
            ConnectivityTestSheet(appState: appState, initialKeyID: nil)
        }
        .confirmationDialog("确认永久安全销毁 \(readyToShredKeys.count) 个本地明文私钥？", isPresented: $showShredConfirm) {
            Button("确认删除原文件", role: .destructive) {
                appState.shredMigratedLocalFiles(readyToShredKeys)
            }
        } message: {
            Text("这些密钥已安全保存在 KeySentry 加密保险库中。原文件删除后，磁盘上可能残留的旧数据块需依赖 FileVault 保护。")
        }
    }

    private func syncSelection() {
        selectedPaths = Set(localKeys.filter { !$0.alreadyInVault }.map(\.id))
        for item in localKeys where customNames[item.id] == nil {
            customNames[item.id] = defaultSuggestedName(for: item)
        }
    }

    private func defaultSuggestedName(for item: DiscoveredLocalKey) -> String {
        let comment = item.metadata.comment.trimmingCharacters(in: .whitespacesAndNewlines)
        if !comment.isEmpty && comment != item.fileName {
            return "\(item.fileName) (\(comment))"
        }
        return item.fileName
    }
}

// MARK: - Risk Audit View

struct RiskAuditView: View {
    @Bindable var appState: AppState
    @State private var findingPendingShred: RiskFinding?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("SSH 安全评分")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("\(appState.scanReport.score) / 100")
                            .font(.system(size: 36, weight: .bold, design: .rounded))
                            .foregroundStyle(scoreColor)
                    }
                    .padding(16)
                    .frame(width: 170, alignment: .leading)
                    .background(scoreColor.opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 12))

                    StatCard(title: "高危项", count: appState.scanReport.criticalCount, color: .red)
                    StatCard(title: "中危项", count: appState.scanReport.warningCount, color: .orange)
                    StatCard(title: "磁盘残余私钥", count: appState.scanReport.localPrivateKeys.count, color: appState.scanReport.localPrivateKeys.isEmpty ? .ksAccent : .red)

                    Spacer()
                }

                if appState.scanReport.findings.isEmpty {
                    ContentUnavailableView(
                        "恭喜！未发现本地或保险库安全风险",
                        systemImage: "checkmark.seal.fill",
                        description: Text("所有密钥强度合格，且 ~/.ssh/ 目录不存在明文私钥暴露。")
                    )
                    .padding(.top, 40)
                } else {
                    VStack(spacing: 10) {
                        ForEach(appState.scanReport.findings) { finding in
                            HStack(alignment: .top, spacing: 12) {
                                RiskBadge(severity: finding.severity)
                                    .padding(.top, 2)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(finding.title)
                                        .font(.headline)
                                    Text(finding.detail)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Text("建议：\(finding.recommendation)")
                                        .font(.caption)
                                        .foregroundStyle(Color.ksAccent)
                                }
                                Spacer()
                                actionButton(for: finding)
                            }
                            .padding(12)
                            .background(.background)
                            .clipShape(RoundedRectangle(cornerRadius: 10))
                            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Color.secondary.opacity(0.15)))
                        }
                    }
                }
            }
            .padding(20)
        }
        .onAppear { appState.refreshScan() }
        .confirmationDialog(
            "确认永久删除本地明文私钥文件？",
            isPresented: Binding(
                get: { findingPendingShred != nil },
                set: { if !$0 { findingPendingShred = nil } }
            )
        ) {
            Button("确认覆写并删除", role: .destructive) {
                if let target = findingPendingShred {
                    findingPendingShred = nil
                    Task { await appState.remediate(target) }
                }
            }
        } message: {
            if !appState.isTakeoverEnabled {
                Text("当前尚未启用 KeySentry SSH 自动接管。建议先在左下角开启「SSH 自动接管」并验证连通后再删除原文件。删除文件：\(findingPendingShred?.targetPath ?? "")")
            } else {
                Text("该密钥已在 KeySentry 加密保险库托管，将覆写并删除原文件：\(findingPendingShred?.targetPath ?? "")")
            }
        }
    }

    private var scoreColor: Color {
        if appState.scanReport.score >= 90 { return .ksAccent }
        if appState.scanReport.score >= 60 { return .orange }
        return .red
    }

    @ViewBuilder
    private func actionButton(for finding: RiskFinding) -> some View {
        switch finding.action {
        case .fixPermissions:
            Button("一键修复权限") { Task { await appState.remediate(finding) } }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .controlSize(.small)
        case .migrateToVault:
            Button("去迁移托管") { Task { await appState.remediate(finding) } }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
        case .shredPlaintextFile:
            Button("销毁磁盘明文", role: .destructive) { findingPendingShred = finding }
                .buttonStyle(.borderedProminent)
                .tint(.red)
                .controlSize(.small)
        case .rotateWeakKey:
            Button("轮换为 Ed25519") { Task { await appState.remediate(finding) } }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
        case .tightenApprovalPolicy:
            Button("改为每次确认") { Task { await appState.remediate(finding) } }
                .buttonStyle(.bordered)
                .controlSize(.small)
        case .none:
            EmptyView()
        }
    }
}

struct StatCard: View {
    let title: String
    let count: Int
    let color: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text("\(count)").font(.title.bold()).foregroundStyle(color)
        }
        .padding(14)
        .frame(width: 130, alignment: .leading)
        .background(color.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }
}

// MARK: - Signing Audit Log View

struct SigningAuditLogView: View {
    @Bindable var appState: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("SSH Agent 签名审计日志（最近 300 条）")
                    .font(.headline)
                Spacer()
                Text("记录每次签名请求的发起进程链与审批结果")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(14)

            Divider()

            if appState.payload.auditLog.isEmpty {
                ContentUnavailableView("暂无签名记录", systemImage: "list.bullet.rectangle.portrait", description: Text("当终端 ssh 或 git 使用 KeySentry Agent 签名时，此处将实时记录进程链与放行状态。"))
            } else {
                List(appState.payload.auditLog) { entry in
                    HStack(alignment: .top, spacing: 12) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(entry.keyName).font(.headline)
                                Text("← \(entry.callerChain)")
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundStyle(.secondary)
                            }
                            Text("PID \(entry.callerPID) · \(entry.callerPath.isEmpty ? entry.callerProcess : entry.callerPath)")
                                .font(.caption2)
                                .foregroundStyle(.tertiary)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 3) {
                            Text(entry.decision.label)
                                .font(.caption.bold())
                                .foregroundStyle(entry.decision == .deniedByUser || entry.decision == .deniedLocked || entry.decision == .deniedSessionBinding || entry.decision == .failed ? .red : Color.ksAccent)
                            Text(entry.timestamp.formatted(date: .abbreviated, time: .standard))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .padding(.vertical, 4)
                }
                .listStyle(.inset)
            }
        }
    }
}

// MARK: - Dual-Mode High-Strength Export & Backup View

struct BackupAndExportView: View {
    @Bindable var appState: AppState
    @State private var exportPassword = ""
    @State private var exportConfirm = ""
    @State private var importPassword = ""
    @State private var importURL: URL?
    @State private var showImportPasswordSheet = false
    @State private var currentMasterPassword = ""
    @State private var newMasterPassword = ""
    @State private var confirmNewMasterPassword = ""

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                GroupBox("模式 1：全库高强度加密迁移包（.keysentry）") {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("使用 Argon2id (64 MiB / 3 轮) + AES-256-GCM 打包全部密钥、CA 证书、Host 配置与审批策略，可在另一台 Mac 上一键完整恢复或合并导入。")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        SecureField("设置迁移包加密密码（至少 8 位）", text: $exportPassword)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 360)
                        SecureField("确认迁移包加密密码", text: $exportConfirm)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 360)

                        HStack(spacing: 12) {
                            Button("一键导出全库加密包...") {
                                let panel = NSSavePanel()
                                panel.nameFieldStringValue = "KeySentry-Backup-\(Date().formatted(.iso8601.year().month().day())).keysentry"
                                if panel.runModal() == .OK, let url = panel.url {
                                    let pw = exportPassword
                                    exportPassword = ""
                                    exportConfirm = ""
                                    Task { await appState.exportEncryptedVault(to: url, password: pw) }
                                }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(Color.ksAccent)
                            .disabled(exportPassword.count < 8 || exportPassword != exportConfirm)

                            Button("从 .keysentry 加密包合并导入...") {
                                let panel = NSOpenPanel()
                                panel.canChooseFiles = true
                                panel.canChooseDirectories = false
                                if panel.runModal() == .OK, let url = panel.url {
                                    importURL = url
                                    importPassword = ""
                                    showImportPasswordSheet = true
                                }
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox("模式 2：单密钥高强度 OpenSSH 导出（Linux / 其他工具通用）") {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("如需将某把密钥单独迁到没有 Mac App 的 Linux 服务器或其他客户端，请在「密钥与证书」页选中对应密钥，点击「高强度 OpenSSH 导出 (bcrypt)」，将强制采用 bcrypt 100 轮 + aes256-gcm@openssh.com 加密导出。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Button("前往选择密钥导出") {
                            appState.selectedSection = .keys
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox("保险库安全：修改主密码") {
                    VStack(alignment: .leading, spacing: 10) {
                        Text("修改主密码将生成新盐值并用当前标准 Argon2id 参数重新派生密钥、加密保存 ~/.keysentry/vault.ks。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        SecureField("当前主密码", text: $currentMasterPassword)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 360)
                        SecureField("新主密码（至少 8 位）", text: $newMasterPassword)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 360)
                        SecureField("确认新主密码", text: $confirmNewMasterPassword)
                            .textFieldStyle(.roundedBorder)
                            .frame(maxWidth: 360)
                        Button("更新主密码") {
                            let cur = currentMasterPassword
                            let next = newMasterPassword
                            currentMasterPassword = ""
                            newMasterPassword = ""
                            confirmNewMasterPassword = ""
                            Task {
                                _ = await appState.changeMasterPassword(currentPassword: cur, newPassword: next)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Color.ksAccent)
                        .disabled(
                            currentMasterPassword.isEmpty
                                || newMasterPassword.count < 8
                                || newMasterPassword != confirmNewMasterPassword
                                || appState.isBusy
                        )
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(20)
        }
        .sheet(isPresented: $showImportPasswordSheet) {
            VStack(alignment: .leading, spacing: 14) {
                Text("输入 .keysentry 迁移包解密密码")
                    .font(.headline)
                SecureField("解密密码", text: $importPassword)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button("取消") { showImportPasswordSheet = false }
                    Button("解密并合并导入") {
                        guard let url = importURL else { return }
                        let pw = importPassword
                        importPassword = ""
                        showImportPasswordSheet = false
                        Task { await appState.importEncryptedVault(from: url, password: pw) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ksAccent)
                    .disabled(importPassword.isEmpty)
                }
            }
            .padding(20)
            .frame(width: 360)
        }
    }
}

// MARK: - Git Hosting & Arbitrary SSH Connectivity Test Sheet

struct ConnectivityTestSheet: View {
    @Bindable var appState: AppState
    let initialKeyID: UUID?
    @Environment(\.dismiss) private var dismiss

    @State private var selectedKeyID: UUID? = nil // nil = 自动匹配保险库密钥
    @State private var knownTargets: [KnownHostTarget] = []
    @State private var preset: GitHostPreset = .github
    @State private var user: String = "git"
    @State private var host: String = "github.com"
    @State private var port: String = "22"
    @State private var isGitTarget: Bool = true
    @State private var isTesting: Bool = false
    @State private var lastResult: SSHConnectivityResult?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Git 托管 / SSH 密钥自动匹配与连通测试")
                .font(.headline)
            Text("默认自动匹配保险库中的全部密钥（无需手选），并严格脱离 `~/.ssh/` 原文件、仅经 KeySentry Agent 测试——同时自动从 `~/.ssh/known_hosts` 读取你本机连过的主机。")
                .font(.caption)
                .foregroundStyle(.secondary)

            Picker("测试密钥", selection: $selectedKeyID) {
                Text("✨ 自动匹配（逐个识别保险库中哪把钥匙能连上）").tag(UUID?.none)
                Divider()
                ForEach(appState.payload.keys) { key in
                    Text("\(key.name) (\(key.algorithm.displayName))").tag(UUID?.some(key.id))
                }
            }

            if !knownTargets.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("从 ~/.ssh/known_hosts 自动发现的历史目标（点击即填）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: 8) {
                            ForEach(knownTargets) { t in
                                Button {
                                    applyKnownTarget(t)
                                } label: {
                                    HStack(spacing: 4) {
                                        Image(systemName: t.isGitService ? "chevron.left.forwardslash.chevron.right" : "server.rack")
                                            .font(.caption2)
                                        Text(t.port == 22 ? t.host : "\(t.host):\(t.port)")
                                            .font(.caption)
                                    }
                                }
                                .buttonStyle(.bordered)
                                .tint(host == t.host && port == "\(t.port)" ? Color.ksAccent : nil)
                            }
                        }
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("常用 Git 托管预设").font(.caption).foregroundStyle(.secondary)
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 120), spacing: 8)], spacing: 8) {
                    ForEach(GitHostPreset.allCases) { item in
                        Button {
                            applyPreset(item)
                        } label: {
                            Text(item.label)
                                .font(.caption)
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .tint(preset == item ? Color.ksAccent : nil)
                    }
                }
            }

            HStack {
                TextField("用户（Git 通常为 git）", text: $user)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 110)
                TextField("主机域名或 IP", text: $host)
                    .textFieldStyle(.roundedBorder)
                TextField("端口", text: $port)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 72)
            }

            if let result = lastResult {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Image(systemName: result.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(result.succeeded ? Color.ksAccent : .red)
                        Text(result.summary)
                            .font(.subheadline.bold())
                            .foregroundStyle(result.succeeded ? Color.ksAccent : .red)
                    }
                    if !result.rawOutput.isEmpty {
                        Text(result.rawOutput)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((result.succeeded ? Color.ksAccent : Color.red).opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            HStack {
                if let bindKeyID = lastResult?.matchedKeyID ?? selectedKeyID,
                   !host.trimmingCharacters(in: .whitespaces).isEmpty {
                    Button("将此密钥绑定到 \(host)") {
                        let cleanHost = host.trimmingCharacters(in: .whitespaces)
                        let cleanUser = user.trimmingCharacters(in: .whitespaces)
                        let newHost = ManagedHost(
                            alias: cleanHost,
                            hostName: cleanHost,
                            user: cleanUser.isEmpty ? "root" : cleanUser,
                            port: Int(port) ?? 22,
                            keyID: bindKeyID
                        )
                        Task { await appState.upsertHost(newHost) }
                    }
                    .buttonStyle(.bordered)
                }

                Spacer()

                Button("关闭") { dismiss() }

                Button {
                    runTest()
                } label: {
                    Text(isTesting ? "正在握手测试..." : (selectedKeyID == nil ? "自动匹配并测试" : "立即测试连通"))
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .disabled(appState.payload.keys.isEmpty || host.trimmingCharacters(in: .whitespaces).isEmpty || isTesting)
            }
        }
        .padding(20)
        .frame(width: 580)
        .onAppear {
            selectedKeyID = initialKeyID
            knownTargets = RemoteSSHTools.discoverKnownHostTargets()
            if let first = knownTargets.first {
                applyKnownTarget(first)
            }
        }
    }

    private func applyKnownTarget(_ target: KnownHostTarget) {
        preset = .custom
        user = target.user
        host = target.host
        port = "\(target.port)"
        isGitTarget = target.isGitService
        lastResult = nil
    }

    private func applyPreset(_ item: GitHostPreset) {
        preset = item
        user = item.defaultUser
        if !item.defaultHost.isEmpty { host = item.defaultHost }
        port = "\(item.defaultPort)"
        isGitTarget = item != .custom
        lastResult = nil
    }

    private func runTest() {
        let key = selectedKeyID.flatMap { id in appState.payload.keys.first(where: { $0.id == id }) }
        let u = user.trimmingCharacters(in: .whitespaces)
        let h = host.trimmingCharacters(in: .whitespaces)
        let p = Int(port) ?? 22
        let isGit = isGitTarget || u == "git"
        isTesting = true
        lastResult = nil
        Task {
            let res = await appState.testKeyConnectivity(key: key, user: u, host: h, port: p, isGitService: isGit)
            lastResult = res
            isTesting = false
        }
    }
}

// MARK: - Process-Aware Signing Approval Modal

struct SigningApprovalModal: View {
    let request: SigningApprovalRequest
    let onResolve: (SigningApprovalOutcome) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 12) {
                Image(systemName: "hand.raised.shield.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 4) {
                    Text(request.caller.intentSummary)
                        .font(.title3.bold())
                    Text("检测到本地进程正在请求使用你的托管私钥签名")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if request.caller.isForwarded {
                Label("此请求来自 Agent 转发：由远端服务器发起，而非本机终端。除非你正在从该服务器继续跳转，否则请拒绝。", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption.bold())
                    .foregroundStyle(.red)
                    .padding(8)
                    .background(Color.red.opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 6))
            }

            GroupBox {
                VStack(alignment: .leading, spacing: 8) {
                    if !request.caller.boundHostKeyFingerprint.isEmpty {
                        LabeledContent("目标主机密钥（已验证）") {
                            Text(request.caller.boundHostKeyFingerprint)
                                .font(.system(.caption2, design: .monospaced).bold())
                                .foregroundStyle(Color.ksAccent)
                                .textSelection(.enabled)
                        }
                    }
                    if !request.caller.targetHost.isEmpty {
                        // Parsed from the caller's argv, which the caller controls; shown as a hint only.
                        LabeledContent("访问目标（命令行推断，未验证）") {
                            Text(request.caller.targetHost)
                                .font(.system(.callout, design: .monospaced).bold())
                                .foregroundStyle(Color.ksAccent)
                        }
                    }
                    if !request.caller.targetDetail.isEmpty {
                        LabeledContent("操作详情") {
                            Text(request.caller.targetDetail)
                                .font(.system(.caption, design: .monospaced))
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                    }
                    LabeledContent("发起进程链") {
                        Text(request.caller.chainDescription)
                            .font(.system(.caption, design: .monospaced).bold())
                    }
                    if !request.caller.commandLine.isEmpty {
                        LabeledContent("完整命令") {
                            Text(request.caller.commandLine)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                    }
                    Divider()
                    LabeledContent("请求使用的密钥") {
                        Text("\(request.keyName) (\(request.keyAlgorithm))")
                            .font(.callout.bold())
                    }
                    LabeledContent("SHA-256 指纹") {
                        Text(request.keyFingerprint)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(6)
            }

            HStack(spacing: 10) {
                Button("拒绝", role: .destructive) {
                    onResolve(.deny)
                }
                .buttonStyle(.bordered)
                .keyboardShortcut(.cancelAction)

                Spacer()

                // Only offered when the coordinator allows caching for this request (policy "approve for N minutes",
                // not forwarded); the coordinator downgrades the offered policy to .alwaysAsk otherwise.
                if case .approveForMinutes(let minutes) = request.policy {
                    Button("放行 \(minutes) 分钟") {
                        onResolve(.approveForMinutes(minutes))
                    }
                    .buttonStyle(.bordered)
                }

                // Deliberately no Return-key shortcut: this panel grabs focus, so a keystroke meant for another
                // window (e.g. pressing Enter in a terminal) must never approve a signature.
                Button("仅批准这一次") {
                    onResolve(.approveOnce)
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}
