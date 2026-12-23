import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Zero-Plaintext Migration Wizard

struct MigrationWizardView: View {
    @Bindable var appState: AppState
    @State private var selectedPaths: Set<String> = []
    @State private var customNames: [String: String] = [:]
    @State private var passphrases: [String: String] = [:]
    @State private var importExistingHosts: Bool = true
    @State private var migrationResult: LocalMigrationResult?
    @State private var migrating = false
    @State private var showShredConfirm: Bool = false
    @State private var confirmedKeys: [DiscoveredLocalKey] = []
    @State private var showConnectivityTestSheet: Bool = false

    private struct HostPreview: Identifiable {
        let id = UUID()
        let entries: [ParsedSSHHostEntry]
        let keys: [DiscoveredLocalKey]
    }

    @State private var hostPreview: HostPreview?
    @State private var loadingHosts = false
    @State private var previewError: String?

    private var localKeys: [DiscoveredLocalKey] {
        appState.scanReport.localPrivateKeys
    }

    private var readyToShredKeys: [DiscoveredLocalKey] {
        localKeys.filter { appState.canShredMigratedFile($0) }
    }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "零明文迁移", subtitle: "迁入现有私钥、验证连接，再删除原文件。") {
                Button {
                    appState.performWorkspaceTask {
                        await appState.refreshScan()
                        syncSelection()
                    }
                } label: {
                    Label("重新扫描", systemImage: "arrow.clockwise")
                }
                .buttonStyle(WorkspaceButtonStyle())
            }
            scrollContent
        }
    }

    private var scrollContent: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                MigrationStep(number: 1, title: "迁入私钥") {
                    VStack(alignment: .leading, spacing: 12) {
                        if localKeys.isEmpty {
                            Label(appState.scanReport.isZeroPlaintextAchieved ? "在 ~/.ssh 中未发现私钥文件。" : "尚无法确认零明文，请查看风险扫描。", systemImage: appState.scanReport.isZeroPlaintextAchieved ? "checkmark.circle.fill" : "info.circle")
                                .foregroundStyle(Color.ksMuted)
                        } else {
                            let selectedCount = localKeys.count { selectedPaths.contains($0.id) && !$0.alreadyInVault }
                            Text("在 ~/.ssh 中发现 \(localKeys.count) 个私钥文件。")
                                .foregroundStyle(Color.ksMuted)
                            ForEach(localKeys) { item in
                                localKeyRow(item)
                                Divider()
                            }

                            Toggle("同时导入 ~/.ssh/config 中已有 Host 并自动绑定对应密钥", isOn: $importExistingHosts)
                                .font(.ksDetail)

                            Button("迁入 \(selectedCount) 把密钥并启用接管") {
                                let keys = localKeys.filter { selectedPaths.contains($0.id) && !$0.alreadyInVault }
                                if importExistingHosts { previewHosts(with: keys) }
                                else { migrate(keys: keys, importHosts: false) }
                            }
                            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                            .disabled(appState.isBusy || migrating || loadingHosts || !localKeys.contains { selectedPaths.contains($0.id) && !$0.alreadyInVault })
                        }
                        Button("仅迁入 SSH 主机配置…") { previewHosts(with: []) }
                            .buttonStyle(WorkspaceButtonStyle())
                            .disabled(appState.isBusy || migrating || loadingHosts)
                        if let previewError { Text(previewError).font(.ksDetail).foregroundStyle(Color.ksDanger) }
                        if migrating {
                            ProgressView("正在迁移…").controlSize(.small)
                        } else if let result = migrationResult {
                            Text(result.summary).font(.ksDetail)
                            ForEach(Array(result.issues.enumerated()), id: \.offset) { _, message in
                                Text(message).font(.ksDetail).foregroundStyle(Color.ksDanger)
                            }
                            if !result.issues.isEmpty {
                                Button("只重试失败项") {
                                    let aliases = result.failedHostAliases
                                    migrate(keys: result.failedKeys, importHosts: result.retryHostList || !aliases.isEmpty,
                                            onlyAliases: result.retryHostList && aliases.isEmpty ? nil : aliases, previousPaths: result.importedPaths)
                                }
                                .disabled(appState.isBusy)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Divider()

                MigrationStep(number: 2, title: "验证连接与备份") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Image(systemName: appState.isAgentRunning ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(appState.isAgentRunning ? Color.ksAccent : .ksDanger)
                            Text(appState.isAgentRunning ? "SSH Agent 正在监听 ~/.keysentry/agent.sock" : "SSH Agent 未启动")
                        }
                        HStack {
                            Image(systemName: appState.isTakeoverEnabled ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                .foregroundStyle(appState.isTakeoverEnabled ? Color.ksAccent : .ksWarning)
                            Text(appState.isTakeoverEnabled ? "SSH 自动接管已启用" : "SSH 尚未接入，ssh 和 git 还不会使用保险库中的密钥")
                            if !appState.isTakeoverEnabled { ConnectSSHButton(appState: appState) }
                        }
                        HStack(spacing: 10) {
                            Button("导出加密备份") {
                                appState.selectedSection = .backup
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                            Button("测试 SSH 连通") {
                                showConnectivityTestSheet = true
                            }
                            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                            .disabled(appState.payload.keys.isEmpty)
                            Button("查看 SSH 主机") {
                                appState.selectedSection = .hosts
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                        }
                    }
                    .font(.ksDetail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Divider()

                MigrationStep(number: 3, title: "删除原文件") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(alignment: .top, spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(Color.ksWarning)
                                .accessibilityHidden(true)
                            VStack(alignment: .leading, spacing: 7) {
                                Text("删除前请验证连接并备份")
                                    .font(.ksBody.weight(.semibold))
                                Text("请在 SSH Agent 自检中验证每把密钥的绑定主机。删除前会再次核对 SSH 配置与原文件。")
                                Text("在 APFS 或 SSD 上，覆写无法保证物理擦除旧数据。请确认已开启 FileVault 全盘加密。")
                            }
                            .font(.ksBody)
                            .foregroundStyle(Color.ksInk)
                            .lineSpacing(4)
                            .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.ksWarningFill, in: RoundedRectangle(cornerRadius: 9))

                        if !readyToShredKeys.isEmpty {
                            Button(role: .destructive) {
                                confirmedKeys = readyToShredKeys
                                showShredConfirm = true
                            } label: {
                                Label("删除 \(readyToShredKeys.count) 个已迁入的原文件", systemImage: "trash")
                            }
                            .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .workspaceSurface(cornerRadius: 10)
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .padding(.bottom, WorkspaceMetrics.pageBottomInset)
        }
        .task {
            await appState.refreshScan()
            syncSelection()
        }
        .sheet(item: $hostPreview) { preview in
            VStack(alignment: .leading, spacing: 14) {
                WorkspaceSheetHeader(title: "核对主机迁移", icon: "server.rack",
                                     detail: "下方预览静态配置。实际登录沿用原 SSH 配置，包括动态 Match 条件。")
                if preview.entries.isEmpty {
                    Text("当前 SSH 配置没有可迁入的主机别名。").foregroundStyle(Color.ksMuted)
                } else {
                    ScrollView {
                        VStack(alignment: .leading, spacing: 9) {
                            ForEach(preview.entries) { entry in
                                Text(entry.alias).font(.ksLabel)
                                Text("\(entry.user)@\(entry.hostName):\(entry.port)").font(.ksMono)
                                Text(bindingSummary(for: entry, keys: preview.keys)).font(.ksDetail).foregroundStyle(Color.ksMuted)
                                Divider()
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }.frame(maxHeight: 350)
                }
                WorkspaceSheetFooter {
                    Spacer()
                    Button("取消") { hostPreview = nil }.keyboardShortcut(.cancelAction)
                    Button("确认迁入") {
                        hostPreview = nil
                        migrate(keys: preview.keys, importHosts: true, onlyAliases: Set(preview.entries.map { $0.alias.lowercased() }))
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(preview.entries.isEmpty && preview.keys.isEmpty)
                }
            }.padding(24).frame(width: 470)
        }
        .sheet(isPresented: $showConnectivityTestSheet) {
            ConnectivityTestSheet(appState: appState, initialKeyID: nil)
        }
        .confirmationDialog("确认永久安全销毁 \(confirmedKeys.count) 个本地明文私钥？", isPresented: $showShredConfirm) {
            Button("确认删除原文件", role: .destructive) {
                let keys = confirmedKeys
                appState.performWorkspaceTask { await appState.shredMigratedLocalFiles(keys) }
            }
        } message: {
            Text("这些密钥已安全保存在 KeySentry 加密保险库中。原文件删除后，磁盘上可能残留的旧数据块需依赖 FileVault 保护。")
        }
    }

    private func localKeyRow(_ item: DiscoveredLocalKey) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Toggle("选择 \(item.fileName)", isOn: Binding(
                get: { selectedPaths.contains(item.id) },
                set: { isSelected in
                    if isSelected { selectedPaths.insert(item.id) } else { selectedPaths.remove(item.id) }
                }
            ))
            .labelsHidden()
            .disabled(item.alreadyInVault)
            .padding(.top, 3)

            VStack(alignment: .leading, spacing: 9) {
                HStack(spacing: 8) {
                    Text(item.fileName)
                        .font(.ksBody.weight(.semibold))
                    RiskBadge(severity: item.metadata.algorithm.securityLevel)
                    if item.alreadyInVault {
                        WorkspacePill(title: "已迁入保险库")
                    }
                }
                Text("\(item.metadata.algorithm.displayName) · \(item.metadata.formatDescription) · 权限 \(String(format: "%04o", item.posixPermissions))")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                if !item.metadata.comment.isEmpty {
                    Text("注释  \(item.metadata.comment)")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }

                if !item.alreadyInVault {
                    HStack(alignment: .top, spacing: 12) {
                        WorkspaceFieldGroup(title: "迁入名称") {
                            TextField("输入密钥名称", text: Binding(
                                get: { customNames[item.id] ?? defaultSuggestedName(for: item) },
                                set: { customNames[item.id] = $0 }
                            ))
                            .workspaceTextInput()
                            .accessibilityLabel("迁入名称")
                        }
                        if item.metadata.isEncrypted {
                            WorkspaceFieldGroup(title: "原私钥口令") {
                                SecureField("输入原口令", text: Binding(
                                    get: { passphrases[item.id] ?? "" },
                                    set: { passphrases[item.id] = $0 }
                                ))
                                .workspaceTextInput()
                                .accessibilityLabel("原私钥口令")
                            }
                        }
                    }
                    .frame(maxWidth: 580, alignment: .leading)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.vertical, 5)
    }

    private func previewHosts(with keys: [DiscoveredLocalKey]) {
        guard !loadingHosts else { return }
        loadingHosts = true
        previewError = nil
        appState.performWorkspaceTask {
            defer { loadingHosts = false }
            do {
                let entries = try await Task.detached {
                    try SSHConfigManager.readExistingHosts(from: KeySentryPaths.sshConfigURL, includeManaged: false)
                }.value
                hostPreview = HostPreview(entries: entries, keys: keys)
            } catch { previewError = error.localizedDescription }
        }
    }

    private func bindingSummary(for entry: ParsedSSHHostEntry, keys: [DiscoveredLocalKey]) -> String {
        if appState.payload.hosts.contains(where: { $0.alias.caseInsensitiveCompare(entry.alias) == .orderedSame }) { return "已存在，将跳过" }
        if let id = appState.migrationKeyID(for: entry), let key = appState.payload.keys.first(where: { $0.id == id }) {
            return "将新增 · 绑定「\(key.name)」"
        }
        let paths = Set(entry.identityFiles.map { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path })
        if let key = keys.first(where: { paths.contains($0.fileURL.resolvingSymlinksInPath().path) }) {
            return "将新增 · 等待迁入「\(key.fileName)」"
        }
        return "将新增 · 未绑定保险库密钥，沿用现有身份配置"
    }

    private func migrate(keys: [DiscoveredLocalKey], importHosts: Bool, onlyAliases: Set<String>? = nil, previousPaths: [String: UUID] = [:]) {
        guard !migrating else { return }
        migrating = true
        let passwords = passphrases
        passphrases.removeAll()
        appState.performWorkspaceTask {
            let result = await appState.migrateLocalSelection(keys: keys, customNames: customNames,
                                                              passphrases: passwords, importHosts: importHosts,
                                                              onlyHostAliases: onlyAliases, previousPaths: previousPaths)
            migrationResult = result
            migrating = false
            syncSelection()
            if !result.failedKeys.isEmpty { selectedPaths = Set(result.failedKeys.map(\.id)) }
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
        if !comment.isEmpty, comment != item.fileName {
            return "\(item.fileName) (\(comment))"
        }
        return item.fileName
    }
}

private struct MigrationStep<Content: View>: View {
    let number: Int
    let title: String
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .top, spacing: 16) {
            Text(number.formatted())
                .font(.ksMono.weight(.semibold))
                .foregroundStyle(Color.ksAccent)
                .frame(width: 31, height: 31)
                .background(Color.ksSelection, in: Circle())
                .accessibilityHidden(true)
            WorkspaceSection(title: title) { content }
        }
        .padding(21)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("第 \(number) 步")
    }
}

// MARK: - Risk Audit View

struct RiskAuditView: View {
    @Bindable var appState: AppState
    @State private var findingPendingShred: RiskFinding?
    @State private var severityFilter: RiskSeverity?

    private var displayedFindings: [RiskFinding] {
        guard let severityFilter else { return appState.scanReport.findings }
        return appState.scanReport.findings.filter { $0.severity == severityFilter }
    }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "风险扫描", subtitle: "检查本机 SSH 文件、密钥强度、证书有效期和审批策略。") {
                Button {
                    appState.performWorkspaceTask {
                        await appState.refreshScan()
                        appState.statusBanner = "已完成本地与保险库风险扫描。"
                    }
                } label: {
                    Label("重新扫描", systemImage: "arrow.clockwise")
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            }

            HStack(alignment: .top, spacing: 18) {
                summary
                    .frame(width: 228)

                VStack(spacing: 0) {
                    HStack(spacing: 10) {
                        Text("扫描结果").font(.ksSectionTitle)
                            .foregroundStyle(Color.ksInk)
                            .accessibilityAddTraits(.isHeader)
                        Spacer()
                        Picker("严重程度", selection: $severityFilter) {
                            Text("全部级别").tag(RiskSeverity?.none)
                            ForEach([RiskSeverity.critical, .warning, .info, .safe], id: \.self) { severity in
                                Text(severity.label).tag(RiskSeverity?.some(severity))
                            }
                        }
                        .labelsHidden()
                        .fixedSize()
                        .controlSize(.large)
                    }
                    .padding(18)

                    Rectangle().fill(Color.ksLine).frame(height: 1)

                    if displayedFindings.isEmpty {
                        WorkspaceEmptyState(title: severityFilter == nil ? "未发现风险" : "此级别暂无结果",
                                            detail: severityFilter == nil ? "已检查本机 SSH 文件和保险库密钥。" : "可切换级别查看其他结果。",
                                            icon: severityFilter == nil ? "checkmark.shield" : "line.3.horizontal.decrease") {}
                    } else {
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 0) {
                                ForEach(displayedFindings) { finding in
                                    findingRow(finding)
                                        .padding(.vertical, 14)
                                    if finding.id != displayedFindings.last?.id { Divider() }
                                }
                            }
                            .padding(.horizontal, 18)
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .workspaceSurface(cornerRadius: 10)
            }
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .padding(.bottom, WorkspaceMetrics.pageBottomInset)
        }
        .task { await appState.refreshScan() }
        .confirmationDialog(
            "确认永久删除本地明文私钥文件？",
            isPresented: Binding(isPresent: $findingPendingShred)
        ) {
            Button("确认覆写并删除", role: .destructive) {
                if let target = findingPendingShred {
                    findingPendingShred = nil
                    appState.performWorkspaceTask { await appState.remediate(target) }
                }
            }
        } message: {
            Text("删除前会再次核对连接验证记录、SSH 配置和原文件。\n\(findingPendingShred?.targetPath ?? "")")
        }
    }

    private var summary: some View {
        let report = appState.scanReport

        return VStack(alignment: .leading, spacing: 16) {
            Text("SSH 安全评分")
                .font(.ksLabel)
                .foregroundStyle(Color.ksMuted)
            if let score = report.score {
                let color: Color = score >= 90 ? .ksSuccess : (score >= 60 ? .ksWarning : .ksDanger)
                HStack(alignment: .firstTextBaseline, spacing: 4) {
                    Text(score.formatted())
                        .font(.system(size: 36, weight: .semibold))
                        .monospacedDigit()
                        .foregroundStyle(Color.ksInk)
                    Text("/ 100").font(.ksMono).foregroundStyle(Color.ksMuted)
                }
                .accessibilityElement(children: .combine)

                GeometryReader { proxy in
                    Capsule().fill(Color.ksInset)
                        .overlay(alignment: .leading) {
                            Capsule().fill(color).frame(width: proxy.size.width * CGFloat(score) / 100)
                        }
                }
                .frame(height: 6)
                .accessibilityHidden(true)

            } else {
                Text(report.uncheckedCount > 0 ? "覆盖不完整" : "等待扫描").font(.ksSectionTitle)
                if report.uncheckedCount > 0 {
                    Text("有 \(report.uncheckedCount) 项未检查，无法确认零明文。").font(.ksDetail)
                }
            }
            Divider()

            metric("高危", value: report.criticalCount, color: .ksDanger)
            metric("警告", value: report.warningCount, color: .ksWarning)
            metric("本地私钥文件", value: report.localPrivateKeys.count, color: .ksInk)
        }
        .padding(20)
        .workspaceSurface(cornerRadius: 10)
    }

    private func metric(_ label: String, value: Int, color: Color) -> some View {
        HStack {
            Text(label).font(.ksDetail).foregroundStyle(Color.ksMuted)
            Spacer()
            Text(value.formatted()).font(.ksMono.weight(.semibold)).foregroundStyle(color)
        }
        .accessibilityElement(children: .combine)
    }

    private func findingRow(_ finding: RiskFinding) -> some View {
        HStack(alignment: .top, spacing: 12) {
            RiskBadge(severity: finding.severity)
            VStack(alignment: .leading, spacing: 5) {
                Text(finding.title)
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksInk)
                Text(finding.detail)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                Text(finding.recommendation)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksInk)
            }
            .textSelection(.enabled)
            Spacer(minLength: 8)
            actionButton(for: finding)
        }
        .padding(.vertical, 3)
    }

    @ViewBuilder
    private func actionButton(for finding: RiskFinding) -> some View {
        switch finding.action {
        case .fixPermissions:
            Button("一键修复权限") { appState.performWorkspaceTask { await appState.remediate(finding) } }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
        case .migrateToVault:
            Button("去迁移托管") { appState.performWorkspaceTask { await appState.remediate(finding) } }
                .buttonStyle(WorkspaceButtonStyle())
        case let .shredPlaintextFile(item):
            if appState.canShredMigratedFile(item) {
                Button("销毁磁盘明文", role: .destructive) { findingPendingShred = finding }
                    .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
            } else {
                Button("前往迁移验证") { appState.selectedSection = .migration }
                    .buttonStyle(WorkspaceButtonStyle())
            }
        case .rotateWeakKey:
            Button("轮换为 P-384") { appState.performWorkspaceTask { await appState.remediate(finding) } }
                .buttonStyle(WorkspaceButtonStyle())
        case .tightenApprovalPolicy:
            Button("改为每次确认") { appState.performWorkspaceTask { await appState.remediate(finding) } }
                .buttonStyle(WorkspaceButtonStyle())
        case .exportBackup:
            Button("去导出备份") { appState.selectedSection = .backup }
                .buttonStyle(WorkspaceButtonStyle())
        case .none:
            EmptyView()
        }
    }
}

// MARK: - Dual-Mode High-Strength Export & Backup View

struct BackupAndExportView: View {
    @Bindable var appState: AppState
    @State private var exportError: String?
    @State private var exportPassword = ""
    @State private var exportConfirm = ""
    @State private var importFile: BackupFile?
    @State private var currentMasterPassword = ""
    @State private var newMasterPassword = ""
    @State private var confirmNewMasterPassword = ""

    private enum MaintenanceTask: String, CaseIterable, Identifiable {
        case backup = "保险库备份"
        case openSSH = "单密钥导出"
        case password = "主密码"

        var id: Self { self }

        var icon: String {
            switch self {
            case .backup: "externaldrive"
            case .openSSH: "key"
            case .password: "lock.rotation"
            }
        }
    }

    @State private var task = MaintenanceTask.backup

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "备份与导出", subtitle: "备份保险库、导出密钥或更新主密码。") {}

            HStack(alignment: .top, spacing: 0) {
                VStack(spacing: 5) {
                    ForEach(MaintenanceTask.allCases) { item in
                        Button {
                            task = item
                        } label: {
                            HStack(spacing: 8) {
                                Label(item.rawValue, systemImage: item.icon)
                                Spacer()
                            }
                            .font(.ksLabel)
                            .foregroundStyle(task == item ? Color.ksAccent : Color.ksInk)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 41)
                        }
                        .buttonStyle(WorkspaceSelectionStyle(selected: task == item))
                        .accessibilityAddTraits(task == item ? [.isSelected] : [])
                    }
                }
                .padding(14)
                .frame(width: 208)

                Rectangle().fill(Color.ksLine).frame(width: 1)

                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        if let report = appState.lastBackupReport {
                            WorkspaceSection(title: "最近一次恢复或合并") {
                                Text(report.summary)
                                ForEach(Array(report.details.enumerated()), id: \.offset) { _, line in
                                    Text(line).font(.ksDetail).textSelection(.enabled)
                                }
                            }
                        }
                        switch task {
                        case .backup: backupForm
                        case .openSSH: openSSHForm
                        case .password: passwordForm
                        }
                    }
                    .frame(maxWidth: 520, alignment: .leading)
                    .padding(26)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(maxHeight: .infinity)
            }
            .workspaceSurface(cornerRadius: 10)
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .padding(.bottom, WorkspaceMetrics.pageBottomInset)
        }
        .dropDestination(for: URL.self) { urls, _ in
            guard !appState.isBusy, importFile == nil, let url = urls.first(where: \.isKeySentryBackup) else { return false }
            appState.openBackupFile(url)
            return true
        }
        .onChange(of: appState.pendingBackupFile, initial: true) { _, url in
            guard let url, importFile == nil else { return }
            appState.pendingBackupFile = nil
            task = .backup
            importFile = BackupFile(url: url)
        }
        .sheet(item: $importFile) { file in
            BackupPasswordSheet(file: file.url, restoring: false) { password, _ in
                try await appState.importEncryptedVault(from: file.url, password: password)
            }
        }
    }

    /// Private keys exist only in the vault, so say plainly what an export would add.
    @ViewBuilder private var backupStatus: some View {
        let missing = appState.payload.namesMissingFromBackup
        if let last = appState.payload.lastBackupAt {
            Label(missing.isEmpty
                ? "上次导出：\(WorkspaceFormat.relative(last))，全部密钥都已包含在备份中。"
                : "上次导出：\(WorkspaceFormat.relative(last))。之后新增的 \(missing.count) 把密钥尚未备份：\(missing.joined(separator: "、"))",
                systemImage: missing.isEmpty ? "checkmark.circle" : "exclamationmark.circle")
                .font(.ksDetail)
                .foregroundStyle(missing.isEmpty ? Color.ksSuccess : Color.ksWarning)
        } else if !missing.isEmpty {
            Label("这个保险库还没有导出过备份。", systemImage: "exclamationmark.circle")
                .font(.ksDetail)
                .foregroundStyle(Color.ksWarning)
        }
    }

    private var backupForm: some View {
        WorkspaceSection(title: "创建加密备份") {
            Text("备份包含全部密钥、证书、主机和审批策略，可在另一台 Mac 上恢复。")
                .foregroundStyle(Color.ksMuted)
            backupStatus

            WorkspaceFieldGroup(title: "备份密码") {
                SecureField("至少 8 位", text: $exportPassword).workspaceTextInput()
                    .accessibilityLabel("备份密码")
            }
            PasswordStrengthLabel(password: exportPassword)
            WorkspaceFieldGroup(title: "确认备份密码") {
                SecureField("再次输入备份密码", text: $exportConfirm).workspaceTextInput()
                    .accessibilityLabel("确认备份密码")
            }
            if !exportConfirm.isEmpty, exportPassword != exportConfirm {
                WorkspaceErrorLabel(message: "两次输入的密码不一致")
            }

            if let exportError { Text(exportError).font(.ksDetail).foregroundStyle(Color.ksDanger) }
            Button("导出 .keysentry…", systemImage: "square.and.arrow.up", action: exportBackup)
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(exportPassword.count < 8 || exportPassword != exportConfirm || appState.isBusy)

            Divider().padding(.vertical, 6)

            WorkspaceSection(title: "合并现有备份") {
                Button("选择备份文件…", systemImage: "folder", action: chooseBackup)
                    .buttonStyle(WorkspaceButtonStyle())
                    .disabled(appState.isBusy)
                Text("也可以把 .keysentry 文件拖到此页，或在 Finder 中双击打开。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }
        }
    }

    private var openSSHForm: some View {
        WorkspaceSection(title: "导出 OpenSSH 私钥") {
            Text("选中密钥后，从「更多」导出加密私钥。导出的文件可用于 Linux 或其他 OpenSSH 客户端。")
                .foregroundStyle(Color.ksMuted)
            Button("前往密钥与证书", systemImage: "arrow.right") {
                appState.selectedSection = .keys
            }
            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
        }
    }

    private var passwordForm: some View {
        WorkspaceSection(title: "修改保险库主密码") {
            WorkspaceFieldGroup(title: "当前主密码") {
                SecureField("输入当前主密码", text: $currentMasterPassword).workspaceTextInput()
                    .accessibilityLabel("当前主密码")
            }
            WorkspaceFieldGroup(title: "新主密码") {
                SecureField("至少 8 位", text: $newMasterPassword).workspaceTextInput()
                    .accessibilityLabel("新主密码")
            }
            PasswordStrengthLabel(password: newMasterPassword)
            WorkspaceFieldGroup(title: "确认新主密码") {
                SecureField("再次输入新主密码", text: $confirmNewMasterPassword).workspaceTextInput()
                    .accessibilityLabel("确认新主密码")
            }
            if !confirmNewMasterPassword.isEmpty, newMasterPassword != confirmNewMasterPassword {
                WorkspaceErrorLabel(message: "两次输入的密码不一致")
            }
            Button("更新主密码") {
                let current = currentMasterPassword
                let next = newMasterPassword
                currentMasterPassword = ""
                newMasterPassword = ""
                confirmNewMasterPassword = ""
                appState.performWorkspaceTask { _ = await appState.changeMasterPassword(currentPassword: current, newPassword: next) }
            }
            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            .disabled(currentMasterPassword.isEmpty || newMasterPassword.count < 8
                || newMasterPassword != confirmNewMasterPassword || appState.isBusy)
        }
    }

    private func exportBackup() {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.keySentryBackup]
        panel.nameFieldStringValue = "KeySentry-Backup-\(Date().formatted(.iso8601.year().month().day())).keysentry"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try appState.store.validateExportDestination(url) }
        catch { exportError = error.localizedDescription; return }
        exportError = nil
        let password = exportPassword
        exportPassword = ""
        exportConfirm = ""
        appState.performWorkspaceTask { await appState.exportEncryptedVault(to: url, password: password) }
    }

    private func chooseBackup() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowedContentTypes = [.keySentryBackup]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        importFile = BackupFile(url: url)
    }
}
