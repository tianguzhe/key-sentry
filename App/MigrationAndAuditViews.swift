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
                            Text("在 ~/.ssh 中发现 \(localKeys.count) 个私钥文件。")
                                .foregroundStyle(Color.ksMuted)
                            ForEach(localKeys) { item in
                                localKeyRow(item)
                                Divider()
                            }

                            Toggle("同时导入 ~/.ssh/config 中已有 Host 并自动绑定对应密钥", isOn: $importExistingHosts)
                                .font(.ksDetail)

                            Button("迁入选中密钥并启用接管") {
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
                            Text(appState.isTakeoverEnabled ? "SSH 自动接管已启用" : "SSH 尚未载入托管配置，可在 Agent 设置里生成配置并复制 Include")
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
                        .background(Color.ksWarning.opacity(0.10), in: RoundedRectangle(cornerRadius: 9))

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
        if !comment.isEmpty && comment != item.fileName {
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
            isPresented: Binding(
                get: { findingPendingShred != nil },
                set: { if !$0 { findingPendingShred = nil } }
            )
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
        case .shredPlaintextFile(let item):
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
        case .none:
            EmptyView()
        }
    }
}

// MARK: - Signing Audit Log View

struct SigningAuditLogView: View {
    @Bindable var appState: AppState
    @State private var searchText = ""
    @State private var filter = OutcomeFilter.all
    @State private var expandedIDs: Set<UUID> = []
    @State private var exportError: String?
    @State private var hostDraft: AuditHostDraft?
    @State private var hostDraftReference: String?
    @FocusState private var focusedFilter: OutcomeFilter?

    private enum OutcomeFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case allowed = "已放行"
        case denied = "已拒绝"

        var id: Self { self }

        var icon: String {
            switch self {
            case .all: "list.bullet"
            case .allowed: "checkmark.circle"
            case .denied: "xmark.circle"
            }
        }

        var color: Color {
            switch self {
            case .all: .ksAccent
            case .allowed: .ksSuccess
            case .denied: .ksDanger
            }
        }

        func matches(_ decision: SigningDecision) -> Bool {
            switch self {
            case .all: true
            case .allowed: decision.wasAllowed
            case .denied: !decision.wasAllowed
            }
        }
    }

    private struct DayGroup: Identifiable {
        let day: Date
        let title: String
        let entries: [SigningAuditEntry]
        var id: Date { day }
    }

    private var searchedEntries: [SigningAuditEntry] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return appState.payload.auditLog }
        return appState.payload.auditLog.filter { entry in
            [
                entry.keyName,
                entry.keyFingerprint,
                entry.callerChain,
                entry.callerPath,
                entry.callerProcess,
                entry.parsedDetail.sourceDisplayName,
                entry.purpose?.label ?? "",
                entry.verifiedCaller?.label ?? "",
                entry.resolvedTargetHost ?? "",
                String(entry.callerPID),
            ].contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    private var headerSubtitle: String {
        let total = appState.payload.auditLog.count
        guard total > 0 else { return "查看最近 300 次 SSH Agent 签名请求。" }
        let calendar = Calendar.current
        let todayCount = appState.payload.auditLog.count { calendar.isDateInToday($0.timestamp) }
        if todayCount > 0 {
            return "共 \(total) 条记录 · 今日 \(todayCount) 次签名"
        }
        return "共 \(total) 条记录 · 最近 300 次 SSH Agent 签名"
    }

    private func groupedByDay(_ entries: [SigningAuditEntry]) -> [DayGroup] {
        let calendar = Calendar.current
        var order: [Date] = []
        var buckets: [Date: [SigningAuditEntry]] = [:]
        for entry in entries {
            let day = calendar.startOfDay(for: entry.timestamp)
            if buckets[day] == nil {
                order.append(day)
                buckets[day] = []
            }
            buckets[day]?.append(entry)
        }
        return order.compactMap { day in
            guard let items = buckets[day] else { return nil }
            return DayGroup(day: day, title: Self.daySectionTitle(for: day, calendar: calendar), entries: items)
        }
    }

    private static func daySectionTitle(for day: Date, calendar: Calendar) -> String {
        let monthDay = day.formatted(.dateTime.month().day())
        if calendar.isDateInToday(day) {
            return "今天 · \(monthDay)"
        }
        if calendar.isDateInYesterday(day) {
            return "昨天 · \(monthDay)"
        }
        if calendar.isDate(day, equalTo: Date(), toGranularity: .year) {
            return monthDay
        }
        return day.formatted(.dateTime.year().month().day())
    }

    var body: some View {
        let matches = searchedEntries
        let entries = matches.filter { filter.matches($0.decision) }
        let groups = groupedByDay(entries)
        let visibleExpanded = expandedIDs.intersection(Set(entries.map(\.id)))

        VStack(spacing: 0) {
            WorkspacePageHeader(title: "签名记录", subtitle: headerSubtitle) {
                Menu {
                    Button("CSV…") { export(entries, as: .csv) }
                    Button("JSON…") { export(entries, as: .json) }
                } label: {
                    Label("导出筛选结果", systemImage: "square.and.arrow.up")
                }
                .disabled(entries.isEmpty)
                if !visibleExpanded.isEmpty {
                    Button {
                        withAnimation(.snappy(duration: 0.2)) {
                            expandedIDs.removeAll()
                        }
                    } label: {
                        Label("收起全部", systemImage: "rectangle.compress.vertical")
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }

            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    WorkspaceSearchField(prompt: "搜索软件、密钥、主机或仓库", query: $searchText)
                        .frame(maxWidth: 340)
                    Spacer(minLength: 8)
                    outcomeFilters(for: matches)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)

                Rectangle().fill(Color.ksLine).frame(height: 1)

                if entries.isEmpty {
                    let empty = appState.payload.auditLog.isEmpty
                    WorkspaceEmptyState(title: empty ? "暂无签名记录" : "没有匹配的记录",
                                        detail: empty ? "SSH 或 Git 通过 KeySentry Agent 签名后，结果会显示在这里。" : "可以清除搜索词或切换结果筛选。",
                                        icon: "list.bullet.rectangle") {}
                } else {
                    ScrollView {
                        LazyVStack(spacing: 0, pinnedViews: [.sectionHeaders]) {
                            ForEach(groups) { group in
                                Section {
                                    ForEach(group.entries) { entry in
                                        let isExpanded = expandedIDs.contains(entry.id)
                                        let draft = isExpanded ? appState.payload.hostDraft(from: entry, defaultUser: NSUserName()) : nil
                                        let keyExists = entry.keyID.map { id in
                                            appState.payload.keys.contains { $0.id == id }
                                        } ?? false

                                        AuditLogEntryRow(
                                            entry: entry,
                                            isExpanded: isExpanded,
                                            canInspectKey: keyExists,
                                            onToggle: {
                                                withAnimation(.snappy(duration: 0.2)) {
                                                    if isExpanded {
                                                        expandedIDs.remove(entry.id)
                                                    } else {
                                                        expandedIDs.insert(entry.id)
                                                    }
                                                }
                                            },
                                            onInspectKey: {
                                                guard let keyID = entry.keyID else { return }
                                                appState.selectedKeyID = keyID
                                                appState.selectedSection = .keys
                                            },
                                            onAddHost: draft.map { candidate in
                                                {
                                                    appState.noteVaultActivity()
                                                    let reference = entry.usesDefaultSSHConfig == true
                                                        ? SSHConfigManager.approvalHost(for: candidate.originalHost, allowLiteralDestination: true) : nil
                                                    let original = "原记录中的目标为 \(candidate.originalHost)。"
                                                    hostDraftReference = original + (reference.map {
                                                        "当前 SSH 配置参考 \($0.hostName)（端口 \($0.port)）。请核对后填写。"
                                                    } ?? "请根据原连接核对并填写服务器地址和端口。")
                                                    hostDraft = candidate
                                                }
                                            }
                                        )

                                        if entry.id != group.entries.last?.id {
                                            Divider()
                                                .padding(.leading, 58)
                                        }
                                    }
                                } header: {
                                    dayHeader(title: group.title, count: group.entries.count)
                                }
                            }
                        }
                        .padding(.bottom, 6)
                    }
                }
            }
            .workspaceSurface(cornerRadius: 10)
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .padding(.bottom, WorkspaceMetrics.pageBottomInset)
        }
        .alert("无法导出签名记录", isPresented: Binding(
            get: { exportError != nil }, set: { if !$0 { exportError = nil } }
        )) {
            Button("好", role: .cancel) {}
        } message: {
            Text(exportError ?? "")
        }
        .sheet(item: $hostDraft) { host in
            EditHostSheet(appState: appState, existing: nil, defaultKeyID: host.keyID,
                          prefill: (host.alias, host.hostName, host.user, host.port),
                          draftHint: hostDraftReference ?? "请根据原连接核对并填写服务器地址和端口。")
        }
    }

    private func export(_ entries: [SigningAuditEntry], as format: SigningAuditExport) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [format == .csv ? .commaSeparatedText : .json]
        panel.nameFieldStringValue = "KeySentry-签名记录.\(format.rawValue)"
        guard panel.runModal() == .OK, let url = panel.url, appState.isUnlocked else { return }
        do {
            try appState.exportSigningAudit(entries, as: format, to: url)
        } catch {
            exportError = error.localizedDescription
        }
    }

    private func dayHeader(title: String, count: Int) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text(title)
                    .font(.ksDetail.weight(.semibold))
                    .foregroundStyle(Color.ksMuted)
                Spacer()
                Text("\(count) 条")
                    .font(.ksDetail.monospacedDigit())
                    .foregroundStyle(Color.ksMuted.opacity(0.85))
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 7)
            .background(Color.ksInset)

            Rectangle()
                .fill(Color.ksLine.opacity(0.6))
                .frame(height: 1)
        }
    }

    private func outcomeFilters(for entries: [SigningAuditEntry]) -> some View {
        HStack(spacing: 3) {
            ForEach(OutcomeFilter.allCases) { option in
                let selected = option == filter
                let count = entries.count(where: { option.matches($0.decision) })
                Button {
                    filter = option
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: option.icon)
                            .foregroundStyle(option.color)
                            .accessibilityHidden(true)
                        Text(option.rawValue)
                            .font(.ksBody.weight(selected ? .semibold : .medium))
                            .foregroundStyle(selected ? Color.ksAccent : .ksInk)
                        Text(count.formatted())
                            .font(.ksDetail.weight(.medium).monospacedDigit())
                            .foregroundStyle(selected ? Color.ksAccent : .ksMuted)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .background(Color.ksSurface, in: Capsule())
                    }
                    .padding(.horizontal, 7)
                    .frame(minHeight: 29)
                }
                .buttonStyle(WorkspaceSelectionStyle(selected: selected))
                .focused($focusedFilter, equals: option)
                .accessibilityLabel("\(option.rawValue)，\(count) 条")
                .accessibilityAddTraits(selected ? [.isSelected] : [])
            }
        }
        .padding(3)
        .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 9))
        .fixedSize()
        .accessibilityElement(children: .contain)
        .accessibilityLabel("按签名结果筛选")
        .onMoveCommand { direction in
            guard direction == .left || direction == .right,
                  let focusedFilter,
                  let index = OutcomeFilter.allCases.firstIndex(of: focusedFilter) else { return }
            let next = index + (direction == .right ? 1 : -1)
            guard OutcomeFilter.allCases.indices.contains(next) else { return }
            let option = OutcomeFilter.allCases[next]
            self.focusedFilter = option
            filter = option
        }
    }
}

private struct AuditLogEntryRow: View {
    let entry: SigningAuditEntry
    let isExpanded: Bool
    let canInspectKey: Bool
    let onToggle: () -> Void
    let onInspectKey: () -> Void
    let onAddHost: (() -> Void)?

    @State private var isHovered = false
    @State private var copiedField: String?

    private var detail: SigningAuditDetail { entry.parsedDetail }

    private var actionTitle: String {
        detail.actionKind.shortTitle
    }

    private var statusColor: Color {
        entry.decision.wasAllowed ? .ksSuccess : .ksDanger
    }

    private var iconTint: Color {
        if !entry.decision.wasAllowed || detail.isForwarded { return .ksDanger }
        return .ksAccent
    }

    private var badgeIcon: String {
        detail.isForwarded ? "exclamationmark.shield" : detail.actionKind.icon
    }

    private var shortTimeText: String {
        WorkspaceFormat.time(entry.timestamp, includingSeconds: true)
    }

    private var fullTimestampText: String {
        entry.timestamp.formatted(date: .abbreviated, time: .standard)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: onToggle) {
                HStack(spacing: 12) {
                    WorkspaceSigningSource(name: detail.sourceDisplayName)

                    Image(systemName: badgeIcon)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(iconTint)
                        .frame(width: 30, height: 30)
                        .background(iconTint.opacity(0.11), in: RoundedRectangle(cornerRadius: 7))
                        .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(actionTitle)
                                .font(.ksBody.weight(.semibold))
                                .foregroundStyle(Color.ksInk)
                                .fixedSize()

                            if let target = detail.primaryTarget {
                                Text(verbatim: target)
                                    .font(.ksBody)
                                    .foregroundStyle(Color.ksInk.opacity(0.78))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }

                            if detail.isForwarded {
                                Text("Agent 转发")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(Color.ksDanger)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.ksDanger.opacity(0.12), in: Capsule())
                                    .fixedSize()
                            }
                        }

                        HStack(spacing: 5) {
                            Image(systemName: "key.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(Color.ksMuted.opacity(0.8))
                                .accessibilityHidden(true)
                            Text(verbatim: entry.keyName)
                                .font(.ksDetail.weight(.medium))
                                .foregroundStyle(Color.ksMuted)
                            if detail.repository != nil, let host = detail.targetHost, !host.isEmpty {
                                Text("·")
                                    .foregroundStyle(Color.ksMuted.opacity(0.55))
                                Text(verbatim: host)
                                    .foregroundStyle(Color.ksMuted)
                            }
                        }
                        .font(.ksDetail)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    HStack(spacing: 12) {
                        WorkspacePill(
                            title: entry.decision.shortLabel,
                            icon: entry.decision.wasAllowed ? "checkmark.circle" : "xmark.circle",
                            color: statusColor
                        )
                        .fixedSize()

                        Text(shortTimeText)
                            .font(.ksDetail.monospacedDigit())
                            .foregroundStyle(Color.ksMuted)
                            .frame(minWidth: 56, alignment: .trailing)
                            .help(fullTimestampText)

                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(Color.ksMuted.opacity(isHovered || isExpanded ? 0.95 : 0.55))
                            .rotationEffect(.degrees(isExpanded ? 90 : 0))
                            .frame(width: 12)
                            .accessibilityHidden(true)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .background(rowBackground)
            .onHover { isHovered = $0 }
            .accessibilityLabel("来源 \(detail.sourceDisplayName)，\(actionTitle)，\(detail.primaryTarget ?? "")，密钥 \(entry.keyName)，\(entry.decision.shortLabel)，\(fullTimestampText)")
            .accessibilityHint(isExpanded ? "点击收起详细信息" : "点击展开详细信息")

            if isExpanded {
                expandedDetailCard
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
    }

    private var rowBackground: Color {
        if isExpanded { return Color.ksSelection.opacity(0.24) }
        if isHovered { return Color.ksInset.opacity(0.6) }
        return .clear
    }

    private var expandedDetailCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            if detail.isForwarded {
                HStack(spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Color.ksDanger)
                    Text("此签名请求通过远端 SSH Agent 转发渠道发起。")
                        .font(.ksDetail.weight(.medium))
                        .foregroundStyle(Color.ksDanger)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.ksDanger.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            }

            AuditDetailField(label: "完整结果") {
                HStack(spacing: 8) {
                    Text(entry.decision.label)
                        .font(.ksBody.weight(.medium))
                        .foregroundStyle(statusColor)
                    Text("·")
                        .foregroundStyle(Color.ksMuted.opacity(0.5))
                    Text(fullTimestampText)
                        .font(.ksDetail.monospacedDigit())
                        .foregroundStyle(Color.ksMuted)
                }
            }

            if let purpose = entry.purpose {
                AuditDetailField(label: "签名用途") { Text(purpose.label).font(.ksBody) }
                AuditDetailField(label: "调用方代码签名") {
                    Text(entry.verifiedCaller?.label ?? "身份未验证").font(.ksDetail)
                }
            }

            AuditDetailField(label: "使用密钥") {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(verbatim: entry.keyName)
                            .font(.ksBody.weight(.semibold))
                            .foregroundStyle(Color.ksInk)
                        if canInspectKey {
                            Button {
                                onInspectKey()
                            } label: {
                                Label("定位密钥", systemImage: "arrow.up.right.square")
                                    .font(.ksDetail.weight(.medium))
                                    .foregroundStyle(Color.ksAccent)
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    if !entry.keyFingerprint.isEmpty {
                        copyableMonoLine(entry.keyFingerprint, fieldKey: "keyFP")
                    }
                }
            }

            if detail.targetHost != nil || detail.repository != nil || detail.operationDetail != nil {
                AuditDetailField(label: "访问目标") {
                    VStack(alignment: .leading, spacing: 4) {
                        if let host = detail.targetHost, !host.isEmpty {
                            Text(verbatim: host)
                                .font(.ksMono)
                                .foregroundStyle(Color.ksInk)
                        }
                        if let repo = detail.repository, !repo.isEmpty {
                            HStack(spacing: 6) {
                                Text("仓库")
                                    .font(.ksDetail)
                                    .foregroundStyle(Color.ksMuted)
                                Text(verbatim: repo)
                                    .font(.ksMono)
                                    .foregroundStyle(Color.ksInk)
                            }
                        }
                        if let op = detail.operationDetail, !op.isEmpty {
                            Text(verbatim: op)
                                .font(.ksMono)
                                .foregroundStyle(Color.ksMuted)
                        }
                        if let onAddHost {
                            Button("添加为主机…", systemImage: "plus", action: onAddHost)
                                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                                .help("核对签名记录中的地址后再保存")
                        }
                    }
                }
            }

            if let hostFP = detail.hostKeyFingerprint, !hostFP.isEmpty {
                AuditDetailField(label: "主机校验") {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("已验证会话主机密钥", systemImage: "checkmark.shield")
                            .font(.ksDetail.weight(.medium))
                            .foregroundStyle(Color.ksSuccess)
                        copyableMonoLine(hostFP, fieldKey: "hostFP")
                    }
                }
            }

            AuditDetailField(label: "发起进程") {
                let orderedChain = Array(detail.processChain.reversed())
                AuditTagFlowLayout(spacing: 5, lineSpacing: 5) {
                    ForEach(Array(orderedChain.enumerated()), id: \.offset) { idx, proc in
                        HStack(spacing: 4) {
                            Text(verbatim: proc)
                                .font(.ksDetail.weight(idx == orderedChain.count - 1 ? .semibold : .regular))
                                .foregroundStyle(idx == orderedChain.count - 1 ? Color.ksInk : Color.ksMuted)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(
                                    idx == orderedChain.count - 1 ? Color.ksSurface : Color.ksInset,
                                    in: RoundedRectangle(cornerRadius: 5)
                                )
                                .overlay {
                                    RoundedRectangle(cornerRadius: 5)
                                        .strokeBorder(Color.ksLine.opacity(0.75))
                                        .allowsHitTesting(false)
                                }
                            if idx < orderedChain.count - 1 {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 8, weight: .semibold))
                                    .foregroundStyle(Color.ksMuted.opacity(0.6))
                                    .accessibilityHidden(true)
                            }
                        }
                    }

                    Text("PID \(entry.callerPID.formatted(.number.grouping(.never)))")
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(Color.ksMuted)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.ksInset.opacity(0.8), in: Capsule())
                }
            }

            if let command = detail.commandLine {
                AuditDetailField(label: "完整命令") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(alignment: .top, spacing: 8) {
                            Text(verbatim: command)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(Color.ksInk)
                                .lineSpacing(3)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            copyButton(value: command, fieldKey: "cmd")
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(Color.ksSurface, in: RoundedRectangle(cornerRadius: 6))
                        .overlay {
                            RoundedRectangle(cornerRadius: 6)
                                .strokeBorder(Color.ksLine.opacity(0.85))
                                .allowsHitTesting(false)
                        }
                    }
                }
            }
        }
        .textSelection(.enabled)
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.ksCanvas, in: RoundedRectangle(cornerRadius: 8))
        .overlay {
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.ksLine)
                .allowsHitTesting(false)
        }
        .padding(.leading, 58)
        .padding(.trailing, 16)
        .padding(.top, 2)
        .padding(.bottom, 12)
        .background(Color.ksSelection.opacity(0.10))
    }

    private func copyableMonoLine(_ value: String, fieldKey: String) -> some View {
        HStack(spacing: 6) {
            Text(verbatim: value)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(Color.ksMuted)
                .lineLimit(1)
                .truncationMode(.middle)
            copyButton(value: value, fieldKey: fieldKey)
        }
    }

    private func copyButton(value: String, fieldKey: String) -> some View {
        let isCopied = copiedField == fieldKey
        return Button {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(value, forType: .string)
            copiedField = fieldKey
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                if copiedField == fieldKey {
                    copiedField = nil
                }
            }
        } label: {
            HStack(spacing: 3) {
                Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 10, weight: .medium))
                if isCopied {
                    Text("已复制")
                        .font(.system(size: 11, weight: .medium))
                }
            }
            .foregroundStyle(isCopied ? Color.ksSuccess : Color.ksMuted)
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .background(Color.ksInset.opacity(0.9), in: RoundedRectangle(cornerRadius: 5))
        }
        .buttonStyle(.plain)
        .help("复制")
    }
}

private struct AuditDetailField<Content: View>: View {
    let label: String
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .frame(width: 64, alignment: .leading)
                .fixedSize(horizontal: true, vertical: false)
            content
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct AuditTagFlowLayout: Layout {
    var spacing: CGFloat = 6
    var lineSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > maxWidth {
                x = 0
                y += rowHeight + lineSpacing
                rowHeight = 0
            }
            usedWidth = max(usedWidth, x + size.width)
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
        return CGSize(width: usedWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + lineSpacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
    }
}

extension SigningDecision {
    var wasAllowed: Bool {
        switch self {
        case .approvedOnce, .approvedCached, .approvedAuto: true
        case .deniedByUser, .timedOut, .clientDisconnected, .deniedPolicyChanged, .deniedLocked, .deniedSessionBinding, .failed: false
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
        .sheet(item: $importFile) { file in
            BackupPasswordSheet(file: file.url, restoring: false) { password, _ in
                try await appState.importEncryptedVault(from: file.url, password: password)
            }
        }
    }

    private var backupForm: some View {
        WorkspaceSection(title: "创建加密备份") {
            Text("备份包含全部密钥、证书、主机和审批策略，可在另一台 Mac 上恢复。")
                .foregroundStyle(Color.ksMuted)

            WorkspaceFieldGroup(title: "备份密码") {
                SecureField("至少 8 位", text: $exportPassword).workspaceTextInput()
                    .accessibilityLabel("备份密码")
            }
            WorkspaceFieldGroup(title: "确认备份密码") {
                SecureField("再次输入备份密码", text: $exportConfirm).workspaceTextInput()
                    .accessibilityLabel("确认备份密码")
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
            WorkspaceFieldGroup(title: "确认新主密码") {
                SecureField("再次输入新主密码", text: $confirmNewMasterPassword).workspaceTextInput()
                    .accessibilityLabel("确认新主密码")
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
        guard panel.runModal() == .OK, let url = panel.url else { return }
        importFile = BackupFile(url: url)
    }
}

// MARK: - Git Hosting & Arbitrary SSH Connectivity Test Sheet

struct ConnectivityTestSheet: View {
    @Bindable var appState: AppState
    let initialKeyID: UUID?
    @Environment(\.dismiss) private var dismiss

    @State private var chosenHost: KnownHostTarget?
    @State private var selectedAlias: String?
    @State private var selectedKeyID: UUID? = nil // nil = 自动匹配保险库密钥
    @State private var showKnownHosts = false
    @State private var user = NSUserName()
    @State private var host = ""
    @State private var port: String = "22"
    @State private var localError: String?
    @State private var savedTakeover = false
    @State private var pendingConfigSync = false
    @State private var isTesting: Bool = false
    @State private var lastResult: SSHConnectivityResult?

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            WorkspaceSheetHeader(title: "测试 SSH 连接", icon: "network")

            HStack(alignment: .top, spacing: 12) {
                WorkspaceFieldGroup(title: "主机") {
                    TextField("域名或 IP 地址", text: $host)
                        .workspaceTextInput()
                        .accessibilityLabel("主机")
                }

                Button("已记录主机…", systemImage: "clock") { showKnownHosts = true }
                    .buttonStyle(WorkspaceButtonStyle())
                    .padding(.top, 24)
            }
            .disabled(isTesting)

            HStack(spacing: 12) {
                WorkspaceFieldGroup(title: "用户名") {
                    TextField("例如 git", text: $user).workspaceTextInput()
                        .accessibilityLabel("用户名")
                }
                WorkspaceFieldGroup(title: "端口") {
                    TextField("22", text: $port).workspaceTextInput()
                        .accessibilityLabel("端口")
                }
                .frame(width: 86)
            }
            .disabled(isTesting)

            WorkspaceFieldGroup(title: "签名密钥") {
                Picker("签名密钥", selection: $selectedKeyID) {
                    Text("自动匹配").tag(UUID?.none)
                    Divider()
                    ForEach(appState.payload.keys) { key in
                        Text("\(key.name) · \(key.algorithm.displayName)").tag(UUID?.some(key.id))
                    }
                }
                .labelsHidden()
                .controlSize(.large)
                .disabled(isTesting)
            }

            if let localError {
                Label(localError, systemImage: "exclamationmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksDanger)
            }

            if let result = lastResult {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Image(systemName: result.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(result.succeeded ? Color.ksSuccess : .ksDanger)
                        Text(result.summary)
                            .font(.ksLabel)
                            .foregroundStyle(result.succeeded ? Color.ksSuccess : .ksDanger)
                    }
                    if result.preAuthenticationFailure == .hostIdentity, let target = connectionTarget {
                        HostFingerprintCheckButton(endpoint: KnownHostEndpoint(host: target.hostName, port: target.port))
                    }
                    if !result.rawOutput.isEmpty {
                        ScrollView {
                            Text(result.rawOutput)
                                .font(.ksMono)
                                .textSelection(.enabled)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(height: 104)
                        .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 6))
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((result.succeeded ? Color.ksSuccess : Color.ksDanger).opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if let target = connectionTarget, lastResult?.succeeded == true,
               appState.payload.matchingHosts(for: target).count > 1, chosenHost?.alias == nil {
                Picker("接管别名", selection: $selectedAlias) {
                    Text("请选择…").tag(String?.none)
                    ForEach(appState.payload.matchingHosts(for: target)) { host in
                        Text(host.alias).tag(Optional(host.alias))
                    }
                }
                .onChange(of: selectedAlias) { savedTakeover = false; pendingConfigSync = false; localError = nil }
            }

            WorkspaceSheetFooter {
                if let result = lastResult, result.succeeded,
                   let keyID = result.matchedKeyID, let target = connectionTarget {
                    let alias = chosenHost?.alias ?? selectedAlias
                    let resolved = try? appState.payload.takeoverHost(for: target, selectedAlias: alias)
                    Button(pendingConfigSync ? "重试同步" : (savedTakeover ? "已启用接管" : "为「\(resolved?.alias ?? alias ?? target.alias)」启用接管")) {
                        if pendingConfigSync {
                            appState.performWorkspaceTask {
                                savedTakeover = await appState.retryConfigSync()
                                pendingConfigSync = !savedTakeover
                                localError = appState.configSyncError
                            }
                        } else { enableTakeover(for: target, keyID: keyID) }
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .disabled(savedTakeover || appState.isBusy || (alias == nil && appState.payload.matchingHosts(for: target).count > 1))
                }

                Spacer()

                Button("关闭") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)

                Button {
                    runTest()
                } label: {
                    if isTesting {
                        ProgressView().controlSize(.small)
                        Text("正在测试…")
                    } else {
                        Text("测试连接")
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(appState.payload.keys.isEmpty || connectionTarget == nil || isTesting)
            }
        }
        .padding(24)
        .frame(width: 536)
        .background(Color.ksSurface)
        .onAppear { selectedKeyID = initialKeyID }
        .onChange(of: host) { endpointChanged() }
        .onChange(of: user) { endpointChanged() }
        .onChange(of: port) { endpointChanged() }
        .onChange(of: selectedKeyID) { invalidateResult() }
        .sheet(isPresented: $showKnownHosts) {
            KnownHostPicker(onChoose: applyKnownTarget)
        }
    }

    private var connectionTarget: ManagedHost? {
        let address = host.trimmingCharacters(in: .whitespaces)
        let username = user.trimmingCharacters(in: .whitespaces)
        guard let portNumber = Int(port.trimmingCharacters(in: .whitespaces)) else { return nil }
        let target = ManagedHost(alias: address, hostName: address, user: username, port: portNumber)
        guard (try? target.validate()) != nil else { return nil }
        return target
    }

    private func applyKnownTarget(_ target: KnownHostTarget) {
        chosenHost = target
        selectedAlias = nil
        invalidateResult()
        user = target.user
        host = target.host
        port = String(target.port)
    }

    private func endpointChanged() {
        if let choice = chosenHost, choice.host != host || choice.user != user || choice.port != Int(port) {
            chosenHost = nil
        }
        selectedAlias = nil
        invalidateResult()
    }

    private func invalidateResult() {
        lastResult = nil
        savedTakeover = false
        pendingConfigSync = false
        localError = nil
    }

    private func enableTakeover(for target: ManagedHost, keyID: UUID) {
        var savedHost: ManagedHost
        do { savedHost = try appState.payload.takeoverHost(for: target, selectedAlias: chosenHost?.alias ?? selectedAlias) }
        catch { localError = error.localizedDescription; return }
        savedHost.keyID = keyID
        appState.performWorkspaceTask {
            switch await appState.upsertHost(savedHost, enableTakeover: true) {
            case .saved: savedTakeover = true
            case .savedPendingSync(let reason):
                pendingConfigSync = true
                localError = "主机已保存到保险库。\(reason)"
            case .failed(let message): localError = message
            }
        }
    }

    private func runTest() {
        let key = selectedKeyID.flatMap { id in appState.payload.keys.first(where: { $0.id == id }) }
        guard let target = connectionTarget else { return }
        let alias = chosenHost?.alias ?? selectedAlias
        let isGit = target.user == "git"
        isTesting = true
        lastResult = nil
        appState.performWorkspaceTask {
            let res = await appState.testKeyConnectivity(key: key, user: target.user, host: target.hostName,
                                                        port: target.port, isGitService: isGit, configurationAlias: alias)
            if res.target == connectionTarget.map({ "\($0.user)@\($0.hostName):\($0.port)" })
                && key?.id == selectedKeyID {
                lastResult = res
            }
            isTesting = false
        }
    }
}

struct KnownHostPicker: View {
    var onChoose: (KnownHostTarget) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var targets: [KnownHostTarget] = []
    @State private var query = ""
    @State private var selection: KnownHostTarget.ID?
    @State private var pendingRemoval: KnownHostTarget?
    @State private var error: String?
    @State private var status: String?
    @State private var isRemoving = false

    private var filteredTargets: [KnownHostTarget] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return targets }
        return targets.filter { $0.address.localizedCaseInsensitiveContains(term) || $0.user.localizedCaseInsensitiveContains(term) || ($0.alias?.localizedCaseInsensitiveContains(term) ?? false) }
    }

    private static let rowHeight: CGFloat = 38

    private var listHeight: CGFloat {
        let visibleRows = min(targets.count, 6)
        return visibleRows == 0 ? 180 : CGFloat(visibleRows) * Self.rowHeight + CGFloat(visibleRows - 1) * 3 + 16
    }

    private var selectedTarget: KnownHostTarget? {
        filteredTargets.first { $0.id == selection }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "已记录主机", icon: "clock", detail: "~/.ssh/known_hosts")
            if !targets.isEmpty {
                WorkspaceSearchField(prompt: "搜索主机或用户名", query: $query)
            }

            Group {
                if targets.isEmpty {
                    WorkspaceEmptyState(title: "暂无主机记录", detail: "建立 SSH 连接后，保存过主机密钥的地址会显示在这里。", icon: "server.rack") {}
                } else if filteredTargets.isEmpty {
                    WorkspaceEmptyState(title: "没有匹配的主机", detail: "试试域名、IP 地址或用户名。", icon: "magnifyingglass") {}
                } else {
                    WorkspaceRecordList(records: filteredTargets, selection: $selection) { target, selected, select in
                        Button(action: select) {
                            HStack(spacing: 9) {
                                Image(systemName: "server.rack")
                                    .foregroundStyle(selected ? Color.ksAccent : Color.ksMuted)
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading) {
                                    Text(verbatim: target.alias ?? target.host).font(.ksLabel)
                                    Text(verbatim: "\(target.user)@\(target.address)").font(.ksDetail)
                                }
                                .lineLimit(1).truncationMode(.middle)
                                Spacer(minLength: 3)
                            }
                            .padding(.horizontal, 10)
                            .frame(height: Self.rowHeight)
                        }
                        .accessibilityAddTraits(selected ? [.isSelected] : [])
                    }
                }
            }
            .frame(height: listHeight)
            .workspaceSurface(cornerRadius: 8)

            if let error {
                Label(error, systemImage: "exclamationmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksDanger)
            } else if let status {
                Label(status, systemImage: "checkmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksSuccess)
            }

            WorkspaceSheetFooter {
                Button("删除记录…", role: .destructive) { pendingRemoval = selectedTarget }
                    .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                    .disabled(selectedTarget == nil || isRemoving)
                Spacer()
                Button("关闭") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("使用此主机") {
                    if let target = selectedTarget {
                        onChoose(target)
                        dismiss()
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(selectedTarget == nil)
            }
        }
        .padding(24)
        .frame(width: 508)
        .background(Color.ksSurface)
        .onAppear { refresh() }
        .alert("删除主机记录？", isPresented: Binding(
            get: { pendingRemoval != nil },
            set: { if !$0 { pendingRemoval = nil } }
        ), presenting: pendingRemoval) { target in
            Button("删除", role: .destructive) { Task { await delete(target) } }
            Button("取消", role: .cancel) {}
        } message: { target in
            Text("将从 ~/.ssh/known_hosts 移除 \(target.address) 已保存的主机密钥。此操作影响该地址和端口上的所有账号。删除前会备份原文件。")
        }
    }

    private func refresh() {
        targets = RemoteSSHTools.discoverKnownHostTargets(includeConfigOnlyTargets: false)
        if let selection, !targets.contains(where: { $0.id == selection }) { self.selection = nil }
    }

    private func delete(_ target: KnownHostTarget) async {
        guard !isRemoving else { return }
        isRemoving = true
        defer { isRemoving = false }
        status = nil
        error = nil
        do {
            let removed = try await Task.detached(priority: .utility) {
                try RemoteSSHTools.removeKnownHost(target, backupDirectory: KnownHostsFile.backupDirectory)
            }.value
            if removed {
                status = "已删除 \(target.address) 的主机记录"
            } else {
                status = "这条主机记录已被移除"
            }
        } catch {
            self.error = error.localizedDescription
        }
        refresh()
    }
}

// MARK: - Process-Aware Signing Approval Modal

struct SigningApprovalModal: View {
    let request: SigningApprovalRequest
    let appState: AppState
    var configuredHost: ParsedSSHHostEntry? = nil
    var arrowCenterX: CGFloat = 215
    let onResolve: (SigningApprovalOutcome) -> Void

    private var caller: AgentCallerInfo { request.caller }

    private var heading: (title: String, detail: String, icon: String) {
        if caller.isForwarded { return ("转发的 SSH 签名请求", "请求来自远端服务器", "exclamationmark.shield") }
        switch caller.signingPurpose {
        case .gitSignature: return (caller.signingPurpose.label, "Git · SSH 签名", "signature")
        case .fileSignature: return (caller.signingPurpose.label, "SSH · 文件签名", "doc.badge.checkmark")
        case .other: return (caller.signingPurpose.label, "使用下方密钥签名", "key")
        case .sshLogin: break
        }
        switch caller.requestKind {
        case .gitPush: return ("推送代码", "Git · git push", "arrow.up.right")
        case .gitFetch: return ("读取 Git 仓库", "Git · clone / pull / fetch", "arrow.down.left")
        case .gitTest: return ("测试 Git SSH 连接", "Git · SSH 认证", "link")
        case .git: return ("访问 Git 仓库", "Git · SSH 认证", "point.3.connected.trianglepath.dotted")
        case .login: return ("登录 SSH 主机", "服务器登录", "server.rack")
        case .remoteCommand: return ("执行远端命令", "SSH · 服务器", "terminal")
        case .transfer: return ("传输文件", "SSH · SCP / SFTP / rsync", "arrow.left.arrow.right")
        case .unknown: return ("登录 SSH 主机", "SSH 公钥认证", "server.rack")
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 8) {
                WorkspaceSheetHeader(title: heading.title, icon: heading.icon, detail: heading.detail)
                Spacer(minLength: 4)
                Button {
                    onResolve(.deny)
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Color.ksMuted)
                        .frame(width: 22, height: 22)
                        .background(Color.ksInset.opacity(0.75), in: Circle())
                }
                .buttonStyle(.plain)
                .help("拒绝并关闭")
            }

            if caller.isForwarded {
                Label("只有在预期从远端服务器继续跳转时，才批准此请求。", systemImage: "exclamationmark.triangle.fill")
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksDanger)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.ksDanger.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
            }

            requestSummary

            DisclosureGroup("请求详情") {
                ScrollView {
                    technicalDetails
                }
                .frame(height: 156)
            }
            .font(.ksDetail)

            WorkspaceSheetFooter {
                Button("拒绝", role: .destructive) { onResolve(.deny) }
                    .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                    .keyboardShortcut(.cancelAction)

                Spacer(minLength: 8)

                if case .approveForMinutes(let minutes) = request.policy {
                    Button("放行 \(minutes) 分钟") { onResolve(.approveForMinutes(minutes)) }
                        .buttonStyle(WorkspaceButtonStyle())
                }

                // A Return key intended for Terminal must never approve a signature.
                Button("批准本次") { onResolve(.approveOnce) }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            }
        }
        .padding(18)
        .padding(.top, 9)
        .frame(width: 430)
        .background(
            PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX)
                .fill(Color.ksSurface)
        )
        .overlay(
            PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX)
                .stroke(Color.ksLine.opacity(0.95), lineWidth: 1)
        )
        .clipShape(PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX))
    }

    private var requestSummary: some View {
        VStack(alignment: .leading, spacing: 10) {
            summaryField("签名用途", value: caller.signingPurpose.label)
            summaryField(caller.isForwarded ? "本机转发进程" : "调用进程", value: caller.processName)
            if let identity = caller.verifiedIdentity {
                summaryField("已验证代码签名", value: identity.label)
            } else {
                Label("调用方身份未验证 · 仅可批准本次", systemImage: "exclamationmark.shield")
                    .font(.ksDetail.weight(.medium))
                    .foregroundStyle(Color.ksWarning)
            }
            if appState.queuedApprovalCount > 1 {
                Text("另有 \(appState.queuedApprovalCount - 1) 个请求等待审批")
                    .font(.ksDetail).foregroundStyle(Color.ksMuted)
            }
            switch caller.signingPurpose == .sshLogin ? caller.requestKind : .unknown {
            case .gitPush, .gitFetch, .gitTest, .git:
                if !caller.targetDetail.isEmpty {
                    let repo = caller.targetDetail.hasPrefix("仓库：") ? String(caller.targetDetail.dropFirst(3)) : caller.targetDetail
                    summaryField("仓库", value: repo)
                }
                if let route = caller.matchedGitRoute, !route.isEmpty {
                    summaryField("路径路由", value: route, note: "自动选键")
                }
                if !caller.targetHost.isEmpty {
                    summaryField("Git 目标", value: caller.targetHost, note: "来自命令行")
                }
            case .login, .remoteCommand, .transfer:
                if let host = configuredHost {
                    summaryField("主机别名", value: host.alias, note: "本地 SSH 配置")
                    let port = caller.requestedPort ?? host.port
                    let user = caller.signingUser ?? host.user
                    let address = host.hostName.contains(":") ? "[\(host.hostName)]" : host.hostName
                    summaryField("配置中的登录地址", value: "\(user)@\(address):\(port)")
                } else if !caller.targetHost.isEmpty {
                    summaryField("SSH 目标", value: caller.targetHost, note: "来自命令行")
                }
            case .unknown:
                if caller.signingPurpose == .sshLogin, !caller.targetHost.isEmpty {
                    summaryField("SSH 目标", value: caller.targetHost, note: "来自命令行")
                }
            }

            Divider()
            ApprovalValue(label: "签名密钥") {
                HStack(spacing: 7) {
                    Text(verbatim: request.keyName)
                        .font(.ksLabel)
                    Text(request.keyAlgorithm)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
                .lineLimit(2)
            }

            if !caller.boundHostKeyFingerprint.isEmpty {
                ApprovalValue(label: "主机校验") {
                    VStack(alignment: .leading, spacing: 3) {
                        Label("会话已绑定主机密钥", systemImage: "checkmark.shield")
                        Text(verbatim: caller.boundHostKeyFingerprint).font(.ksMono).textSelection(.enabled)
                    }
                        .font(.ksBody)
                        .foregroundStyle(Color.ksSuccess)
                }
            }
        }
        .padding(13)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.ksCanvas, in: RoundedRectangle(cornerRadius: 8))
        .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ksLine).allowsHitTesting(false) }
    }

    private var technicalDetails: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !caller.boundHostKeyFingerprint.isEmpty {
                summaryField("会话主机密钥指纹", value: caller.boundHostKeyFingerprint, limit: nil)
            }
            if configuredHost != nil, !caller.targetHost.isEmpty {
                summaryField("原始目标 · 来自命令行", value: caller.targetHost, limit: nil)
            }
            if !caller.targetDetail.isEmpty {
                summaryField("操作详情", value: caller.targetDetail, limit: nil)
            }
            summaryField("发起进程链", value: caller.chainDescription, limit: nil)
            if let source = caller.sourceApplication {
                summaryField("来源应用线索", value: source, note: "来自进程链", limit: nil)
            }
            if !caller.commandLine.isEmpty {
                summaryField("完整命令", value: caller.commandLine, limit: nil)
            }
            summaryField("所用密钥的 SHA-256 指纹", value: request.keyFingerprint, limit: nil)
        }
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func summaryField(_ title: String, value: String, note: String? = nil, limit: Int? = 2) -> some View {
        ApprovalValue(label: title) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: value)
                    .font(.ksMono)
                    .foregroundStyle(Color.ksInk)
                    .lineLimit(limit)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                if let note {
                    Text(note).font(.ksDetail).foregroundStyle(Color.ksMuted)
                }
            }
        }
    }
}

private struct ApprovalValue<Value: View>: View {
    var label: String
    @ViewBuilder var value: Value

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .frame(width: 86, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Seamless macOS menu-bar popover bubble with an integrated top caret pointing at the status bar icon.
struct PopoverBubbleShape: Shape {
    var cornerRadius: CGFloat = 14
    var arrowWidth: CGFloat = 22
    var arrowHeight: CGFloat = 9
    var arrowCenterX: CGFloat

    func path(in rect: CGRect) -> Path {
        let w = rect.width
        let h = rect.height
        let r = min(cornerRadius, min(w, h - arrowHeight) / 2)
        let top = arrowHeight
        let hw = arrowWidth / 2
        let minArrowX = r + hw + 6
        let maxArrowX = max(minArrowX, w - r - hw - 6)
        let ax = min(max(arrowCenterX, minArrowX), maxArrowX)

        var p = Path()
        p.move(to: CGPoint(x: r, y: top))

        // Lead-in to top caret with smooth base fillets and slightly softened apex
        p.addLine(to: CGPoint(x: ax - hw - 3, y: top))
        p.addQuadCurve(to: CGPoint(x: ax - hw + 2, y: top - 2.4), control: CGPoint(x: ax - hw, y: top))
        p.addLine(to: CGPoint(x: ax - 1.5, y: 1.4))
        p.addQuadCurve(to: CGPoint(x: ax + 1.5, y: 1.4), control: CGPoint(x: ax, y: 0))
        p.addLine(to: CGPoint(x: ax + hw - 2, y: top - 2.4))
        p.addQuadCurve(to: CGPoint(x: ax + hw + 3, y: top), control: CGPoint(x: ax + hw, y: top))

        // Top-right corner
        p.addLine(to: CGPoint(x: w - r, y: top))
        p.addArc(center: CGPoint(x: w - r, y: top + r), radius: r, startAngle: .degrees(-90), endAngle: .degrees(0), clockwise: false)

        // Bottom-right corner
        p.addLine(to: CGPoint(x: w, y: h - r))
        p.addArc(center: CGPoint(x: w - r, y: h - r), radius: r, startAngle: .degrees(0), endAngle: .degrees(90), clockwise: false)

        // Bottom-left corner
        p.addLine(to: CGPoint(x: r, y: h))
        p.addArc(center: CGPoint(x: r, y: h - r), radius: r, startAngle: .degrees(90), endAngle: .degrees(180), clockwise: false)

        // Top-left corner
        p.addLine(to: CGPoint(x: 0, y: top + r))
        p.addArc(center: CGPoint(x: r, y: top + r), radius: r, startAngle: .degrees(180), endAngle: .degrees(270), clockwise: false)

        p.closeSubpath()
        return p
    }
}
