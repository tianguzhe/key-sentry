import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

// MARK: - Hosts Workspace

enum HostKind {
    static func icon(isGit: Bool) -> String {
        isGit ? "chevron.left.forwardslash.chevron.right" : "server.rack"
    }
}

struct HostsWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var showAddHost = false
    @State private var editingRoute: GitIdentityRoute?
    @State private var showAddRoute = false
    @State private var addRoutePrefillHost = "github.com"
    @State private var searchText = ""
    @State private var editingHost: ManagedHost?
    @State private var hostPendingDeletion: ManagedHost?

    private var filteredHosts: [ManagedHost] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return appState.payload.hosts }
        return appState.payload.hosts.filter { host in
            [host.alias, host.hostName, host.user, String(host.port)]
                .contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: pageTitle, subtitle: pageSubtitle) {
                HStack(spacing: 10) {
                    WorkspaceSegmentedControl(title: "主机视图", options: HostsSubTab.allCases,
                                              selection: $appState.selectedHostsTab) { $0.title }

                    if appState.selectedHostsTab == .hosts {
                        Button { showAddHost = true } label: {
                            Label("添加主机", systemImage: "plus")
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    } else if appState.selectedHostsTab == .gitRoutes, !appState.payload.gitRoutes.isEmpty {
                        Button {
                            addRoutePrefillHost = "github.com"
                            showAddRoute = true
                        } label: {
                            Label("添加规则", systemImage: "plus")
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .disabled(appState.payload.keys.isEmpty)
                        .help(appState.payload.keys.isEmpty ? "请先生成或导入一把 SSH 密钥" : "添加 Git 路径路由规则")
                    }
                }
            }

            Group {
                if appState.selectedHostsTab == .gitRoutes {
                    GitRoutesWorkspacePane(
                        appState: appState,
                        onAddRoute: { host in
                            addRoutePrefillHost = host
                            showAddRoute = true
                        },
                        onEditRoute: { route in
                            editingRoute = route
                        }
                    )
                } else if appState.payload.hosts.isEmpty {
                    WorkspaceEmptyState(title: "还没有受管主机",
                                        detail: "添加需要用 ssh 别名登录的服务器，或从本机 SSH 配置迁入；GitHub / GitLab 多账号请切换到「Git 路径路由」，按仓库路径自动选键。",
                                        icon: "server.rack")
                    {
                        HStack(spacing: 8) {
                            Button("添加主机") { showAddHost = true }
                                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                            Button("配置 Git 路径路由") { appState.selectedHostsTab = .gitRoutes }
                                .buttonStyle(WorkspaceButtonStyle())
                            Button("从本机迁入") { appState.openSecurity(.migration) }
                                .buttonStyle(WorkspaceButtonStyle())
                        }
                    }
                } else {
                    HSplitView {
                        hostList
                            .frame(minWidth: 220, idealWidth: 244, maxWidth: 292)

                        Group {
                            if let host = filteredHosts.first(where: { $0.id == appState.selectedHostID }) {
                                HostDetailInspector(appState: appState, host: host)
                                    .id(host.id)
                            } else if !filteredHosts.isEmpty {
                                WorkspaceEmptyState(title: "选择一台主机", detail: "查看绑定密钥、连接命令和巡检结果。", icon: "network") {}
                            }
                        }
                        .frame(minWidth: 510, maxWidth: .infinity, maxHeight: .infinity)
                        .background(Color.ksSurface)
                    }
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .workspaceSurface(cornerRadius: 10)
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .padding(.bottom, WorkspaceMetrics.pageBottomInset)
        }
        .onChange(of: filteredHosts.map(\.id), initial: true) { _, ids in
            if !ids.contains(where: { $0 == appState.selectedHostID }) {
                appState.selectedHostID = ids.first
            }
        }
        .sheet(isPresented: $showAddHost) {
            EditHostSheet(appState: appState, existing: nil)
        }
        .sheet(isPresented: $showAddRoute) {
            EditGitRouteSheet(appState: appState, existing: nil, defaultHost: addRoutePrefillHost)
        }
        .sheet(item: $editingRoute) { route in
            EditGitRouteSheet(appState: appState, existing: route)
        }
        .sheet(item: $editingHost) { host in
            EditHostSheet(appState: appState, existing: host)
        }
        .confirmationDialog("确认删除主机「\(hostPendingDeletion?.alias ?? "")」？",
                            isPresented: Binding(isPresent: $hostPendingDeletion))
        {
            Button("确认删除", role: .destructive) {
                if let host = hostPendingDeletion {
                    hostPendingDeletion = nil
                    appState.performWorkspaceTask { await appState.deleteHost(host.id) }
                }
            }
        } message: {
            Text(HostDetailInspector.deletionMessage)
        }
    }

    private var pageTitle: String {
        "连接"
    }

    private var pageSubtitle: String {
        switch appState.selectedHostsTab {
        case .hosts: hostsSubtitle
        case .gitRoutes: "按仓库路径为 GitHub / GitLab 多账号自动选键，无需修改仓库地址。"
        }
    }

    private var hostsSubtitle: String {
        let gitCount = appState.payload.hosts.count { GitHostCatalog.isGitService(host: $0.hostName, user: $0.user) }
        let routeCount = appState.payload.gitRoutes.count
        return "用 ssh 别名连接服务器 · \(appState.payload.hosts.count - gitCount) 台服务器 · \(gitCount) 个 Git 主机 · \(routeCount) 条路径路由"
    }

    private var hostList: some View {
        VStack(spacing: 0) {
            WorkspaceSearchField(prompt: "搜索别名、主机或用户", query: $searchText)
                .padding(10)
            Rectangle().fill(Color.ksLine).frame(height: 1)
            if filteredHosts.isEmpty {
                WorkspaceEmptyState(title: "没有匹配的主机", detail: "试试别名、地址、用户名或端口。", icon: "magnifyingglass") {}
            } else {
                OrderedHostList(hosts: filteredHosts, selection: $appState.selectedHostID, move: { id, anchor, after, visibleIDs in
                    appState.performWorkspaceTask {
                        await appState.moveHost(id, relativeTo: anchor, after: after, visibleIDs: visibleIDs)
                    }
                }, actions: HostRowActions(
                    test: { host in appState.performWorkspaceTask { await appState.testHostConnection(host) } },
                    copyCommand: { host in
                        if WorkspaceClipboard.copy("ssh \(host.alias)") {
                            appState.statusBanner = "已复制「ssh \(host.alias)」"
                        }
                    },
                    edit: { editingHost = $0 },
                    delete: { hostPendingDeletion = $0 }
                ))
                .padding(8)
            }
        }
        .background(Color.ksSurface)
    }
}

struct HostDetailInspector: View {
    @Bindable var appState: AppState
    let host: ManagedHost
    @State private var showEdit = false
    @State private var deployKey: ManagedSSHKey?
    @State private var confirmDeleteHost = false

    static let deletionMessage = "将从 KeySentry 受管主机列表及 ~/.ssh/config.d/keysentry.conf 中移除该配置（不会删除保险库内的密钥）。"

    /// Git hosting services (GitHub, Codeup, …) only allow `git` over SSH: no shell, no `sshd -T`.
    private var isGit: Bool { GitHostCatalog.isGitService(host: host.hostName, user: host.user) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .top) {
                        WorkspaceSheetHeader(title: host.alias, icon: HostKind.icon(isGit: isGit),
                                             detail: "\(host.user)@\(host.hostName):\(host.port)")
                        WorkspacePill(title: isGit ? "Git 服务" : "SSH 主机", color: isGit ? .ksInfo : .ksAccent)
                    }
                    let strategy = HostTestStrategy.recommended(isSSHConnected: appState.isTakeoverEnabled, hasBoundKey: host.keyID != nil)
                    let primaryKind: HostCheckKind = switch strategy {
                    case .configuredWithMigrationCheck: .publicKeyDiagnostic
                    case .directKeyAuth: .key
                    case .configuredLoginOnly: .login
                    }
                    HStack(spacing: 8) {
                        Button("测试连接") {
                            appState.performWorkspaceTask { await appState.testHostConnection(host) }
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .disabled(appState.hostChecks[host.id]?[primaryKind]?.running == true)

                        if !isGit {
                            Button("巡检 sshd") {
                                appState.performWorkspaceTask { await appState.auditRemoteHost(host) }
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                            .disabled(appState.hostChecks[host.id]?[.audit]?.running == true)
                        }

                        WorkspaceMenu("更多", icon: "ellipsis") {
                            if strategy == .configuredWithMigrationCheck, host.keyID != nil {
                                Button("仅用绑定密钥直连测试") { appState.performWorkspaceTask { await appState.verifyHost(host) } }
                                    .disabled(appState.hostChecks[host.id]?[.key]?.running == true)
                            } else if strategy == .directKeyAuth {
                                Button("按当前 SSH 配置测试") { appState.performWorkspaceTask { await appState.testConfiguredLogin(host) } }
                                    .disabled(appState.hostChecks[host.id]?[.login]?.running == true)
                            }
                            Button("编辑主机…") { showEdit = true }
                            Divider()
                            Button("删除主机…", role: .destructive) { confirmDeleteHost = true }
                        }
                    }
                    ForEach(HostCheckKind.allCases, id: \.self) { kind in
                        if let check = appState.hostChecks[host.id]?[kind] {
                            HStack(alignment: .top, spacing: 8) {
                                if check.running { ProgressView().controlSize(.small) }
                                else { Image(systemName: check.failed ? "exclamationmark.circle" : "checkmark.circle") }
                                Text(appState.hostCheckLabel(check, kind: kind)).font(.ksDetail).textSelection(.enabled)
                            }
                            .foregroundStyle(check.failed ? Color.ksDanger : Color.ksMuted)
                            if let reason = check.failureReason, reason.involvesHostIdentity {
                                HostFingerprintCheckButton(endpoint: check.hostKeyEndpoint, reason: reason)
                            } else if check.failureReason == .publicKeyRejected,
                                      let key = appState.payload.keys.first(where: { $0.id == host.keyID })
                            {
                                Button("部署「\(key.name)」到此主机…", systemImage: "square.and.arrow.up") { deployKey = key }
                                    .buttonStyle(WorkspaceButtonStyle())
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Divider()

                WorkspaceSection(title: "连接参数") {
                    Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: 14, verticalSpacing: 6) {
                        let boundKey = appState.payload.keys.first { $0.id == host.keyID }
                        GridRow {
                            Text("绑定密钥")
                            if let boundKey {
                                Button("\(boundKey.name) (\(boundKey.algorithm.displayName))") {
                                    appState.selectedKeyID = boundKey.id
                                    appState.selectedSection = .keys
                                }
                                .buttonStyle(WorkspaceTextActionStyle(color: .ksAccent))
                                .help("查看此密钥")
                                // Cancels the button's own inset so the name lines up with the values below.
                                .padding(.horizontal, -6)
                            } else {
                                Text("未指定（将由 Agent 自动尝试）")
                            }
                        }
                        GridRow {
                            Text("SSH 命令")
                            HStack {
                                Text("ssh \(host.alias)").font(.ksMono)
                                Button("复制") {
                                    if WorkspaceClipboard.copy("ssh \(host.alias)") {
                                        appState.statusBanner = "已复制「ssh \(host.alias)」"
                                    }
                                }
                                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                            }
                        }
                        GridRow {
                            Text("保活心跳")
                            Text("ServerAliveInterval \(host.serverAliveInterval)s × \(host.serverAliveCountMax)")
                                .font(.ksDetail)
                        }
                        if !host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            GridRow {
                                Text("附加 SSH 选项")
                                Text(host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines))
                                    .font(.ksMono)
                                    .foregroundStyle(Color.ksMuted)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }

                Divider()

                WorkspaceSection(title: "最近签名") {
                    let runs = appState.recentSignings(for: host)
                    if runs.isEmpty {
                        Text("还没有用于此主机的签名记录。").font(.ksDetail).foregroundStyle(Color.ksMuted)
                    }
                    ForEach(runs) { recentSigningRow($0) }
                }

                if !isGit, let report = appState.remoteAuditReports[host.id] {
                    Divider()

                    WorkspaceSection(title: "sshd 巡检结果") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(report.fromConfigFile ? "来源：sshd_config 文件片段（实际生效值未确认）" : "来源：sshd -T 生效配置")
                                .font(.ksLabel)
                            Text(WorkspaceFormat.dateTime(report.checkedAt)).font(.ksDetail).foregroundStyle(Color.ksMuted)
                            HStack(spacing: 16) {
                                Text("密码登录：\(report.passwordAuthentication)")
                                Text("公钥认证：\(report.pubkeyAuthentication)")
                                Text("Root 登录：\(report.permitRootLogin)")
                                Text("最大重试：\(report.maxAuthTries)")
                            }
                            .font(.ksDetail)

                            if report.findings.isEmpty {
                                Label(report.incomplete ? "已读取的字段中未发现风险，部分设置仍待确认" : "未发现已检查的 sshd 配置风险", systemImage: report.incomplete ? "info.circle" : "checkmark.seal.fill")
                                    .foregroundStyle(Color.ksAccent)
                            } else {
                                ForEach(report.findings) { f in
                                    HStack(alignment: .top, spacing: 8) {
                                        RiskBadge(severity: f.severity)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(f.title).font(.ksLabel)
                                            Text(f.recommendation).font(.ksDetail).foregroundStyle(Color.ksMuted)
                                        }
                                    }
                                }
                                HStack {
                                    Text("建议加固脚本（先确认私钥可登录再执行）：")
                                        .font(.ksLabel)
                                    Spacer()
                                    Button("复制加固命令") {
                                        WorkspaceClipboard.copy(report.hardeningSnippet)
                                        appState.statusBanner = "已复制 \(host.alias) 的 sshd 加固脚本"
                                    }
                                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                                    .controlSize(.small)
                                }
                                Text(report.hardeningSnippet)
                                    .font(.ksMono)
                                    .padding(8)
                                    .background(Color.ksInset)
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .font(.ksBody)
            .padding(26)
            .frame(maxWidth: 780, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .sheet(isPresented: $showEdit) {
            EditHostSheet(appState: appState, existing: host)
        }
        .sheet(item: $deployKey) { key in
            DeployKeySheet(appState: appState, key: key, rejectedBy: host)
        }
        .confirmationDialog("确认删除主机「\(host.alias)」？", isPresented: $confirmDeleteHost) {
            Button("确认删除", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteHost(host.id) }
            }
        } message: {
            Text(Self.deletionMessage)
        }
    }

    private func recentSigningRow(_ run: SigningAuditRun) -> some View {
        let detail = run.latest.parsedDetail
        return Button {
            appState.focusedSigningLogEntryID = run.latest.id
            appState.selectedSection = .logs
        } label: {
            HStack(spacing: 10) {
                SigningSourceIcon(name: detail.sourceDisplayName)
                Text(detail.actionKind.shortTitle).font(.ksLabel).foregroundStyle(Color.ksInk).fixedSize()
                Text(verbatim: detail.repository ?? detail.sourceDisplayName)
                    .foregroundStyle(Color.ksMuted).lineLimit(1).truncationMode(.middle)
                if run.entries.count > 1 {
                    Text("\(run.entries.count) 次").foregroundStyle(Color.ksMuted).fixedSize()
                }
                Spacer(minLength: 8)
                Label(run.latest.decision.shortLabel, systemImage: run.latest.decision.statusIcon)
                    .foregroundStyle(run.latest.decision.statusColor).fixedSize()
                Text(WorkspaceFormat.relative(run.latest.timestamp)).foregroundStyle(Color.ksMuted).fixedSize()
            }
            .font(.ksDetail)
            .padding(.horizontal, 8)
            .frame(minHeight: 32)
        }
        .buttonStyle(WorkspaceSelectionStyle(selected: false))
        .padding(.horizontal, -8)
        .help("在「活动」中查看")
    }
}

struct EditHostSheet: View {
    @Bindable var appState: AppState
    let existing: ManagedHost?
    let draftHint: String?
    @Environment(\.dismiss) private var dismiss

    @State private var alias: String
    @State private var hostName: String
    @State private var user: String
    @State private var port: String
    @State private var selectedKeyID: UUID?
    @State private var localError: String?
    @State private var sourceEntry: ParsedSSHHostEntry?
    @State private var saving = false
    @State private var draftID = UUID()

    private var aliasError: String? {
        appState.payload.aliasConflict(for: alias.trimmingCharacters(in: .whitespaces), excluding: existing?.id ?? draftID)?.localizedDescription
    }

    init(
        appState: AppState,
        existing: ManagedHost?,
        defaultKeyID: UUID? = nil,
        prefill: (alias: String, hostName: String, user: String, port: Int?)? = nil,
        draftHint: String? = nil
    ) {
        self.appState = appState
        self.existing = existing
        self.draftHint = draftHint
        if let existing {
            _alias = State(initialValue: existing.alias)
            _hostName = State(initialValue: existing.hostName)
            _user = State(initialValue: existing.user)
            _port = State(initialValue: "\(existing.port)")
            _selectedKeyID = State(initialValue: existing.keyID)
        } else {
            _alias = State(initialValue: prefill?.alias ?? "")
            _hostName = State(initialValue: prefill?.hostName ?? "")
            _user = State(initialValue: prefill?.user ?? "root")
            _port = State(initialValue: prefill.map { $0.port.map(String.init) ?? "" } ?? "22")
            _selectedKeyID = State(initialValue: defaultKeyID ?? appState.payload.keys.first?.id)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspaceSheetHeader(title: existing == nil ? "添加主机" : "编辑主机", icon: "server.rack", detail: draftHint)
            WorkspaceFieldGroup(title: "主机别名") {
                TextField("例如 staging", text: $alias).workspaceTextInput()
                if let aliasError { Text(aliasError).font(.ksDetail).foregroundStyle(Color.ksDanger) }
            }
            WorkspaceFieldGroup(title: "服务器地址") {
                TextField("域名或 IP 地址", text: $hostName).workspaceTextInput()
                    .splitsPastedDestination(host: $hostName, user: $user, port: $port)
            }
            HStack(spacing: 12) {
                WorkspaceFieldGroup(title: "用户名") {
                    TextField("例如 root", text: $user).workspaceTextInput()
                }
                WorkspaceFieldGroup(title: "端口") {
                    TextField("22", text: $port).workspaceTextInput()
                }
                .frame(width: 90)
            }
            if existing != nil {
                Button("读取原 SSH 配置并沿用…") {
                    let requestedAlias = alias.trimmingCharacters(in: .whitespaces)
                    appState.performWorkspaceTask {
                        do {
                            let entries = try await Task.detached {
                                try SSHConfigManager.readExistingHosts(from: KeySentryPaths.sshConfigURL, includeManaged: false)
                            }.value
                            guard requestedAlias == alias.trimmingCharacters(in: .whitespaces) else { return }
                            guard let entry = entries.first(where: { $0.alias.caseInsensitiveCompare(requestedAlias) == .orderedSame }) else {
                                localError = "原 SSH 配置中未找到此别名"
                                return
                            }
                            sourceEntry = entry
                            hostName = entry.hostName
                            user = entry.user
                            port = String(entry.port)
                            localError = nil
                        } catch { localError = error.localizedDescription }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            }
            Picker("绑定密钥", selection: $selectedKeyID) {
                Text("不绑定").tag(UUID?.none)
                ForEach(appState.payload.keys) { key in
                    Text("\(key.name) (\(key.algorithm.displayName))").tag(UUID?.some(key.id))
                }
            }
            if let localError {
                Text(localError).font(.ksDetail).foregroundStyle(Color.ksDanger)
            }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("保存") {
                    let portNumber: Int
                    do { portNumber = try ManagedHost.parsePort(port) }
                    catch { localError = error.localizedDescription; return }
                    // Start from the existing host so fields this sheet doesn't edit (extra options, notes,
                    // keepalive settings) survive an edit.
                    var host = existing ?? ManagedHost(id: draftID, alias: "", hostName: "")
                    host.alias = alias.trimmingCharacters(in: .whitespaces)
                    host.hostName = hostName.trimmingCharacters(in: .whitespaces)
                    host.user = user.trimmingCharacters(in: .whitespaces).isEmpty ? "root" : user.trimmingCharacters(in: .whitespaces)
                    host.port = portNumber
                    host.keyID = selectedKeyID
                    if let existing, existing.alias != host.alias || existing.hostName != host.hostName || existing.user != host.user || existing.port != host.port {
                        host.inheritsSSHConfig = false
                    }
                    if let sourceEntry, sourceEntry.alias.caseInsensitiveCompare(host.alias) == .orderedSame,
                       sourceEntry.hostName == host.hostName, sourceEntry.user == host.user, sourceEntry.port == host.port
                    {
                        host.inheritsSSHConfig = true
                    }
                    do {
                        try host.validate()
                    } catch {
                        localError = error.localizedDescription
                        return
                    }
                    saving = true
                    appState.performWorkspaceTask {
                        let saved = await appState.upsertHost(host)
                        saving = false
                        switch saved {
                        case .saved, .savedPendingSync: dismiss()
                        case let .failed(message): localError = message
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(alias.isEmpty || hostName.isEmpty || port.isEmpty || aliasError != nil)
            }
        }
        .disabled(saving)
        .interactiveDismissDisabled(saving)
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
    }
}
