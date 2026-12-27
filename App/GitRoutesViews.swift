import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

// MARK: - Git Path Routing Workspace (Alias-Free Multi-Account SSH)

struct GitRoutesWorkspacePane: View {
    @Bindable var appState: AppState
    var onAddRoute: (String) -> Void
    var onEditRoute: (GitIdentityRoute) -> Void

    @State private var probeInput = ""
    @State private var deletingRoute: GitIdentityRoute?

    private var groupedHosts: [(host: String, routes: [GitIdentityRoute])] {
        let grouped = Dictionary(grouping: appState.sortedGitRoutes, by: \.normalizedHost)
        return grouped.keys.sorted().map { host in
            (host: host, routes: grouped[host] ?? [])
        }
    }

    private var probeResult: (host: String, repoPath: String, route: GitIdentityRoute?, key: ManagedSSHKey?)? {
        let trimmed = probeInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parsed = GitIdentityRoute.parseRuleInput(trimmed, fallbackHost: groupedHosts.first?.host ?? "github.com")
        let validKeyIDs = Set(appState.payload.keys.map(\.id))
        let activeRoutes = appState.payload.gitRoutes.filter { validKeyIDs.contains($0.keyID) }
        let matched = GitIdentityRoute.match(host: parsed.host, repoPath: parsed.pathPrefix, in: activeRoutes)
        let key = matched.flatMap { r in appState.payload.keys.first(where: { $0.id == r.keyID }) }
        return (parsed.host, parsed.pathPrefix, matched, key)
    }

    var body: some View {
        Group {
            if appState.payload.gitRoutes.isEmpty {
                WorkspaceEmptyState(title: "还没有 Git 路由规则",
                                    detail: appState.payload.keys.isEmpty ? "先生成或导入一把 SSH 密钥，再为仓库分配密钥。" : "为工作组织和个人仓库分别指定密钥，Git 可继续使用原来的 SSH 地址。",
                                    icon: "arrow.triangle.branch")
                {
                    if appState.payload.keys.isEmpty {
                        Button("前往密钥") { appState.selectedSection = .keys }
                            .buttonStyle(WorkspaceButtonStyle())
                    } else {
                        Button("添加第一条规则") { onAddRoute("github.com") }
                            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    }
                }
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        probe
                        ForEach(groupedHosts, id: \.host) { group in
                            hostGroup(group.host, routes: group.routes)
                        }
                    }
                    .padding(20)
                    .frame(maxWidth: 960)
                    .frame(maxWidth: .infinity)
                }
            }
        }
        .background(Color.ksSurface)
        .confirmationDialog("删除「\(deletingRoute?.displayPattern ?? "")」？",
                            isPresented: Binding(isPresent: $deletingRoute),
                            presenting: deletingRoute)
        { route in
            Button("删除规则", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteGitRoute(route.id) }
            }
        } message: { _ in Text("此路径下次连接时将重新匹配其他规则。") }
    }

    private var probe: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Label("仓库匹配预览", systemImage: "arrow.triangle.branch")
                    .font(.ksSectionTitle)
                Spacer()
                if appState.configSyncError != nil {
                    Label("待同步", systemImage: "exclamationmark.circle").foregroundStyle(Color.ksWarning)
                } else {
                    ZStack(alignment: .trailing) {
                        if appState.isTakeoverEnabled {
                            Label("SSH 已接入", systemImage: "checkmark.circle").foregroundStyle(Color.ksSuccess)
                        }
                        ConnectSSHButton(appState: appState, isNeeded: !appState.isTakeoverEnabled)
                    }
                }
            }
            .font(.ksDetail)
            WorkspaceSearchField(prompt: "粘贴仓库地址，例如 git@github.com:team/app.git", query: $probeInput)
            if let res = probeResult {
                if let route = res.route, let key = res.key {
                    Label("\(route.displayPattern)  →  \(key.name)", systemImage: "key")
                        .font(.ksLabel).foregroundStyle(Color.ksAccent)
                    if let conflicts = appState.gitRouteConflicts[route.normalizedHost] {
                        Label("现有 SSH 设置会覆盖独立选键，托管路由已暂停。请修改或删除以下配置：", systemImage: "exclamationmark.triangle")
                            .font(.ksDetail).foregroundStyle(Color.ksWarning)
                        ForEach(conflicts) { conflict in
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(verbatim: conflict.location).font(.ksMono)
                                    Text(verbatim: conflict.detail).font(.ksDetail).foregroundStyle(Color.ksMuted)
                                }
                                .textSelection(.enabled)
                                if let source = conflict.sourceURL {
                                    Button("在 Finder 中显示") { NSWorkspace.shared.activateFileViewerSelecting([source]) }
                                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                                        .accessibilityHint(conflict.location)
                                }
                            }
                        }
                    }
                } else {
                    let names = appState.payload.keys.filter { key in
                        appState.payload.gitRoutes.contains { $0.normalizedHost == res.host && $0.keyID == key.id }
                    }.map(\.name)
                    Text(names.isEmpty ? "\(res.host) 未配置规则，将使用 Agent 的密钥列表。" :
                        "未命中规则，将在 \(res.host) 关联的密钥中尝试：\(names.joined(separator: "、"))。")
                        .font(.ksDetail).foregroundStyle(Color.ksMuted)
                }
                if let port = GitIdentityRoute.explicitPort(in: probeInput) {
                    Text("地址指定了端口 \(port)。此规则匹配该域名的所有端口。")
                        .font(.ksDetail).foregroundStyle(Color.ksMuted)
                }
            }
        }
        .padding(14)
        .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 8))
    }

    private func hostGroup(_ host: String, routes: [GitIdentityRoute]) -> some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                WorkspaceIcon(icon: "network", size: 30)
                Text(host).font(.ksLabel)
                Text("\(routes.count) 条规则").font(.ksDetail).foregroundStyle(Color.ksMuted)
                Spacer()
                Button { onAddRoute(host) } label: { Image(systemName: "plus") }
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                    .accessibilityLabel("为 \(host) 添加规则").help("为此主机添加规则")
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            Divider()
            ForEach(routes) { route in
                routeRow(route)
                if route.id != routes.last?.id { Divider().padding(.leading, 14) }
            }
        }
        .workspaceSurface(cornerRadius: 8)
    }

    private func routeRow(_ route: GitIdentityRoute) -> some View {
        let matched = probeResult?.route?.id == route.id
        return GitRouteRow(
            appState: appState,
            route: route,
            matched: matched,
            onEdit: { onEditRoute(route) },
            onDelete: { deletingRoute = route }
        )
    }
}

private struct GitRouteRow: View {
    @Bindable var appState: AppState
    let route: GitIdentityRoute
    let matched: Bool
    let onEdit: () -> Void
    let onDelete: () -> Void
    @State private var hovering = false

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: route.isHostDefault ? "globe" : "arrow.triangle.branch")
                .foregroundStyle(matched ? Color.ksAccent : Color.ksMuted)
                .frame(width: 22)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(route.isHostDefault ? "主机默认" : route.normalizedPathPrefix)
                    .font(.ksMono.weight(.medium)).lineLimit(1).truncationMode(.middle)
                    .help(route.displayPattern)
                if !route.notes.isEmpty {
                    Text(route.notes).font(.ksDetail).foregroundStyle(Color.ksMuted).lineLimit(1).help(route.notes)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 46, alignment: .leading)
            .contentShape(Rectangle())
            // Not on the whole row, where it would compete with the key link's single click.
            .onTapGesture(count: 2, perform: onEdit)
            Image(systemName: "arrow.right").font(.caption).foregroundStyle(Color.ksMuted).accessibilityHidden(true)
            HStack(spacing: 6) {
                if let key = appState.payload.keys.first(where: { $0.id == route.keyID }) {
                    Button {
                        appState.selectedKeyID = key.id
                        appState.selectedSection = .keys
                    } label: {
                        Label(key.name, systemImage: "key").lineLimit(1).truncationMode(.middle)
                    }
                    .buttonStyle(WorkspaceTextActionStyle(color: .ksAccent))
                    .help("查看\(key.name) · \(key.algorithm.displayName)")
                    if let cert = key.certificate, !cert.isExpired(), !cert.isNotYetValid() {
                        Image(systemName: "checkmark.seal").help("已关联有效证书").accessibilityLabel("已关联有效证书")
                    }
                } else {
                    Text("密钥已删除").foregroundStyle(Color.ksDanger)
                }
            }
            .frame(width: 206, alignment: .leading)

            HStack(spacing: 4) {
                Button("编辑", action: onEdit)
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                    .opacity(hovering ? 1 : 0)
                    .allowsHitTesting(hovering)
                    .accessibilityHidden(!hovering)
                Menu {
                    Button("编辑规则…", action: onEdit)
                    Divider()
                    Button("删除规则…", role: .destructive, action: onDelete)
                } label: {
                    Image(systemName: "ellipsis")
                        .frame(width: 28, height: 26)
                        .contentShape(Rectangle())
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .accessibilityLabel("\(route.displayPattern) 的操作")
            }
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 46)
        .background(matched ? Color.ksSelection : (hovering ? Color.ksInset.opacity(0.65) : Color.clear))
        .contentShape(Rectangle())
        .onHover { hovering = $0 }
        .contextMenu {
            Button("编辑规则…", action: onEdit)
            Divider()
            Button("删除规则…", role: .destructive, action: onDelete)
        }
    }
}

struct EditGitRouteSheet: View {
    @Bindable var appState: AppState
    let existing: GitIdentityRoute?
    @Environment(\.dismiss) private var dismiss

    @State private var host: String
    @State private var pathPrefix: String
    @State private var hostDefault: Bool
    @State private var selectedKeyID: UUID?
    @State private var notes: String
    @State private var draftID = UUID()
    @State private var localError: String?
    @State private var saving = false
    @State private var pastedPort: Int?

    init(appState: AppState, existing: GitIdentityRoute?, defaultHost: String = "github.com", defaultKeyID: UUID? = nil) {
        self.appState = appState
        self.existing = existing
        _host = State(initialValue: existing?.host ?? defaultHost)
        _pathPrefix = State(initialValue: existing?.pathPrefix ?? "")
        _hostDefault = State(initialValue: existing?.isHostDefault ?? false)
        _selectedKeyID = State(initialValue: existing?.keyID ?? defaultKeyID ?? appState.payload.keys.first?.id)
        _notes = State(initialValue: existing?.notes ?? "")
    }

    private var draft: GitIdentityRoute? {
        guard let id = selectedKeyID else { return nil }
        let parsed = GitIdentityRoute.parseRuleInput(hostDefault ? "" : pathPrefix, fallbackHost: host)
        return GitIdentityRoute(id: existing?.id ?? draftID, host: parsed.host, pathPrefix: parsed.pathPrefix,
                                keyID: id, notes: notes.trimmingCharacters(in: .whitespacesAndNewlines),
                                createdAt: existing?.createdAt ?? Date())
    }

    var body: some View {
        let conflict = draft.flatMap { appState.payload.gitRouteConflict(for: $0) }
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: existing == nil ? "添加 Git 路由规则" : "编辑 Git 路由规则", icon: "arrow.triangle.branch")

            WorkspaceFieldGroup(title: "Git 主机") {
                TextField("例如 github.com", text: $host).workspaceTextInput().accessibilityLabel("Git 主机")
            }
            WorkspaceFieldGroup(title: "匹配范围") {
                WorkspaceSegmentedControl(title: "匹配范围", options: [false, true], selection: $hostDefault) {
                    $0 ? "主机默认" : "组织或仓库路径"
                }
            }
            if !hostDefault {
                WorkspaceFieldGroup(title: "仓库路径") {
                    TextField("输入 team/app 或粘贴完整仓库地址", text: $pathPrefix)
                        .workspaceTextInput().accessibilityLabel("仓库路径")
                }
            }
            if let conflict {
                WorkspaceErrorLabel(message: conflict)
            }

            Picker("使用密钥", selection: $selectedKeyID) {
                ForEach(appState.payload.keys) { key in
                    let hasCert = key.certificate.map { !$0.isExpired() && !$0.isNotYetValid() } ?? false
                    Text("\(key.name) · \(key.algorithm.displayName)\(hasCert ? " · 含证书" : "")").tag(Optional(key.id))
                }
            }
            WorkspaceFieldGroup(title: "备注（可选）") {
                TextField("例如工作账号", text: $notes).workspaceTextInput().accessibilityLabel("备注")
            }
            if let route = draft, !route.host.isEmpty, hostDefault || !route.pathPrefix.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text(hostDefault ? "未命中路径规则时，\(route.host) 使用此密钥。" :
                        "匹配 \(route.host)/\(route.pathPrefix) 及其子路径。")
                    if let port = pastedPort {
                        Text("地址指定了端口 \(port)。此规则匹配该域名的所有端口。")
                    }
                }
                .font(.ksDetail).foregroundStyle(Color.ksMuted)
            }
            if let localError {
                Text(localError).font(.ksDetail).foregroundStyle(Color.ksDanger)
            }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }.buttonStyle(WorkspaceButtonStyle()).keyboardShortcut(.cancelAction)
                Button("保存规则") {
                    guard let route = draft, !saving else { return }
                    saving = true
                    localError = nil
                    appState.performWorkspaceTask {
                        let result = await appState.upsertGitRoute(route, editing: existing != nil)
                        saving = false
                        switch result {
                        case .saved, .savedPendingSync: dismiss()
                        case let .failed(message): localError = message
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary)).keyboardShortcut(.defaultAction)
                .disabled(draft?.host.isEmpty != false || (!hostDefault && draft?.pathPrefix.isEmpty != false) || conflict != nil)
            }
        }
        .onChange(of: pathPrefix) { _, value in
            let text = value.trimmingCharacters(in: .whitespacesAndNewlines)
            let parsed = GitIdentityRoute.parseRuleInput(text, fallbackHost: host)
            let fullAddress = text.contains("://") || text.contains("@") || parsed.host != GitIdentityRoute.normalizeHost(host)
                || text.lowercased().hasPrefix(parsed.host + "/")
            if fullAddress, !parsed.pathPrefix.isEmpty, parsed.pathPrefix != text {
                pastedPort = GitIdentityRoute.explicitPort(in: text)
                host = parsed.host
                pathPrefix = parsed.pathPrefix
            }
            localError = nil
        }
        .disabled(saving).interactiveDismissDisabled(saving)
        .padding(24).frame(width: 480).background(Color.ksSurface)
    }
}
