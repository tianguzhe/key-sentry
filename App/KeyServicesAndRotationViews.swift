import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

// MARK: - Reverse Key -> Bound Hosts & Services Section

struct KeyBoundServicesSection: View {
    @Bindable var appState: AppState
    let key: ManagedSSHKey

    private struct HostSheetRequest: Identifiable {
        let id = UUID()
        let service: KeyObservedService?
    }

    @State private var hostSheetRequest: HostSheetRequest?
    @State private var showAddGitRoute = false
    @State private var editingGitRoute: GitIdentityRoute?
    @State private var deletingGitRoute: GitIdentityRoute?
    @State private var unbindingHost: ManagedHost?

    private var boundHosts: [ManagedHost] {
        appState.boundHosts(for: key.id)
    }

    private var boundGitRoutes: [GitIdentityRoute] {
        appState.gitRoutes(for: key.id)
    }

    private var otherHosts: [ManagedHost] {
        appState.payload.hosts
            .filter { $0.keyID != key.id }
            .sorted { $0.alias.localizedCaseInsensitiveCompare($1.alias) == .orderedAscending }
    }

    private var externalServices: [KeyObservedService] {
        appState.recentExternalServices(for: key.id)
    }

    var body: some View {
        let boundHosts = boundHosts
        let boundGitRoutes = boundGitRoutes
        let otherHosts = otherHosts
        let externalServices = externalServices

        WorkspaceSection(title: "已绑定的主机与 Git 路径路由") {
            VStack(alignment: .leading, spacing: 10) {
                if boundHosts.isEmpty, boundGitRoutes.isEmpty {
                    Text("尚未绑定任何受管主机或 Git 路径路由。")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                } else {
                    VStack(spacing: 6) {
                        ForEach(boundGitRoutes) { route in
                            boundGitRouteRow(route)
                        }
                        ForEach(boundHosts) { host in
                            boundHostRow(host)
                        }
                    }
                }

                HStack(spacing: 8) {
                    Button {
                        showAddGitRoute = true
                    } label: {
                        Label("添加 Git 路径路由…", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .controlSize(.small)

                    if !otherHosts.isEmpty {
                        WorkspaceMenu("绑定已有主机", icon: "link") {
                            ForEach(otherHosts) { host in
                                let portSuffix = host.port == 22 ? "" : ":\(host.port)"
                                Button("\(host.alias)（\(host.user)@\(host.hostName)\(portSuffix)）") {
                                    appState.performWorkspaceTask { await appState.bindHost(host.id, to: key.id) }
                                }
                            }
                        }
                    }

                    Button {
                        hostSheetRequest = HostSheetRequest(service: nil)
                    } label: {
                        Label("新增绑定主机…", systemImage: "plus")
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .controlSize(.small)
                }

                if !externalServices.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("近期通过此密钥访问过的外部服务（来自签名记录）")
                                .font(.ksDetail.weight(.medium))
                                .foregroundStyle(Color.ksMuted)
                            Spacer()
                            if externalServices.count > 1 {
                                Button("全部移除") {
                                    appState.performWorkspaceTask { await appState.dismissAllObservedServices(for: key.id) }
                                }
                                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                                .controlSize(.small)
                            }
                        }
                        .padding(.top, 4)

                        ForEach(externalServices) { svc in
                            observedServiceRow(svc)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .sheet(item: $hostSheetRequest) { req in
            if let svc = req.service {
                EditHostSheet(
                    appState: appState,
                    existing: nil,
                    defaultKeyID: key.id,
                    prefill: (alias: GitHostCatalog.suggestedAlias(forHost: svc.host), hostName: svc.host, user: svc.user, port: svc.port)
                )
            } else {
                EditHostSheet(appState: appState, existing: nil, defaultKeyID: key.id)
            }
        }
        .sheet(isPresented: $showAddGitRoute) {
            EditGitRouteSheet(appState: appState, existing: nil, defaultHost: "github.com", defaultKeyID: key.id)
        }
        .sheet(item: $editingGitRoute) { route in
            EditGitRouteSheet(appState: appState, existing: route)
        }
        .confirmationDialog("删除「\(deletingGitRoute?.displayPattern ?? "")」？",
                            isPresented: Binding(isPresent: $deletingGitRoute),
                            presenting: deletingGitRoute)
        { route in
            Button("删除规则", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteGitRoute(route.id) }
            }
        }
        .confirmationDialog("解除与「\(unbindingHost?.alias ?? "")」的绑定？",
                            isPresented: Binding(isPresent: $unbindingHost),
                            presenting: unbindingHost)
        { host in
            Button("解除绑定", role: .destructive) {
                appState.performWorkspaceTask { await appState.unbindHost(host.id) }
            }
        } message: { _ in
            Text("托管 SSH 配置中将不再为此主机指定这把密钥。主机记录会保留，之后可重新绑定。")
        }
    }

    private func boundGitRouteRow(_ route: GitIdentityRoute) -> some View {
        HStack(spacing: 9) {
            Image(systemName: "point.3.connected.trianglepath.dotted")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Color.ksInfo)
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(route.displayPattern)
                        .font(.ksMono.weight(.semibold))
                        .foregroundStyle(Color.ksInk)
                    WorkspacePill(title: "Git 路由", color: .ksInfo)
                }
                if !route.notes.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    Text(route.notes)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
            }

            Spacer(minLength: 6)

            Button("管理") {
                appState.selectedHostsTab = .gitRoutes
                appState.selectedSection = .hosts
            }
            .buttonStyle(WorkspaceButtonStyle())
            .controlSize(.small)

            RowIconButton(systemImage: "pencil", label: "编辑路由「\(route.displayPattern)」", help: "编辑路由「\(route.displayPattern)」") {
                editingGitRoute = route
            }

            RowIconButton(systemImage: "xmark", label: "删除路由「\(route.displayPattern)」", help: "删除路由「\(route.displayPattern)」") {
                deletingGitRoute = route
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.ksInset.opacity(0.6))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func boundHostRow(_ host: ManagedHost) -> some View {
        let isGit = GitHostCatalog.isGitService(host: host.hostName, user: host.user)
        let portSuffix = host.port == 22 ? "" : ":\(host.port)"
        return HStack(spacing: 9) {
            Image(systemName: HostKind.icon(isGit: isGit))
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(Color.ksAccent)
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(host.alias)
                        .font(.ksBody.weight(.semibold))
                        .foregroundStyle(Color.ksInk)
                    WorkspacePill(title: isGit ? "Git 服务" : "SSH 主机", color: isGit ? .ksInfo : .ksAccent)
                }
                Text("\(host.user)@\(host.hostName)\(portSuffix)")
                    .font(.ksMono)
                    .foregroundStyle(Color.ksMuted)
            }

            Spacer(minLength: 6)

            Button("前往主机") {
                appState.selectedHostID = host.id
                appState.selectedSection = .hosts
            }
            .buttonStyle(WorkspaceButtonStyle())
            .controlSize(.small)

            RowIconButton(systemImage: "xmark", label: "解除与「\(host.alias)」的绑定", help: "解除与「\(host.alias)」的绑定") {
                unbindingHost = host
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.ksInset.opacity(0.6))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func observedServiceRow(_ svc: KeyObservedService) -> some View {
        HStack(spacing: 9) {
            Image(systemName: svc.isGitService ? "chevron.left.forwardslash.chevron.right" : "terminal")
                .font(.system(size: 12))
                .foregroundStyle(Color.ksMuted)
                .frame(width: 18)

            VStack(alignment: .leading, spacing: 2) {
                Text(svc.displayAddress)
                    .font(.ksMono)
                    .foregroundStyle(Color.ksInk)
                Text("已签名 \(svc.useCount) 次 · 最近 \(WorkspaceFormat.relative(svc.lastUsedAt))")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }

            Spacer(minLength: 6)

            Button("登记并绑定") {
                hostSheetRequest = HostSheetRequest(service: svc)
            }
            .buttonStyle(WorkspaceButtonStyle())
            .controlSize(.small)

            RowIconButton(systemImage: "xmark", label: "从推荐列表移除「\(svc.displayAddress)」", help: "从推荐列表移除「\(svc.displayAddress)」") {
                appState.performWorkspaceTask { await appState.dismissObservedService(svc.id, for: key.id) }
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.ksInset.opacity(0.4))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

// MARK: - Key Rotation Progress UI

struct KeyRotationProgressCard: View {
    @Bindable var appState: AppState
    let plan: KeyRotationPlan
    let currentKeyID: UUID

    @State private var verifyingTargetID: UUID?
    @State private var showAddTargetSheet = false
    @State private var confirmDeleteOldKey = false
    @State private var targetPendingRemoval: RotationTarget?
    @State private var confirmDismissPlan = false

    private var oldKey: ManagedSSHKey? {
        appState.payload.keys.first { $0.id == plan.oldKeyID }
    }

    private var newKey: ManagedSSHKey? {
        appState.payload.keys.first { $0.id == plan.newKeyID }
    }

    private var isViewingNewKey: Bool {
        currentKeyID == plan.newKeyID
    }

    private var retirementNotes: [String] {
        plan.retirementNotes(hosts: appState.payload.hosts, gitRoutes: appState.payload.gitRoutes)
    }

    private var stageTitle: String {
        if plan.targets.isEmpty { return "第 1 步 · 补充轮换目标" }
        if plan.completedCount < plan.totalCount { return "第 2 步 · 切换并验证目标" }
        if !retirementNotes.isEmpty { return "第 3 步 · 解除旧密钥关联" }
        return "第 4 步 · 撤销并退役旧密钥"
    }

    private var stageDescription: String {
        if plan.targets.isEmpty {
            return "先把旧密钥实际使用过的主机和 Git 平台加入清单。"
        }
        if plan.completedCount < plan.totalCount {
            return "在每个目标部署新公钥，再用新密钥验证。托管主机可以直接切换绑定。"
        }
        if !retirementNotes.isEmpty {
            return "目标已经处理完，但仍有旧密钥关联或验证状态需要收尾。"
        }
        return "所有目标都已验证新密钥。撤销旧公钥后，再删除旧密钥。"
    }

    var body: some View {
        let ready = retirementNotes.isEmpty
        let tint: Color = ready ? .ksSuccess : .ksAccent

        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: ready ? "checkmark.seal.fill" : "arrow.triangle.2.circlepath.circle.fill")
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(ready ? "目标已完成，可退役旧密钥" : "密钥轮换进度")
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksInk)
                    Text("\(oldKey?.name ?? "旧密钥")（\(oldKey?.algorithm.displayName ?? "")） → \(newKey?.name ?? "新密钥")（\(newKey?.algorithm.displayName ?? "")）")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
                Spacer()
                WorkspacePill(title: plan.totalCount > 0 ? "\(plan.completedCount) / \(plan.totalCount)" : "未添加目标", color: tint)
                if let counterpart = isViewingNewKey ? oldKey : newKey {
                    Button(isViewingNewKey ? "查看旧密钥" : "查看新密钥") {
                        appState.selectedKeyID = counterpart.id
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .controlSize(.small)
                }
            }

            HStack(alignment: .top, spacing: 9) {
                Image(systemName: "list.number")
                    .foregroundStyle(tint)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 3) {
                    Text(stageTitle)
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksInk)
                    Text(stageDescription)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.ksSurface.opacity(0.7), in: RoundedRectangle(cornerRadius: 8))

            if !retirementNotes.isEmpty, plan.totalCount > 0 {
                Text(retirementNotes.joined(separator: " · "))
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(2)
                    .fixedSize(horizontal: false, vertical: true)
            }

            if plan.totalCount > 0 {
                GeometryReader { proxy in
                    Capsule().fill(Color.ksInset)
                        .overlay(alignment: .leading) {
                            Capsule()
                                .fill(tint)
                                .frame(width: max(0, proxy.size.width * CGFloat(plan.progressFraction)))
                        }
                }
                .frame(height: 6)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("轮换进度")
                .accessibilityValue("\(plan.completedCount) / \(plan.totalCount) 个目标已完成")
            }

            if plan.targets.isEmpty {
                Label("还没有轮换目标", systemImage: "tray")
                    .font(.ksDetail.weight(.medium))
                    .foregroundStyle(Color.ksMuted)
            } else {
                VStack(spacing: 8) {
                    ForEach(plan.targets) { target in
                        targetRow(target)
                    }
                }
            }

            if ready, let oldKey, !plan.targets.isEmpty {
                revocationChecklist(oldKey)
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Button {
                        showAddTargetSheet = true
                    } label: {
                        Label("添加目标", systemImage: "plus")
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .controlSize(.small)

                    if let newKey {
                        Button {
                            copyPublicKey(newKey, in: appState)
                        } label: {
                            Label("复制新公钥", systemImage: "document.on.document")
                        }
                        .buttonStyle(WorkspaceButtonStyle())
                        .controlSize(.small)
                    }
                    Spacer(minLength: 0)
                }

                HStack(spacing: 8) {
                    Spacer(minLength: 0)
                    if ready, let oldKey {
                        Button("确认并删除旧密钥…", role: .destructive) {
                            confirmDeleteOldKey = true
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                        .controlSize(.small)
                        .help("确认已从服务器和 Git 平台移除旧公钥后，再删除旧密钥「\(oldKey.name)」")
                    }

                    Button("结束追踪") {
                        confirmDismissPlan = true
                    }
                    .buttonStyle(WorkspaceTextActionStyle(color: .ksMuted, font: .ksDetail))
                }
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.08))
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(tint.opacity(0.22), lineWidth: 1))
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .sheet(isPresented: $showAddTargetSheet) {
            AddRotationTargetSheet(appState: appState, plan: plan)
        }
        .confirmationDialog(
            "确认删除已退役的旧密钥「\(oldKey?.name ?? "")」？",
            isPresented: $confirmDeleteOldKey
        ) {
            Button("确认删除旧密钥", role: .destructive) {
                if let oldID = oldKey?.id {
                    appState.performWorkspaceTask { await appState.deleteKey(oldID, retiringFrom: plan.id) }
                }
            }
        } message: {
            Text("所有 \(plan.totalCount) 个轮换目标均已验证新密钥，受管主机已解除旧密钥绑定。删除只移除保险库中的旧私钥：请先按「撤销旧公钥」清单从各服务器和 Git 平台移除旧公钥，否则旧密钥仍能登录。删除后将无法恢复旧密钥。")
        }
        .confirmationDialog(
            "从轮换清单移除「\(targetPendingRemoval?.label ?? "")」？",
            isPresented: Binding(isPresent: $targetPendingRemoval)
        ) {
            Button("移除目标", role: .destructive) {
                if let target = targetPendingRemoval {
                    targetPendingRemoval = nil
                    appState.performWorkspaceTask { await appState.removeRotationTarget(planID: plan.id, targetID: target.id) }
                }
            }
        } message: {
            Text("只会移除本地轮换清单，不会修改服务器或 Git 平台上的密钥。")
        }
        .confirmationDialog("结束这次轮换追踪？", isPresented: $confirmDismissPlan) {
            Button("结束追踪", role: .destructive) {
                appState.performWorkspaceTask { await appState.dismissRotationPlan(plan.id) }
            }
            Button("继续追踪", role: .cancel) {}
        } message: {
            Text("轮换清单和进度会被移除，保险库中的两把密钥不会删除。")
        }
    }

    /// Deleting the old private key here does not stop servers from trusting it. A rotation done because the key was
    /// weak or leaked only ends once the old public key is gone from every server and Git account.
    private func revocationChecklist(_ oldKey: ManagedSSHKey) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("撤销旧公钥", systemImage: "exclamationmark.shield")
                .font(.ksLabel)
                .foregroundStyle(Color.ksWarning)
            Text("服务器和 Git 平台仍信任旧公钥（\(oldKey.fingerprintSHA256)）。在删除旧密钥前逐一移除；服务器命令需用新密钥登录执行，会先在服务器上备份 authorized_keys。")
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            ForEach(plan.targets) { target in
                VStack(alignment: .leading, spacing: 5) {
                    Text(verbatim: target.label)
                        .font(.ksDetail.weight(.medium))
                        .foregroundStyle(Color.ksInk)
                        .lineLimit(2)
                    revocationAction(for: target, oldKey: oldKey)
                }
                .padding(.vertical, 3)
            }
        }
        .padding(10)
        .background(Color.ksWarning.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
    }

    @ViewBuilder
    private func revocationAction(for target: RotationTarget, oldKey: ManagedSSHKey) -> some View {
        let host = target.testHost ?? ""
        if let guide = GitHostCatalog.sshKeySettings(forHost: host) {
            if let url = guide.url {
                Link("打开 SSH 密钥设置", destination: url).font(.ksDetail).help(guide.instruction)
            } else {
                Text(guide.instruction).font(.ksDetail).foregroundStyle(Color.ksMuted)
            }
        } else if target.kind == .gitService || GitHostCatalog.isGitService(host: host, user: target.testUser ?? "") {
            Text("在该平台账号的 SSH 密钥设置中删除").font(.ksDetail).foregroundStyle(Color.ksMuted)
        } else if !host.isEmpty, let user = target.testUser, !user.isEmpty {
            Button("复制撤销命令", systemImage: "terminal") {
                WorkspaceClipboard.copy(RemoteSSHTools.revokeCommandSnippet(
                    publicKeyLine: oldKey.publicKeyLine, user: user, host: host, port: target.testPort
                ))
                appState.statusBanner = "已复制撤销命令：在终端执行，将从 \(user)@\(host) 移除旧公钥"
            }
            .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            .controlSize(.small)
        } else {
            Text("请手动从该目标移除旧公钥").font(.ksDetail).foregroundStyle(Color.ksMuted)
        }
    }

    private func targetRow(_ target: RotationTarget) -> some View {
        let linkedHost = target.hostID.flatMap { id in appState.payload.hosts.first(where: { $0.id == id }) }
        let needsHostRebind = linkedHost != nil && linkedHost?.keyID != plan.newKeyID
        let isVerifying = verifyingTargetID == target.id
        let statusTitle = if target.verifiedWithNewKey {
            "新密钥已验证"
        } else if target.isCompleted {
            "已手动标记"
        } else {
            "待处理"
        }
        let statusColor: Color = target.verifiedWithNewKey ? .ksSuccess : (target.isCompleted ? .ksInfo : .ksWarning)
        let endpointPrefix = target.testUser.map { "\($0)@" } ?? ""

        return HStack(spacing: 8) {
            Button {
                appState.performWorkspaceTask { await appState.toggleRotationTarget(planID: plan.id, targetID: target.id) }
            } label: {
                Image(systemName: target.isCompleted ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 15))
                    .foregroundStyle(target.isCompleted ? Color.ksSuccess : Color.ksMuted)
            }
            .buttonStyle(.plain)
            .help(target.isCompleted ? "点击取消完成标记" : "点击手动标记为已完成")
            .accessibilityLabel(
                target.isCompleted
                    ? (target.verifiedWithNewKey ? "取消完成标记" : "取消手动完成标记")
                    : "手动标记为已完成"
            )

            Image(systemName: target.kind.icon)
                .font(.system(size: 12))
                .foregroundStyle(Color.ksMuted)
                .frame(width: 16)

            VStack(alignment: .leading, spacing: 2) {
                Text(target.label)
                    .font(.ksBody.weight(.medium))
                    .foregroundStyle(target.verifiedWithNewKey ? Color.ksMuted : Color.ksInk)
                    .strikethrough(target.verifiedWithNewKey, color: Color.ksMuted)
                HStack(spacing: 6) {
                    Text(target.kind.label)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                    WorkspacePill(title: statusTitle, color: statusColor)
                }
                if let host = target.testHost, !host.isEmpty {
                    let endpoint = "\(endpointPrefix)\(host)\(target.testPort == 22 ? "" : ":\(target.testPort)")"
                    Text(verbatim: endpoint)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(endpoint)
                }
            }

            Spacer(minLength: 4)

            if needsHostRebind {
                Button("切换绑定") {
                    appState.performWorkspaceTask { await appState.switchManagedHostToNewKey(planID: plan.id, targetID: target.id) }
                }
                .buttonStyle(WorkspaceButtonStyle())
                .controlSize(.small)
                .help("将「\(linkedHost?.alias ?? target.label)」绑定切换为新密钥")
            }

            if let host = target.testHost, !host.isEmpty {
                Button {
                    verifyingTargetID = target.id
                    appState.performWorkspaceTask {
                        _ = await appState.verifyRotationTargetWithNewKey(planID: plan.id, targetID: target.id)
                        verifyingTargetID = nil
                    }
                } label: {
                    if isVerifying {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(target.verifiedWithNewKey ? "重测" : "验证新密钥")
                    }
                }
                .buttonStyle(WorkspaceButtonStyle())
                .controlSize(.small)
                .disabled(verifyingTargetID != nil)
            }

            RowIconButton(systemImage: "xmark", label: "从轮换清单移除「\(target.label)」", help: "从轮换清单移除") {
                targetPendingRemoval = target
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.ksSurface.opacity(0.85))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

struct AddRotationTargetSheet: View {
    @Bindable var appState: AppState
    let plan: KeyRotationPlan
    @Environment(\.dismiss) private var dismiss

    @State private var kind: RotationTargetKind = .gitService
    @State private var label = ""
    @State private var testHost = ""
    @State private var testUser = "git"
    @State private var testPort = "22"
    @State private var localError: String?

    private var availableHosts: [ManagedHost] {
        let existingHostIDs = Set(plan.targets.compactMap(\.hostID))
        return appState.payload.hosts.filter { !existingHostIDs.contains($0.id) }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "添加轮换目标", icon: "checklist",
                                 detail: "记录需要把旧密钥替换为新密钥的服务器或 Git 平台。")

            if !availableHosts.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("从已登记的 SSH 主机快速添加")
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksMuted)
                    ScrollView(.horizontal) {
                        HStack(spacing: 6) {
                            ForEach(availableHosts) { host in
                                Button {
                                    let already = host.keyID == plan.newKeyID
                                    let portSuffix = host.port == 22 ? "" : ":\(host.port)"
                                    let target = RotationTarget(
                                        label: "\(host.alias) (\(host.hostName)\(portSuffix))",
                                        kind: .managedHost,
                                        hostID: host.id,
                                        testHost: host.hostName,
                                        testUser: host.user,
                                        testPort: host.port,
                                        isCompleted: already,
                                        completedAt: already ? Date() : nil
                                    )
                                    dismiss()
                                    appState.performWorkspaceTask { await appState.addRotationTarget(planID: plan.id, target: target) }
                                } label: {
                                    Label(host.alias, systemImage: "server.rack")
                                }
                                .buttonStyle(WorkspaceButtonStyle())
                                .controlSize(.small)
                            }
                        }
                    }
                    .scrollIndicators(.hidden)
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("常用 Git 平台一键填入")
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksMuted)
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(GitHostCatalog.presets) { preset in
                            Button(preset.host) {
                                kind = .gitService
                                label = preset.label
                                testHost = preset.host
                                testUser = "git"
                                testPort = "22"
                                localError = nil
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                            .controlSize(.small)
                        }
                    }
                }
                .scrollIndicators(.hidden)
            }

            Divider()

            Picker("目标类型", selection: $kind) {
                Text("Git 平台").tag(RotationTargetKind.gitService)
                Text("外部服务器").tag(RotationTargetKind.server)
                Text("其他目标").tag(RotationTargetKind.other)
            }
            .onChange(of: kind) { _, newKind in
                if newKind == .gitService, testUser == "root" { testUser = "git" }
                if newKind == .server, testUser == "git" { testUser = "root" }
            }

            WorkspaceFieldGroup(title: "目标名称") {
                TextField("例如 GitHub 或 香港 VPS", text: $label).workspaceTextInput()
            }

            if kind != .other {
                HStack(spacing: 10) {
                    WorkspaceFieldGroup(title: "验证地址（用于一键测试）") {
                        TextField("github.com 或 IP", text: $testHost).workspaceTextInput()
                    }
                    WorkspaceFieldGroup(title: "用户") {
                        TextField("git / root", text: $testUser).workspaceTextInput()
                    }
                    .frame(width: 90)
                    WorkspaceFieldGroup(title: "端口") {
                        TextField("22", text: $testPort).workspaceTextInput()
                    }
                    .frame(width: 72)
                }
            }

            Label(
                kind == .other
                    ? "此目标没有自动连接验证，完成后请手动勾选。"
                    : "保存后可在清单中部署新公钥，并用「验证新密钥」确认登录。",
                systemImage: "info.circle"
            )
            .font(.ksDetail)
            .foregroundStyle(Color.ksMuted)
            .fixedSize(horizontal: false, vertical: true)

            if let localError {
                Text(localError)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksDanger)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("添加目标") {
                    let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanHost = testHost.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanUser = testUser.trimmingCharacters(in: .whitespacesAndNewlines)
                    let portTrimmed = testPort.trimmingCharacters(in: .whitespacesAndNewlines)
                    var portNum = 22
                    if kind != .other, !cleanHost.isEmpty {
                        guard let parsedPort = Int(portTrimmed), (1 ... 65535).contains(parsedPort) else {
                            localError = "端口必须是 1–65535 的数字"
                            return
                        }
                        portNum = parsedPort
                        let effectiveUser = cleanUser.isEmpty ? (kind == .gitService ? "git" : "root") : cleanUser
                        do {
                            try ManagedHost(alias: "target", hostName: cleanHost, user: effectiveUser, port: portNum).validate()
                        } catch {
                            localError = error.localizedDescription
                            return
                        }
                    }
                    let target = RotationTarget(
                        label: cleanLabel.isEmpty ? cleanHost : cleanLabel,
                        kind: kind,
                        testHost: kind == .other || cleanHost.isEmpty ? nil : cleanHost,
                        testUser: kind == .other || cleanUser.isEmpty ? nil : cleanUser,
                        testPort: portNum
                    )
                    dismiss()
                    appState.performWorkspaceTask { await appState.addRotationTarget(planID: plan.id, target: target) }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && testHost.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(24)
        .frame(width: 480)
        .background(Color.ksSurface)
    }
}

struct LinkRotationPairSheet: View {
    @Bindable var appState: AppState
    let currentKey: ManagedSSHKey
    @Environment(\.dismiss) private var dismiss

    @State private var oldKeyID: UUID?
    @State private var newKeyID: UUID?

    private var availableKeys: [ManagedSSHKey] {
        appState.payload.keys.filter { appState.activeRotationPlan(for: $0.id) == nil }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "关联密钥轮换进度", icon: "arrow.triangle.2.circlepath",
                                 detail: "将旧密钥与新替代密钥配对，追踪每个主机和 Git 平台的替换状态。")

            Label("旧密钥继续保留到所有目标都切换完成。新密钥会用于后续验证。", systemImage: "info.circle")
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .fixedSize(horizontal: false, vertical: true)

            Picker("待替换的旧密钥", selection: $oldKeyID) {
                Text("请选择…").tag(UUID?.none)
                ForEach(availableKeys) { k in
                    Text("\(k.name)（\(k.algorithm.displayName)）").tag(UUID?.some(k.id))
                }
            }

            Picker("新的替代密钥", selection: $newKeyID) {
                Text("请选择…").tag(UUID?.none)
                ForEach(availableKeys) { k in
                    Text("\(k.name)（\(k.algorithm.displayName)）").tag(UUID?.some(k.id))
                }
            }

            if availableKeys.count < 2 {
                Label("至少需要两把未参与其他轮换的密钥。", systemImage: "exclamationmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksWarning)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("开始追踪") {
                    guard let oldID = oldKeyID, let newID = newKeyID, oldID != newID else { return }
                    dismiss()
                    appState.performWorkspaceTask { await appState.startRotationPlan(oldKeyID: oldID, newKeyID: newID) }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(availableKeys.count < 2 || oldKeyID == nil || newKeyID == nil || oldKeyID == newKeyID)
            }
        }
        .padding(24)
        .frame(width: 440)
        .background(Color.ksSurface)
        .onAppear {
            if currentKey.algorithm.securityLevel >= .warning {
                oldKeyID = currentKey.id
                newKeyID = availableKeys.first(where: { $0.id != currentKey.id && $0.algorithm.securityLevel == .safe })?.id
            } else {
                newKeyID = currentKey.id
                oldKeyID = availableKeys.first(where: { $0.id != currentKey.id && $0.algorithm.securityLevel >= .warning })?.id
            }
        }
    }
}

/// Small trailing icon action in an inset row. The 22 pt frame keeps the click target usable even though the
/// glyph itself stays at 10 pt to avoid competing with the row's text buttons.
private struct RowIconButton: View {
    let systemImage: String
    let label: String
    let help: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: systemImage)
                .font(.system(size: 10, weight: .semibold))
                .foregroundStyle(Color.ksMuted)
                .frame(width: 22, height: 22)
                .contentShape(Rectangle())
        }
        .buttonStyle(WorkspaceSelectionStyle(selected: false))
        .accessibilityLabel(label)
        .help(help)
    }
}
