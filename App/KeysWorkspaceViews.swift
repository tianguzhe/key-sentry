import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

// MARK: - Keys Workspace

struct KeysWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var searchText = ""
    @State private var showGenerateSheet = false
    @State private var showImportSheet = false
    @State private var editingKey: ManagedSSHKey?
    @State private var keyPendingDeletion: ManagedSSHKey?

    private var query: String { searchText.trimmingCharacters(in: .whitespacesAndNewlines) }

    private var matchedHostByKey: [UUID: String] {
        guard !query.isEmpty else { return [:] }
        var matches: [UUID: String] = [:]
        for host in appState.payload.hosts {
            guard let id = host.keyID, matches[id] == nil else { continue }
            if [host.alias, host.hostName].contains(where: { $0.localizedCaseInsensitiveContains(query) }) {
                matches[id] = host.alias == host.hostName ? host.alias : "\(host.alias) · \(host.hostName)"
            }
        }
        return matches
    }

    private var filteredKeys: [ManagedSSHKey] {
        guard !query.isEmpty else { return appState.payload.keys }
        let hosts = matchedHostByKey
        return appState.payload.keys.filter { key in
            hosts[key.id] != nil || [key.name, key.comment, key.notes, key.algorithm.displayName, key.fingerprintSHA256, key.category.label]
                .contains { $0.localizedCaseInsensitiveContains(query) }
                || key.tags.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "密钥与证书", subtitle: "\(appState.payload.keys.count) 把密钥 · \(appState.payload.keys.count(where: { $0.certificate != nil })) 份关联证书") {
                HStack(spacing: 8) {
                    if !appState.payload.keys.isEmpty {
                        WorkspaceSearchField(prompt: "搜索密钥、指纹或主机", query: $searchText)
                            .frame(width: 220)
                    }
                    Button { showImportSheet = true } label: {
                        Label("导入私钥", systemImage: "square.and.arrow.down")
                    }
                    .buttonStyle(WorkspaceButtonStyle())

                    Button { showGenerateSheet = true } label: {
                        Label("生成密钥", systemImage: "plus")
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut("n", modifiers: [.command, .shift])
                }
            }

            if appState.payload.keys.isEmpty {
                WorkspaceEmptyState(title: "钥匙柜还是空的",
                                    detail: "可以生成新的 SSH 密钥，也可以把本机 ~/.ssh 里的私钥迁进来。",
                                    icon: "key") {
                    Button {
                        appState.selectedSection = .migration
                    } label: {
                        Label("迁移本机密钥", systemImage: "arrow.right")
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                }
            } else {
                HStack(spacing: 0) {
                    keyGrid
                    if let key = appState.payload.keys.first(where: { $0.id == appState.selectedKeyID }) {
                        keyDrawer(key)
                    }
                }
            }
        }
        .onChange(of: filteredKeys.map(\.id)) { _, ids in
            // Close the drawer when its key is filtered out or deleted; never auto-open one.
            if let selected = appState.selectedKeyID, !ids.contains(selected) {
                appState.selectedKeyID = nil
            }
        }
        .sheet(isPresented: $showGenerateSheet) {
            GenerateKeySheet(appState: appState)
        }
        .sheet(isPresented: $showImportSheet) {
            ImportKeySheet(appState: appState)
        }
        .sheet(item: $editingKey) { key in
            EditKeyMetadataSheet(appState: appState, key: key)
        }
        .confirmationDialog(
            "确认删除密钥「\(keyPendingDeletion?.name ?? "")」？",
            isPresented: Binding(isPresent: $keyPendingDeletion)
        ) {
            Button("确认删除", role: .destructive) {
                if let target = keyPendingDeletion {
                    keyPendingDeletion = nil
                    appState.performWorkspaceTask { await appState.deleteKey(target.id) }
                }
            }
        } message: {
            if let key = keyPendingDeletion { Text(appState.deletionSummary(for: key.id)) }
        }
    }

    private var keyGrid: some View {
        let hosts = matchedHostByKey
        return ScrollView {
            if filteredKeys.isEmpty {
                WorkspaceEmptyState(title: "没有匹配的密钥", detail: "试试名称、主机地址、标签或部分指纹。", icon: "magnifyingglass") {}
                    .padding(.top, 60)
            } else {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 214), spacing: 14)], spacing: 14) {
                    ForEach(filteredKeys) { key in
                        let selected = appState.selectedKeyID == key.id
                        Button {
                            appState.selectedKeyID = selected ? nil : key.id
                        } label: {
                            KeyTagCard(key: key, detail: hosts[key.id] ?? keyListDetail(for: key), selected: selected)
                        }
                        .buttonStyle(KeyTagButtonStyle(selected: selected))
                        .accessibilityAddTraits(selected ? [.isSelected] : [])
                        .accessibilityHint(selected ? "关闭详情" : "打开详情")
                        .contextMenu {
                            Button("编辑密钥信息…") { editingKey = key }
                            Button("复制公钥") { copyPublicKey(key, in: appState) }
                            Divider()
                            Button("删除", role: .destructive) { keyPendingDeletion = key }
                        }
                    }
                }
                .padding(.horizontal, WorkspaceMetrics.pageInset)
                .padding(.top, 4)
                .padding(.bottom, WorkspaceMetrics.pageBottomInset)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func keyDrawer(_ key: ManagedSSHKey) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text("密钥详情")
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksMuted)
                Spacer()
                Button {
                    appState.selectedKeyID = nil
                } label: {
                    Image(systemName: "xmark")
                        .frame(width: 26, height: 26)
                        .contentShape(Rectangle())
                }
                .buttonStyle(WorkspaceSelectionStyle(selected: false))
                .foregroundStyle(Color.ksMuted)
                .keyboardShortcut(.cancelAction)
                .help("关闭详情（Esc）")
                .accessibilityLabel("关闭详情")
            }
            .padding(.horizontal, 14)
            .frame(height: 40)
            Rectangle().fill(Color.ksLine).frame(height: 1)
            KeyDetailInspector(appState: appState, key: key)
                .id(key.id)
        }
        .frame(width: 500)
        .frame(maxHeight: .infinity)
        .background(Color.ksSurface)
        .overlay(alignment: .leading) {
            Rectangle().fill(Color.ksLine).frame(width: 1).allowsHitTesting(false)
        }
    }

    private func keyListDetail(for key: ManagedSSHKey) -> String {
        if let plan = appState.activeRotationPlan(for: key.id) {
            let notes = plan.retirementNotes(hosts: appState.payload.hosts, gitRoutes: appState.payload.gitRoutes)
            let status = notes.first ?? (plan.newKeyID == key.id ? "轮换已验证" : "已验证，可退役")
            return "\(key.algorithm.displayName) · \(status)"
        }
        let boundCount = appState.boundHosts(for: key.id).count
        if boundCount > 0 {
            return "\(key.algorithm.displayName) · \(boundCount) 台主机"
        }
        return key.algorithm.displayName
    }
}

private extension KeyCategory {
    var symbolName: String {
        switch self {
        case .vps: "server.rack"
        case .git: "arrow.triangle.branch"
        case .nas: "externaldrive.connected.to.line.below"
        case .networkDevice: "wifi.router"
        case .work: "briefcase"
        case .personal: "person.crop.circle"
        case .other: "key.horizontal"
        }
    }
}

private struct KeyCategoryPicker: View {
    @Binding var selection: KeyCategory

    var body: some View {
        Picker("用途分类", selection: $selection) {
            ForEach(KeyCategory.allCases) { category in
                Label(category.label, systemImage: category.symbolName)
                    .tag(category)
            }
        }
        .pickerStyle(.menu)
    }
}

private struct KeyTagCard: View {
    let key: ManagedSSHKey
    let detail: String
    let selected: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ZStack(alignment: .topTrailing) {
                VStack(spacing: 5) {
                    Image(systemName: key.category.symbolName)
                        .font(.system(size: 30, weight: .medium))
                        .frame(height: 34)
                        .accessibilityHidden(true)
                    Text(key.category.label)
                        .font(.ksLabel)
                }
                .foregroundStyle(Color.ksBrass)
                .frame(maxWidth: .infinity, minHeight: 84)
                if key.effectiveRisk >= .warning {
                    RiskBadge(severity: key.effectiveRisk)
                        .padding(9)
                }
            }
            .background(Color.ksCabinet)
            // Band is always dark, so status colors inside must resolve to their dark-scheme values.
            .environment(\.colorScheme, .dark)

            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(verbatim: key.name)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(Color.ksInk)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                    if key.certificate != nil {
                        Image(systemName: "checkmark.seal")
                            .foregroundStyle(Color.ksAccent)
                            .help("已关联 OpenSSH 证书")
                            .accessibilityLabel("已关联证书")
                    }
                }
                Text(verbatim: detail)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(1)
                Text(lastUsedText)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(1)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 11)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .background(Color.ksSurface)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .accessibilityElement(children: .combine)
    }

    private var lastUsedText: String {
        guard let date = key.lastUsedAt else { return "尚未用于签名" }
        return "上次签名：\(WorkspaceFormat.relative(date))"
    }
}

private struct KeyTagButtonStyle: ButtonStyle {
    var selected: Bool
    @Environment(\.isFocused) private var isFocused
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10)
        configuration.label
            .contentShape(shape)
            .opacity(configuration.isPressed ? 0.88 : 1)
            .overlay {
                shape.strokeBorder(borderColor, lineWidth: selected || isFocused ? 2 : 1)
                    .allowsHitTesting(false)
            }
            .onHover { hovering = $0 }
    }

    private var borderColor: Color {
        if selected || isFocused { return .ksAccent }
        return hovering ? .ksMuted : .ksLine
    }
}

@MainActor
func copyPublicKey(_ key: ManagedSSHKey, in appState: AppState) {
    WorkspaceClipboard.copy(key.publicKeyLine)
    appState.statusBanner = "已复制「\(key.name)」的公钥"
}

struct KeyDetailInspector: View {
    @Bindable var appState: AppState
    let key: ManagedSSHKey

    @State private var showEditMetaSheet = false
    @State private var showTestSheet = false
    @State private var showDeploySheet = false
    @State private var showExportSheet = false
    @State private var showCertSheet = false
    @State private var showLinkRotationSheet = false
    @State private var certInput = ""
    @State private var confirmDelete = false
    @State private var showPublicKey = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .center, spacing: 12) {
                        WorkspaceIcon(icon: key.category.symbolName, size: 44)
                        VStack(alignment: .leading, spacing: 4) {
                            Text(key.name)
                                .font(.ksHeading)
                                .foregroundStyle(Color.ksInk)
                                .accessibilityAddTraits(.isHeader)
                            Text("\(key.algorithm.displayName) · \(key.category.label)")
                                .font(.ksDetail)
                                .foregroundStyle(Color.ksMuted)
                        }
                        Spacer(minLength: 0)
                        RiskBadge(severity: key.effectiveRisk)
                    }

                    if !key.tags.isEmpty {
                        ScrollView(.horizontal) {
                            HStack(spacing: 5) {
                                ForEach(Array(key.tags.enumerated()), id: \.offset) { _, tag in
                                    WorkspacePill(title: tag, color: .ksInfo)
                                }
                            }
                        }
                        .scrollIndicators(.hidden)
                    }
                    if !key.notes.isEmpty {
                        Text(key.notes)
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksMuted)
                            .textSelection(.enabled)
                    }

                    HStack(spacing: 8) {
                        Button { copyPublicKey(key, in: appState) } label: {
                            Label("复制公钥", systemImage: "document.on.document")
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        Button { showTestSheet = true } label: {
                            Label("连通测试", systemImage: "network")
                        }
                        .buttonStyle(WorkspaceButtonStyle())

                        WorkspaceMenu("更多", icon: "ellipsis") {
                            Button("编辑密钥信息…") { showEditMetaSheet = true }
                            Button("部署公钥到服务器…") { showDeploySheet = true }
                            Button("导出加密 OpenSSH 私钥…") { showExportSheet = true }
                            if appState.activeRotationPlan(for: key.id) == nil, appState.payload.keys.count >= 2 {
                                Button("关联密钥轮换进度…") { showLinkRotationSheet = true }
                            }
                            Divider()
                            Button("删除密钥…", role: .destructive) { confirmDelete = true }
                        }
                    }
                }

                if let plan = appState.activeRotationPlan(for: key.id) {
                    KeyRotationProgressCard(appState: appState, plan: plan, currentKeyID: key.id)
                } else if let pair = appState.suggestedRotationPair(for: key) {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                            .foregroundStyle(Color.ksAccent)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("检测到正在轮换的密钥对：\(pair.oldKey.name) → \(pair.newKey.name)")
                                .font(.ksLabel)
                                .foregroundStyle(Color.ksInk)
                            Text("开启轮换进度追踪后，会自动整理已切换的主机与待替换的 Git / 服务器清单，并支持逐项用新密钥验证。")
                                .font(.ksDetail)
                                .foregroundStyle(Color.ksMuted)
                            Button("开始追踪轮换进度") {
                                appState.performWorkspaceTask { await appState.startRotationPlan(oldKeyID: pair.oldKey.id, newKeyID: pair.newKey.id) }
                            }
                            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                            .controlSize(.small)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.ksSelection.opacity(0.65))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                } else if key.algorithm.securityLevel >= .warning {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: key.algorithm.securityLevel == .critical ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(key.algorithm.securityLevel == .critical ? Color.ksDanger : .ksWarning)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("算法安全警告：\(key.algorithm.displayName)")
                                .font(.ksLabel)
                            Text(key.algorithm.securityReason)
                                .font(.ksBody)
                            Button("一键生成 P-384 替代密钥") {
                                appState.performWorkspaceTask { await appState.rotateWeakKeyToP384(key.id) }
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                            .controlSize(.small)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background((key.algorithm.securityLevel == .critical ? Color.ksDanger : Color.ksWarning).opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                Divider()

                KeyBoundServicesSection(appState: appState, key: key)

                Divider()

                WorkspaceSection(title: "公钥信息") {
                    CopyableKeyField(title: "SHA-256 指纹", value: key.fingerprintSHA256, font: .ksMono)

                    if !key.comment.isEmpty {
                        CopyableKeyField(title: "注释", value: key.comment, highlighted: false)
                    }

                    DisclosureGroup("查看公钥", isExpanded: $showPublicKey) {
                        Text(verbatim: key.publicKeyLine)
                            .font(.ksMono)
                            .foregroundStyle(Color.ksInk)
                            .lineSpacing(4)
                            .textSelection(.enabled)
                            .padding(.top, 8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .font(.ksDetail)
                }

                Divider()

                WorkspaceSection(title: "签名审批策略") {
                    VStack(alignment: .leading, spacing: 10) {
                        Picker("审批频率", selection: policyBinding) {
                            Text("每次请求都确认").tag(0)
                            Text("批准后免确认 5 分钟").tag(1)
                            Text("批准后免确认 30 分钟").tag(2)
                            Text("保险库解锁期间自动放行").tag(3)
                        }
                        .pickerStyle(.menu)
                        .fixedSize(horizontal: true, vertical: false)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Divider()

                WorkspaceSection(title: "OpenSSH CA 证书") {
                    VStack(alignment: .leading, spacing: 8) {
                        if let cert = key.certificate {
                            HStack {
                                Text(cert.keyID.isEmpty ? cert.certType : cert.keyID)
                                    .font(.ksLabel)
                                Spacer()
                                TimelineView(.explicit([Date(), cert.validAfter, cert.validBefore.addingTimeInterval(-7 * 86_400), cert.validBefore].sorted())) { context in
                                    let state = cert.validity(at: context.date)
                                    WorkspacePill(title: state.rawValue, color: state == .valid ? .ksSuccess : (state == .expired ? .ksDanger : .ksWarning))
                                }
                            }
                            Text("Principals: \(cert.validPrincipals.joined(separator: ", "))")
                                .font(.ksDetail)
                            Text("本地有效期：\(cert.validAfter.formatted()) → \(cert.validBefore.formatted())")
                                .font(.ksDetail)
                                .foregroundStyle(cert.isExpired() ? Color.ksDanger : .ksMuted)
                            Text("CA 指纹：\(cert.caFingerprintSHA256)")
                                .font(.ksMono)
                                .foregroundStyle(Color.ksMuted)
                        } else {
                            Text("尚未关联证书。")
                                .font(.ksDetail)
                                .foregroundStyle(Color.ksMuted)
                        }
                        Button(key.certificate == nil ? "导入 CA 证书 (*-cert.pub)" : "更新 CA 证书") {
                            certInput = ""
                            showCertSheet = true
                        }
                        .buttonStyle(WorkspaceButtonStyle())
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .font(.ksBody)
            .padding(.horizontal, 18)
            .padding(.vertical, 18)
            .frame(maxWidth: 832, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .sheet(isPresented: $showEditMetaSheet) {
            EditKeyMetadataSheet(appState: appState, key: key)
        }
        .sheet(isPresented: $showTestSheet) {
            ConnectivityTestSheet(appState: appState, initialKeyID: key.id)
        }
        .sheet(isPresented: $showDeploySheet) {
            DeployKeySheet(appState: appState, key: key)
        }
        .sheet(isPresented: $showExportSheet) {
            HighStrengthOpenSSHExportSheet(appState: appState, key: key)
        }
        .sheet(isPresented: $showLinkRotationSheet) {
            LinkRotationPairSheet(appState: appState, currentKey: key)
        }
        .sheet(isPresented: $showCertSheet) {
            VStack(alignment: .leading, spacing: 12) {
                WorkspaceSheetHeader(title: "关联 CA 证书", icon: "checkmark.seal",
                                     detail: "粘贴 OpenSSH 公钥证书（*-cert.pub）。")
                TextEditor(text: $certInput)
                    .font(.ksMono)
                    .frame(height: 120)
                    .padding(6)
                    .workspaceSurface(cornerRadius: 8)
                    .accessibilityLabel("OpenSSH 公钥证书")
                WorkspaceSheetFooter {
                    Spacer()
                    Button("取消") { showCertSheet = false }
                        .buttonStyle(WorkspaceButtonStyle())
                        .keyboardShortcut(.cancelAction)
                    Button("校验证书公钥并关联") {
                        let txt = certInput
                        showCertSheet = false
                        appState.performWorkspaceTask { await appState.attachCertificate(to: key.id, certText: txt) }
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .disabled(certInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(24)
            .frame(width: 460)
            .background(Color.ksSurface)
        }
        .confirmationDialog("确认删除密钥「\(key.name)」？", isPresented: $confirmDelete) {
            Button("确认删除", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteKey(key.id) }
            }
        } message: {
            Text(appState.deletionSummary(for: key.id))
        }
    }

    private var policyBinding: Binding<Int> {
        Binding(
            get: {
                switch key.approvalPolicy {
                case .alwaysAsk: return 0
                case .approveForMinutes(let m) where m <= 10: return 1
                case .approveForMinutes: return 2
                case .autoWhileUnlocked: return 3
                }
            },
            set: { newVal in
                let policy: ApprovalPolicy
                switch newVal {
                case 0: policy = .alwaysAsk
                case 1: policy = .approveForMinutes(5)
                case 2: policy = .approveForMinutes(30)
                default: policy = .autoWhileUnlocked
                }
                appState.performWorkspaceTask { await appState.editKey(key.id) { $0.approvalPolicy = policy } }
            }
        )
    }
}

private struct CopyableKeyField: View {
    let title: String
    let value: String
    var font: Font = .ksBody
    var highlighted = true

    @State private var copyFeedback: UUID?

    var body: some View {
        Group {
            if highlighted {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 12) {
                        fieldLabel
                        Spacer(minLength: 0)
                        copyButton
                    }
                    fieldValue
                }
                .padding(.horizontal, 12)
                .padding(.top, 2)
                .padding(.bottom, 9)
                .background(Color.ksNavigation, in: RoundedRectangle(cornerRadius: 8))
            } else {
                HStack(alignment: .center, spacing: 12) {
                    fieldLabel
                        .frame(minWidth: 46, alignment: .leading)
                    fieldValue
                    copyButton
                }
                .padding(.horizontal, 12)
            }
        }
        .task(id: copyFeedback) {
            guard copyFeedback != nil else { return }
            try? await Task.sleep(for: .seconds(2))
            if !Task.isCancelled { copyFeedback = nil }
        }
    }

    private var fieldLabel: some View {
        Text(title).font(.ksLabel).foregroundStyle(Color.ksInk)
    }

    private var fieldValue: some View {
        Text(verbatim: value)
            .font(font)
            .foregroundStyle(Color.ksInk)
            .lineSpacing(3)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var copyButton: some View {
        Button {
            if WorkspaceClipboard.copy(value) {
                copyFeedback = UUID()
                AccessibilityNotification.Announcement("已复制\(title)").post()
            }
        } label: {
            Label(copyFeedback == nil ? "复制" : "已复制",
                  systemImage: copyFeedback == nil ? "document.on.document" : "checkmark")
        }
        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
        .accessibilityLabel("复制\(title)")
        .help("复制\(title)")
        .fixedSize()
    }

}

struct EditKeyMetadataSheet: View {
    @Bindable var appState: AppState
    let key: ManagedSSHKey
    @Environment(\.dismiss) private var dismiss

    @State private var original: KeyMetadata?
    @State private var saving = false
    @State private var localError: String?
    @State private var name = ""
    @State private var category: KeyCategory = .vps
    @State private var tagsText = ""
    @State private var notes = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "编辑密钥信息", icon: "pencil")

            WorkspaceFieldGroup(title: "显示名称") {
                TextField("例如工作密钥", text: $name).workspaceTextInput()
                    .accessibilityLabel("显示名称")
            }

            KeyCategoryPicker(selection: $category)

            WorkspaceFieldGroup(title: "标签") {
                TextField("用逗号分隔", text: $tagsText).workspaceTextInput()
                    .accessibilityLabel("标签")
            }

            WorkspaceFieldGroup(title: "备注") {
                TextEditor(text: $notes)
                    .font(.ksBody)
                    .padding(6)
                    .frame(height: 80)
                    .workspaceSurface(cornerRadius: 8)
                    .accessibilityLabel("备注")
            }

            if let localError { Text(localError).foregroundStyle(Color.ksDanger) }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("保存") {
                    guard let original, !saving else { return }
                    var edited = original
                    edited.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    edited.category = category
                    edited.tags = tagsText.replacingOccurrences(of: "，", with: ",").split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
                    edited.notes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
                    let draft = edited
                    saving = true
                    appState.performWorkspaceTask {
                        let saved = await appState.editKey(key.id) { draft.applyChanges(since: original, to: &$0) }
                        saving = false
                        if saved {
                            appState.statusBanner = "已保存「\(draft.name)」"
                            dismiss()
                        } else { localError = appState.errorBanner }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .disabled(saving)
        .interactiveDismissDisabled(saving)
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
        .onAppear {
            original = KeyMetadata(key)
            name = key.name
            category = key.category
            tagsText = key.tags.joined(separator: ", ")
            notes = key.notes
        }
    }
}

struct GenerateKeySheet: View {
    @Bindable var appState: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var name = ""
    @State private var kind = "ecdsaP384"
    @State private var category: KeyCategory = .vps
    @State private var comment = "keysentry-mac"
    @State private var policyTag = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "生成 SSH 密钥", icon: "key",
                                 detail: "新密钥将加密存入本机保险库。")

            WorkspaceFieldGroup(title: "密钥名称") {
                TextField("例如 GitHub", text: $name).workspaceTextInput()
            }
            WorkspaceFieldGroup(title: "公钥注释") {
                TextField("可选", text: $comment).workspaceTextInput()
            }

            Picker("算法", selection: $kind) {
                Text("ECDSA P-384（应用默认）").tag("ecdsaP384")
                Text("RSA-4096（传统兼容）").tag("rsa4096")
                Text("Ed25519").tag("ed25519")
            }

            KeyCategoryPicker(selection: $category)

            Picker("默认审批策略", selection: $policyTag) {
                Text("每次弹窗确认").tag(0)
                Text("批准后免确认 5 分钟").tag(1)
                Text("解锁期间自动放行").tag(2)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("生成并存入保险库") {
                    let pol: ApprovalPolicy = policyTag == 0 ? .alwaysAsk : (policyTag == 1 ? .approveForMinutes(5) : .autoWhileUnlocked)
                    dismiss()
                    appState.performWorkspaceTask {
                        await appState.generateKey(name: name, kind: kind, category: category, comment: comment, policy: pol)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            }
        }
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
    }
}

struct ImportKeySheet: View {
    @Bindable var appState: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var fileURL: URL?
    @State private var name = ""
    @State private var passphrase = ""
    @State private var category: KeyCategory = .vps
    @State private var localError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "导入私钥", icon: "square.and.arrow.down",
                                 detail: "选择本机的私钥文件并加密存入保险库。")

            HStack {
                Text(fileURL?.path ?? "未选择私钥文件")
                    .font(.ksDetail)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button("选择文件...") {
                    let panel = NSOpenPanel()
                    panel.directoryURL = KeySentryPaths.sshDirectory
                    panel.showsHiddenFiles = true
                    panel.canChooseFiles = true
                    panel.canChooseDirectories = false
                    if panel.runModal() == .OK, let url = panel.url {
                        fileURL = url
                        if name.isEmpty { name = url.lastPathComponent }
                    }
                }
            }

            WorkspaceFieldGroup(title: "显示名称") {
                TextField("选择文件后自动填入", text: $name).workspaceTextInput()
                    .accessibilityLabel("显示名称")
            }
            WorkspaceFieldGroup(title: "原私钥口令") {
                SecureField("未设置口令时留空", text: $passphrase).workspaceTextInput()
                    .accessibilityLabel("原私钥口令")
            }

            KeyCategoryPicker(selection: $category)

            Text("导入后可在「零明文迁移」中验证连接并删除原文件。")
                .font(.ksDetail)

            if let localError {
                Text(localError).font(.ksDetail).foregroundStyle(Color.ksDanger)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("导入") {
                    guard let url = fileURL else { return }
                    let pass = passphrase
                    appState.performWorkspaceTask {
                        do {
                            // importPrivateKeyFile returns the stored key when the fingerprint is already in the
                            // vault; the chosen name and category are then ignored, so say so instead of "imported".
                            let existingIDs = Set(appState.payload.keys.map(\.id))
                            let (imported, _) = try await appState.importPrivateKeyFile(
                                url: url,
                                passphrase: pass.isEmpty ? nil : pass,
                                name: name,
                                category: category,
                                policy: category.isHighValue ? .alwaysAsk : .approveForMinutes(5)
                            )
                            passphrase = ""
                            appState.selectedKeyID = imported.id
                            appState.statusBanner = existingIDs.contains(imported.id)
                                ? "该密钥已在保险库中（「\(imported.name)」），未重复导入"
                                : "已导入「\(imported.name)」"
                            dismiss()
                        } catch {
                            localError = error.localizedDescription
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(fileURL == nil)
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
    }
}

struct DeployKeySheet: View {
    @Bindable var appState: AppState
    let key: ManagedSSHKey
    @Environment(\.dismiss) private var dismiss

    @State private var host: String
    @State private var user: String
    @State private var port: String
    @State private var alias = ""
    private let serverRejectedKey: Bool

    /// `rejectedBy` is the host whose server just refused this key: it prefills the destination, and the password
    /// command becomes the primary path because pushing needs a key-based login that the user likely lacks.
    init(appState: AppState, key: ManagedSSHKey, rejectedBy target: ManagedHost? = nil) {
        self.appState = appState
        self.key = key
        serverRejectedKey = target != nil
        _host = State(initialValue: target?.hostName ?? "")
        _user = State(initialValue: target?.user ?? "root")
        _port = State(initialValue: target.map { String($0.port) } ?? "22")
    }

    private var destination: Result<ManagedHost, Error> {
        Result {
            let address = host.trimmingCharacters(in: .whitespacesAndNewlines)
            let login = user.trimmingCharacters(in: .whitespacesAndNewlines)
            let target = ManagedHost(alias: alias.isEmpty ? address : alias, hostName: address,
                                     user: login.isEmpty ? "root" : login, port: try ManagedHost.parsePort(port))
            try target.validate()
            if !alias.isEmpty, let conflict = appState.payload.aliasConflict(for: alias, excluding: nil) { throw conflict }
            return target
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspaceSheetHeader(title: "部署公钥", icon: "server.rack", detail: key.name)
            if serverRejectedKey {
                Label("服务器刚刚拒绝了这把密钥，通常说明还没有其他可免密登录的方式，直接推送多半会失败。请复制下方命令在终端执行，用服务器密码完成部署，再回到主机页点「验证绑定密钥」。",
                      systemImage: "info.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksWarning)
                    .fixedSize(horizontal: false, vertical: true)
            }

            WorkspaceFieldGroup(title: "服务器地址") {
                TextField("域名或 IP 地址", text: $host).workspaceTextInput()
                    .accessibilityLabel("服务器地址")
                    .splitsPastedDestination(host: $host, user: $user, port: $port)
            }
            HStack(spacing: 12) {
                WorkspaceFieldGroup(title: "用户名") {
                    TextField("用户名", text: $user).workspaceTextInput()
                }
                WorkspaceFieldGroup(title: "端口") {
                    TextField("22", text: $port).workspaceTextInput()
                        .accessibilityLabel("端口")
                }
                .frame(width: 90)
            }
            WorkspaceFieldGroup(title: "保存为主机别名") {
                TextField("可选", text: $alias).workspaceTextInput()
                    .accessibilityLabel("主机别名")
            }

            let target = try? destination.get()
            if let target {
                let snippet = RemoteSSHTools.deployCommandSnippet(publicKeyLine: key.publicKeyLine,
                                                                  user: target.user, host: target.hostName, port: target.port)
                WorkspaceCard(title: "在终端使用密码部署", icon: "terminal") {
                    Text("已可免密连接时，也可直接推送公钥。")
                        .font(.ksDetail).foregroundStyle(Color.ksMuted)
                    HStack {
                        Text(snippet).font(.ksMono).lineLimit(3).textSelection(.enabled)
                        Button("复制") {
                            WorkspaceClipboard.copy(snippet)
                            appState.statusBanner = "已复制一键部署命令"
                        }.controlSize(.small)
                    }
                }
            } else if case .failure(let error) = destination, !host.isEmpty || port != "22" {
                Text(error.localizedDescription).font(.ksDetail).foregroundStyle(Color.ksDanger)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("推送公钥") {
                    guard let target else { return }
                    let saveAlias = alias.isEmpty ? nil : target.alias
                    dismiss()
                    appState.performWorkspaceTask {
                        await appState.deployPublicKey(key: key, user: target.user, host: target.hostName, port: target.port, saveAlias: saveAlias)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: serverRejectedKey ? .secondary : .primary))
                .disabled(target == nil)
            }
        }
        .padding(24)
        .frame(width: 500)
        .background(Color.ksSurface)
    }
}

struct HighStrengthOpenSSHExportSheet: View {
    @Bindable var appState: AppState
    let key: ManagedSSHKey
    @Environment(\.dismiss) private var dismiss

    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var exportError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "导出加密 OpenSSH 私钥", icon: "lock.doc",
                                 detail: "采用 bcrypt（100 轮）与 AES-256-GCM 加密，可用于 OpenSSH 客户端。")

            WorkspaceFieldGroup(title: "导出口令") {
                SecureField("至少 8 位", text: $passphrase).workspaceTextInput()
                    .accessibilityLabel("导出口令")
            }
            WorkspaceFieldGroup(title: "确认导出口令") {
                SecureField("再次输入口令", text: $confirm).workspaceTextInput()
                    .accessibilityLabel("确认导出口令")
            }

            if let exportError { Text(exportError).font(.ksDetail).foregroundStyle(Color.ksDanger) }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("选择保存位置并导出...") {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "id_\(key.name.replacingOccurrences(of: " ", with: "_"))_encrypted"
                    if panel.runModal() == .OK, let url = panel.url {
                        do { try appState.store.validateExportDestination(url) }
                        catch { exportError = error.localizedDescription; return }
                        let pw = passphrase
                        passphrase = ""
                        confirm = ""
                        dismiss()
                        appState.performWorkspaceTask {
                            await appState.exportHighStrengthOpenSSHKey(key: key, to: url, passphrase: pw)
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(passphrase.count < 8 || passphrase != confirm)
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
    }
}
