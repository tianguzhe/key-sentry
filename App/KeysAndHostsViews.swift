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
            isPresented: Binding(
                get: { keyPendingDeletion != nil },
                set: { if !$0 { keyPendingDeletion = nil } }
            )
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
private func copyPublicKey(_ key: ManagedSSHKey, in appState: AppState) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(key.publicKeyLine, forType: .string)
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
            let pasteboard = NSPasteboard.general
            pasteboard.clearContents()
            if pasteboard.setString(value, forType: .string) {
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
                            let (imported, _) = try await appState.importPrivateKeyFile(
                                url: url,
                                passphrase: pass.isEmpty ? nil : pass,
                                name: name,
                                category: category,
                                policy: category.isHighValue ? .alwaysAsk : .approveForMinutes(5)
                            )
                            passphrase = ""
                            appState.statusBanner = "已导入「\(imported.name)」"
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

    @State private var host = ""
    @State private var user = "root"
    @State private var port = "22"
    @State private var alias = ""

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

            WorkspaceFieldGroup(title: "服务器地址") {
                TextField("域名或 IP 地址", text: $host).workspaceTextInput()
                    .accessibilityLabel("服务器地址")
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
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(snippet, forType: .string)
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
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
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

// MARK: - Hosts Workspace

private enum HostKind {
    static func icon(isGit: Bool) -> String {
        isGit ? "chevron.left.forwardslash.chevron.right" : "server.rack"
    }
}

struct HostsWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var showAddHost = false
    @State private var showKnownHosts = false
    @State private var editingRoute: GitIdentityRoute?
    @State private var showAddRoute = false
    @State private var addRoutePrefillHost = "github.com"
    @State private var searchText = ""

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
                    } else if appState.selectedHostsTab == .gitRoutes && !appState.payload.gitRoutes.isEmpty {
                        Button {
                            addRoutePrefillHost = "github.com"
                            showAddRoute = true
                        } label: {
                            Label("添加规则", systemImage: "plus")
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .disabled(appState.payload.keys.isEmpty)
                    }

                    WorkspaceMenu("更多", icon: "ellipsis") {
                        Button("管理已知主机…") { showKnownHosts = true }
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
                                        detail: "添加常用服务器，或从本机 SSH 配置迁入已有主机；多账号 Git 仓库可直接切到「Git 路径路由」免别名自动选键。",
                                        icon: "server.rack") {
                        HStack(spacing: 8) {
                            Button("配置 Git 路径路由") { appState.selectedHostsTab = .gitRoutes }
                                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                            Button("查看迁移向导") { appState.selectedSection = .migration }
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
        .sheet(isPresented: $showKnownHosts) {
            VStack(alignment: .leading, spacing: 14) {
                WorkspaceSheetHeader(title: "已知主机", icon: "key.horizontal", detail: "~/.ssh/known_hosts")
                KnownHostsWorkspaceView().workspaceSurface(cornerRadius: 10)
                WorkspaceSheetFooter {
                    Spacer()
                    Button("完成") { showKnownHosts = false }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .keyboardShortcut(.cancelAction)
                }
            }
            .padding(24)
            .frame(width: 910, height: 560)
            .background(Color.ksSurface)
        }
    }

    private var pageTitle: String {
        appState.selectedHostsTab == .hosts ? "SSH 主机" : appState.selectedHostsTab.title
    }

    private var pageSubtitle: String {
        switch appState.selectedHostsTab {
        case .hosts: hostsSubtitle
        case .gitRoutes: "按仓库路径为 Git 选择 SSH 密钥。"
        }
    }

    private var hostsSubtitle: String {
        let gitCount = appState.payload.hosts.count { AppState.isGitServiceHost($0.hostName, user: $0.user) }
        let routeCount = appState.payload.gitRoutes.count
        return "\(appState.payload.hosts.count - gitCount) 台 SSH 主机 · \(gitCount) 个 Git 主机 · \(routeCount) 条 Git 路径路由"
    }

    private var hostList: some View {
        VStack(spacing: 0) {
            WorkspaceSearchField(prompt: "搜索别名、主机或用户", query: $searchText)
                .padding(10)
            Rectangle().fill(Color.ksLine).frame(height: 1)
            if filteredHosts.isEmpty {
                WorkspaceEmptyState(title: "没有匹配的主机", detail: "试试别名、地址、用户名或端口。", icon: "magnifyingglass") {}
            } else {
                OrderedHostList(hosts: filteredHosts, selection: $appState.selectedHostID) { id, anchor, after, visibleIDs in
                    appState.performWorkspaceTask {
                        await appState.moveHost(id, relativeTo: anchor, after: after, visibleIDs: visibleIDs)
                    }
                }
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
    @State private var confirmDeleteHost = false

    /// Git hosting services (GitHub, Codeup, …) only allow `git` over SSH: no shell, no `sshd -T`.
    private var isGit: Bool { AppState.isGitServiceHost(host.hostName, user: host.user) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .top) {
                        WorkspaceSheetHeader(title: host.alias, icon: HostKind.icon(isGit: isGit),
                                             detail: "\(host.user)@\(host.hostName):\(host.port)")
                        WorkspacePill(title: isGit ? "Git 服务" : "SSH 主机", color: isGit ? .ksInfo : .ksAccent)
                    }
                    HStack(spacing: 8) {
                        Button(host.keyID == nil ? "测试 SSH 登录" : "验证绑定密钥") {
                            appState.performWorkspaceTask { await appState.verifyHost(host) }
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .disabled(appState.hostChecks[host.id]?[host.keyID == nil ? .login : .key]?.running == true)

                        if !isGit {
                            Button("巡检 sshd") {
                                appState.performWorkspaceTask { await appState.auditRemoteHost(host) }
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                            .disabled(appState.hostChecks[host.id]?[.audit]?.running == true)
                        }

                        WorkspaceMenu("更多", icon: "ellipsis") {
                            if host.keyID != nil {
                                Button("测试当前 SSH 配置") { appState.performWorkspaceTask { await appState.testConfiguredLogin(host) } }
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
                            if check.hostIdentityFailed {
                                HostFingerprintCheckButton(endpoint: check.hostKeyEndpoint)
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                Divider()

                WorkspaceSection(title: "连接参数") {
                    VStack(alignment: .leading, spacing: 6) {
                        let boundKey = appState.payload.keys.first { $0.id == host.keyID }
                        LabeledContent("绑定密钥") {
                            Text(boundKey.map { "\($0.name) (\($0.algorithm.displayName))" } ?? "未指定（将由 Agent 自动尝试）")
                        }
                        LabeledContent("SSH 命令") {
                            HStack {
                                Text("ssh \(host.alias)").font(.ksMono)
                                Button("复制") {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString("ssh \(host.alias)", forType: .string)
                                }
                                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                            }
                        }
                        LabeledContent("保活心跳") {
                            Text("ServerAliveInterval \(host.serverAliveInterval)s × \(host.serverAliveCountMax)")
                                .font(.ksDetail)
                        }
                        if !host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            LabeledContent("附加 SSH 选项") {
                                Text(host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines))
                                    .font(.ksMono)
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }

                if !isGit, let report = appState.remoteAuditReports[host.id] {
                    Divider()

                    WorkspaceSection(title: "sshd 巡检结果") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(report.fromConfigFile ? "来源：sshd_config 文件片段（实际生效值未确认）" : "来源：sshd -T 生效配置")
                                .font(.ksLabel)
                            Text(report.checkedAt.formatted()).font(.ksDetail).foregroundStyle(Color.ksMuted)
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
                                            Text(f.recommendation).font(.ksDetail).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                                HStack {
                                    Text("建议加固脚本（先确认私钥可登录再执行）：")
                                        .font(.ksLabel)
                                    Spacer()
                                    Button("复制加固命令") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(report.hardeningSnippet, forType: .string)
                                        appState.statusBanner = "已复制 \(host.alias) 的 sshd 加固脚本"
                                    }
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
        .confirmationDialog("确认删除主机「\(host.alias)」？", isPresented: $confirmDeleteHost) {
            Button("确认删除", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteHost(host.id) }
            }
        } message: {
            Text("将从 KeySentry 受管主机列表及 ~/.ssh/config.d/keysentry.conf 中移除该配置（不会删除保险库内的密钥）。")
        }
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
                       sourceEntry.hostName == host.hostName, sourceEntry.user == host.user, sourceEntry.port == host.port {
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
                        case .failed(let message): localError = message
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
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
                                    icon: "arrow.triangle.branch") {
                    if appState.payload.keys.isEmpty {
                        Button("前往密钥与证书") { appState.selectedSection = .keys }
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
                            isPresented: Binding(get: { deletingRoute != nil }, set: { if !$0 { deletingRoute = nil } }),
                            presenting: deletingRoute) { route in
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
                } else if appState.isTakeoverEnabled {
                    Label("SSH 已接管", systemImage: "checkmark.circle").foregroundStyle(Color.ksSuccess)
                } else if appState.hasManagedSSHConfig {
                    Button("复制 Include") { appState.copyManagedSSHInclude() }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                } else {
                    Button("生成托管配置") { Task { await appState.toggleTakeover(true) } }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }
            .font(.ksDetail)
            WorkspaceSearchField(prompt: "粘贴仓库地址，例如 git@github.com:team/app.git", query: $probeInput)
            if let res = probeResult {
                if let route = res.route, let key = res.key {
                    Label("\(route.displayPattern)  →  \(key.name)", systemImage: "key")
                        .font(.ksLabel).foregroundStyle(Color.ksAccent)
                    if appState.blockedGitRouteHosts.contains(route.normalizedHost) {
                        Label("现有 SSH 设置与独立选键冲突，托管路由已暂停", systemImage: "exclamationmark.triangle")
                            .font(.ksDetail).foregroundStyle(Color.ksWarning)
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
        return HStack(spacing: 12) {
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
            .frame(maxWidth: .infinity, alignment: .leading)
            Image(systemName: "arrow.right").font(.caption).foregroundStyle(Color.ksMuted).accessibilityHidden(true)
            HStack(spacing: 6) {
                if let key = appState.payload.keys.first(where: { $0.id == route.keyID }) {
                    Button {
                        appState.selectedKeyID = key.id
                        appState.selectedSection = .keys
                    } label: {
                        Label(key.name, systemImage: "key").font(.ksLabel).foregroundStyle(Color.ksAccent)
                            .lineLimit(1).truncationMode(.middle)
                    }
                    .buttonStyle(.plain)
                    .help("查看\(key.name) · \(key.algorithm.displayName)")
                    if let cert = key.certificate, !cert.isExpired(), !cert.isNotYetValid() {
                        Image(systemName: "checkmark.seal").help("已关联有效证书").accessibilityLabel("已关联有效证书")
                    }
                } else {
                    Text("密钥已删除").foregroundStyle(Color.ksDanger)
                }
            }
            .frame(width: 206, alignment: .leading)
            Menu {
                Button("编辑规则…") { onEditRoute(route) }
                Button("删除规则…", role: .destructive) { deletingRoute = route }
            } label: {
                Image(systemName: "ellipsis.circle").frame(width: 24, height: 24)
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .accessibilityLabel("\(route.displayPattern) 的操作")
        }
        .padding(.horizontal, 14).frame(minHeight: 46)
        .background(matched ? Color.ksSelection : Color.clear)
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
                Label(conflict, systemImage: "exclamationmark.circle").font(.ksDetail).foregroundStyle(Color.ksDanger)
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
                        case .failed(let message): localError = message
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
        WorkspaceSection(title: "已绑定的主机与 Git 路径路由") {
            VStack(alignment: .leading, spacing: 10) {
                if boundHosts.isEmpty && boundGitRoutes.isEmpty {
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
                                .font(.caption.weight(.medium))
                                .foregroundStyle(Color.ksMuted)
                            Spacer()
                            if externalServices.count > 1 {
                                Button("全部移除") {
                                    appState.performWorkspaceTask { await appState.dismissAllObservedServices(for: key.id) }
                                }
                                .buttonStyle(.plain)
                                .font(.caption)
                                .foregroundStyle(Color.ksMuted)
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
                            isPresented: Binding(get: { deletingGitRoute != nil }, set: { if !$0 { deletingGitRoute = nil } }),
                            presenting: deletingGitRoute) { route in
            Button("删除规则", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteGitRoute(route.id) }
            }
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
                        .font(.caption)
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

            Button {
                editingGitRoute = route
            } label: {
                Image(systemName: "pencil")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Color.ksMuted)
            }
            .buttonStyle(.plain)
            .help("编辑路由「\(route.displayPattern)」")

            Button {
                deletingGitRoute = route
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Color.ksMuted)
            }
            .buttonStyle(.plain)
            .help("删除路由「\(route.displayPattern)」")
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.ksInset.opacity(0.6))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private func boundHostRow(_ host: ManagedHost) -> some View {
        let isGit = AppState.isGitServiceHost(host.hostName, user: host.user)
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

            Button {
                appState.performWorkspaceTask { await appState.unbindHost(host.id) }
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Color.ksMuted)
            }
            .buttonStyle(.plain)
            .help("解除与「\(host.alias)」的绑定")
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
                Text("已签名 \(svc.useCount) 次 · 最近 \(svc.lastUsedAt.formatted(.relative(presentation: .named)))")
                    .font(.caption)
                    .foregroundStyle(Color.ksMuted)
            }

            Spacer(minLength: 6)

            Button("登记并绑定") {
                hostSheetRequest = HostSheetRequest(service: svc)
            }
            .buttonStyle(WorkspaceButtonStyle())
            .controlSize(.small)

            Button {
                appState.performWorkspaceTask { await appState.dismissObservedService(svc.id, for: key.id) }
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Color.ksMuted)
            }
            .buttonStyle(.plain)
            .help("从推荐列表移除「\(svc.displayAddress)」")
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

    private var oldKey: ManagedSSHKey? {
        appState.payload.keys.first { $0.id == plan.oldKeyID }
    }

    private var newKey: ManagedSSHKey? {
        appState.payload.keys.first { $0.id == plan.newKeyID }
    }

    private var isViewingNewKey: Bool {
        currentKeyID == plan.newKeyID
    }

    var body: some View {
        let notes = plan.retirementNotes(hosts: appState.payload.hosts, gitRoutes: appState.payload.gitRoutes)
        let ready = notes.isEmpty
        let tint: Color = ready ? .ksSuccess : .ksAccent

        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: ready ? "checkmark.seal.fill" : "arrow.triangle.2.circlepath.circle.fill")
                    .foregroundStyle(tint)
                VStack(alignment: .leading, spacing: 2) {
                    Text(ready ? "密钥轮换已完成" : "密钥轮换进度")
                        .font(.ksLabel)
                        .foregroundStyle(Color.ksInk)
                    Text("\(oldKey?.name ?? "旧密钥")（\(oldKey?.algorithm.displayName ?? "")） → \(newKey?.name ?? "新密钥")（\(newKey?.algorithm.displayName ?? "")）")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
                Spacer()
                WorkspacePill(title: plan.totalCount > 0 ? "\(plan.completedCount) / \(plan.totalCount) 已标记" : "未添加目标", color: tint)
                if let counterpart = isViewingNewKey ? oldKey : newKey {
                    Button(isViewingNewKey ? "查看旧密钥" : "查看新密钥") {
                        appState.selectedKeyID = counterpart.id
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .controlSize(.small)
                }
            }

            if !notes.isEmpty, plan.totalCount > 0 {
                Text(notes.joined(separator: " · ")).font(.ksDetail).foregroundStyle(Color.ksMuted)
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
                .accessibilityHidden(true)
            }

            if plan.targets.isEmpty {
                Text("暂无待替换目标。点击下方「添加目标」，记录这把旧密钥用过的所有服务器或 Git 平台（如 GitHub、VPS）。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            } else {
                VStack(spacing: 8) {
                    ForEach(plan.targets) { target in
                        targetRow(target)
                    }
                }
            }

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

                Spacer()

                if ready, let oldKey {
                    Button("安全删除旧密钥", role: .destructive) {
                        confirmDeleteOldKey = true
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                    .controlSize(.small)
                    .help("删除旧密钥「\(oldKey.name)」并结束本次轮换")
                }

                Button("结束追踪") {
                    appState.performWorkspaceTask { await appState.dismissRotationPlan(plan.id) }
                }
                .buttonStyle(.plain)
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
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
            Text("所有 \(plan.totalCount) 个轮换目标均已验证新密钥，受管主机已解除旧密钥绑定。删除后将无法恢复旧密钥。")
        }
    }

    private func targetRow(_ target: RotationTarget) -> some View {
        let linkedHost = target.hostID.flatMap { id in appState.payload.hosts.first(where: { $0.id == id }) }
        let needsHostRebind = linkedHost != nil && linkedHost?.keyID != plan.newKeyID
        let isVerifying = verifyingTargetID == target.id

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

            Image(systemName: target.kind.icon)
                .font(.system(size: 12))
                .foregroundStyle(Color.ksMuted)
                .frame(width: 16)

            VStack(alignment: .leading, spacing: 2) {
                Text(target.label)
                    .font(.ksBody.weight(.medium))
                    .foregroundStyle(target.isCompleted ? Color.ksMuted : Color.ksInk)
                    .strikethrough(target.isCompleted, color: Color.ksMuted)
                HStack(spacing: 6) {
                    Text(target.kind.label)
                        .font(.caption)
                        .foregroundStyle(Color.ksMuted)
                    if target.verifiedWithNewKey {
                        Text("· 新密钥已实测通过")
                            .font(.caption)
                            .foregroundStyle(Color.ksSuccess)
                    } else if target.isCompleted {
                        Text("· 已切换")
                            .font(.caption)
                            .foregroundStyle(Color.ksSuccess)
                    } else {
                        Text("· 待替换")
                            .font(.caption)
                            .foregroundStyle(Color.ksWarning)
                    }
                }
            }

            Spacer(minLength: 4)

            if needsHostRebind {
                Button("切换主机绑定") {
                    appState.performWorkspaceTask { await appState.switchManagedHostToNewKey(planID: plan.id, targetID: target.id) }
                }
                .buttonStyle(WorkspaceButtonStyle())
                .controlSize(.small)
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

            Button {
                appState.performWorkspaceTask { await appState.removeRotationTarget(planID: plan.id, targetID: target.id) }
            } label: {
                Image(systemName: "xmark")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Color.ksMuted)
            }
            .buttonStyle(.plain)
            .help("从轮换清单移除")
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
                if newKind == .gitService && testUser == "root" { testUser = "git" }
                if newKind == .server && testUser == "git" { testUser = "root" }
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
                Button("添加到清单") {
                    let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanHost = testHost.trimmingCharacters(in: .whitespacesAndNewlines)
                    let cleanUser = testUser.trimmingCharacters(in: .whitespacesAndNewlines)
                    let portTrimmed = testPort.trimmingCharacters(in: .whitespacesAndNewlines)
                    var portNum = 22
                    if kind != .other && !cleanHost.isEmpty {
                        guard let parsedPort = Int(portTrimmed), (1...65535).contains(parsedPort) else {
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
                .disabled(oldKeyID == nil || newKeyID == nil || oldKeyID == newKeyID)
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
