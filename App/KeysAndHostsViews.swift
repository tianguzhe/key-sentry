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

    private var filteredKeys: [ManagedSSHKey] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !query.isEmpty else { return appState.payload.keys }
        return appState.payload.keys.filter { key in
            [key.name, key.comment, key.notes, key.algorithm.displayName, key.fingerprintSHA256, key.category.label]
                .contains { $0.localizedCaseInsensitiveContains(query) }
                || key.tags.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "密钥与证书", subtitle: "\(appState.payload.keys.count) 把密钥 · \(appState.payload.keys.count(where: { $0.certificate != nil })) 份关联证书", icon: SidebarSection.keys.icon) {
                HStack(spacing: 8) {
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

            Group {
                if appState.payload.keys.isEmpty {
                    WorkspaceEmptyState(title: "保险库里还没有密钥",
                                        detail: "可以生成新的 SSH 密钥，也可以从本机迁入现有密钥。",
                                        icon: "key") {
                        Button {
                            appState.selectedSection = .migration
                        } label: {
                            Label("迁移本机密钥", systemImage: "arrow.right")
                        }
                        .buttonStyle(WorkspaceButtonStyle())
                    }
                } else {
                    HSplitView {
                        keyList
                            .frame(minWidth: 220, idealWidth: 244, maxWidth: 292)

                        Group {
                            if let key = filteredKeys.first(where: { $0.id == appState.selectedKeyID }) {
                                KeyDetailInspector(appState: appState, key: key)
                                    .id(key.id)
                            } else if !filteredKeys.isEmpty {
                                WorkspaceEmptyState(title: "选择一把密钥", detail: "查看公钥、证书和签名审批策略。", icon: "key.viewfinder") {}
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
        .onChange(of: filteredKeys.map(\.id), initial: true) { _, ids in
            if !ids.contains(where: { $0 == appState.selectedKeyID }) {
                appState.selectedKeyID = ids.first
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
                    Task { await appState.deleteKey(target.id) }
                }
            }
        } message: {
            Text("删除后将无法恢复。请先确认已备份，或已无需使用该密钥登录关联服务器。")
        }
    }

    private var keyList: some View {
        VStack(spacing: 0) {
            WorkspaceSearchField(prompt: "搜索密钥、指纹或标签", query: $searchText)
                .padding(10)
            Rectangle().fill(Color.ksLine).frame(height: 1)
            if filteredKeys.isEmpty {
                WorkspaceEmptyState(title: "没有匹配的密钥", detail: "试试名称、用途、标签或部分指纹。", icon: "magnifyingglass") {}
            } else {
                WorkspaceRecordList(records: filteredKeys, selection: $appState.selectedKeyID) { key, selected, select in
                    Button(action: select) {
                        WorkspaceRecordRow(title: key.name,
                                           detail: "\(key.algorithm.displayName) · \(key.category.label)",
                                           icon: key.certificate == nil ? "key" : "checkmark.seal",
                                           selected: selected, warning: key.effectiveRisk >= .warning)
                    }
                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                    .contextMenu {
                        Button("编辑密钥信息…") { editingKey = key }
                        Button("复制公钥") { copyPublicKey(key, in: appState) }
                        Divider()
                        Button("删除", role: .destructive) { keyPendingDeletion = key }
                    }
                }
            }
        }
        .background(Color.ksSurface)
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
    @State private var certInput = ""
    @State private var confirmDelete = false
    @State private var showPublicKey = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .top, spacing: 11) {
                        WorkspaceIcon(icon: "key", size: 32)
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

                        Menu {
                            Button("编辑密钥信息…") { showEditMetaSheet = true }
                            Button("部署公钥到服务器…") { showDeploySheet = true }
                            Button("导出加密 OpenSSH 私钥…") { showExportSheet = true }
                            Divider()
                            Button("删除密钥…", role: .destructive) { confirmDelete = true }
                        } label: {
                            Label("更多", systemImage: "ellipsis")
                        }
                        .fixedSize()
                        .controlSize(.large)
                    }
                }

                if key.algorithm.securityLevel >= .warning {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .foregroundStyle(key.algorithm.securityLevel == .critical ? Color.ksDanger : .ksWarning)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("算法安全警告：\(key.algorithm.displayName)")
                                .font(.ksLabel)
                            Text(key.algorithm.securityReason)
                                .font(.ksBody)
                            Button("一键生成 Ed25519 替代密钥") {
                                Task { await appState.rotateWeakKeyToEd25519(key.id) }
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
                                RiskBadge(severity: cert.isExpired() ? .critical : (cert.isExpiringSoon() ? .warning : .safe))
                            }
                            Text("Principals: \(cert.validPrincipals.joined(separator: ", "))")
                                .font(.ksDetail)
                            Text("有效期：\(cert.validAfter.formatted()) → \(cert.validBefore.formatted())")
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
                        Task { await appState.attachCertificate(to: key.id, certText: txt) }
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
                Task { await appState.deleteKey(key.id) }
            }
        } message: {
            Text("删除后将无法恢复，请确保已导出 .keysentry 备份或不再需要登录关联服务器。")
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
                var copy = key
                switch newVal {
                case 0: copy.approvalPolicy = .alwaysAsk
                case 1: copy.approvalPolicy = .approveForMinutes(5)
                case 2: copy.approvalPolicy = .approveForMinutes(30)
                default: copy.approvalPolicy = .autoWhileUnlocked
                }
                Task { await appState.updateKey(copy) }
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

            Picker("用途分类", selection: $category) {
                ForEach(KeyCategory.allCases) { cat in
                    Text(cat.label).tag(cat)
                }
            }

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

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("保存") {
                    var copy = key
                    let trimmedName = name.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmedName.isEmpty { copy.name = trimmedName }
                    copy.category = category
                    copy.tags = tagsText
                        .replacingOccurrences(of: "，", with: ",")
                        .split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                        .filter { !$0.isEmpty }
                    copy.notes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
                    dismiss()
                    Task {
                        await appState.updateKey(copy)
                        if appState.errorBanner == nil {
                            appState.statusBanner = "已保存「\(copy.name)」"
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
        .onAppear {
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
    @State private var kind = "ed25519"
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
                Text("Ed25519（推荐）").tag("ed25519")
                Text("ECDSA P-256").tag("ecdsa")
                Text("RSA-4096（传统兼容）").tag("rsa4096")
            }

            Picker("用途分类", selection: $category) {
                ForEach(KeyCategory.allCases) { cat in
                    Text(cat.label).tag(cat)
                }
            }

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
                    Task {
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
    @State private var shredSourceAfterImport = false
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

            Picker("用途分类", selection: $category) {
                ForEach(KeyCategory.allCases) { cat in
                    Text(cat.label).tag(cat)
                }
            }

            Toggle("导入成功后删除原磁盘文件（先覆写再删除）", isOn: $shredSourceAfterImport)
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
                    Task {
                        do {
                            let imported = try await appState.importPrivateKeyFile(
                                url: url,
                                passphrase: pass.isEmpty ? nil : pass,
                                name: name,
                                category: category,
                                policy: category.isHighValue ? .alwaysAsk : .approveForMinutes(5)
                            )
                            passphrase = ""
                            if shredSourceAfterImport {
                                do {
                                    try OpenSSHKeyCodec.secureDeleteFile(at: url)
                                } catch {
                                    // The key is already in the vault; report the leftover plaintext file instead of claiming success.
                                    appState.refreshScan()
                                    appState.errorBanner = "已导入「\(imported.name)」，但删除原文件失败：\(error.localizedDescription)"
                                    dismiss()
                                    return
                                }
                                appState.refreshScan()
                            }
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

            let snippet = RemoteSSHTools.deployCommandSnippet(
                publicKeyLine: key.publicKeyLine,
                user: user.isEmpty ? "root" : user,
                host: host.isEmpty ? "<服务器IP>" : host,
                port: Int(port) ?? 22
            )
            WorkspaceCard(title: "在终端使用密码部署", icon: "terminal") {
                Text("已可免密连接时，也可直接推送公钥。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                HStack {
                    Text(snippet)
                        .font(.ksMono)
                        .lineLimit(3)
                        .textSelection(.enabled)
                    Button("复制") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(snippet, forType: .string)
                        appState.statusBanner = "已复制一键部署命令"
                    }
                    .controlSize(.small)
                }
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("推送公钥") {
                    let h = host, u = user.isEmpty ? "root" : user, p = Int(port) ?? 22, a = alias
                    dismiss()
                    Task {
                        await appState.deployPublicKey(key: key, user: u, host: h, port: p, saveAlias: a)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(host.isEmpty)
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

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("选择保存位置并导出...") {
                    let panel = NSSavePanel()
                    panel.nameFieldStringValue = "id_\(key.name.replacingOccurrences(of: " ", with: "_"))_encrypted"
                    if panel.runModal() == .OK, let url = panel.url {
                        let pw = passphrase
                        passphrase = ""
                        confirm = ""
                        dismiss()
                        Task {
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

struct HostsWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var showAddHost = false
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
            WorkspacePageHeader(title: "SSH 主机", subtitle: "\(appState.payload.hosts.count) 台受管主机", icon: SidebarSection.hosts.icon) {
                Button { showAddHost = true } label: {
                    Label("添加主机", systemImage: "plus")
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            }

            Group {
                if appState.payload.hosts.isEmpty {
                    WorkspaceEmptyState(title: "还没有受管主机",
                                        detail: "添加常用服务器，或从本机 SSH 配置迁入已有主机。",
                                        icon: "server.rack") {
                        Button("查看迁移向导") { appState.selectedSection = .migration }
                            .buttonStyle(WorkspaceButtonStyle())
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
    }

    private var hostList: some View {
        VStack(spacing: 0) {
            WorkspaceSearchField(prompt: "搜索别名、主机或用户", query: $searchText)
                .padding(10)
            Rectangle().fill(Color.ksLine).frame(height: 1)
            if filteredHosts.isEmpty {
                WorkspaceEmptyState(title: "没有匹配的主机", detail: "试试别名、地址、用户名或端口。", icon: "magnifyingglass") {}
            } else {
                WorkspaceRecordList(records: filteredHosts, selection: $appState.selectedHostID) { host, selected, select in
                    Button(action: select) {
                        WorkspaceRecordRow(title: host.alias, detail: "\(host.user)@\(host.hostName):\(host.port)",
                                           icon: "server.rack", selected: selected)
                    }
                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                }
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

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                VStack(alignment: .leading, spacing: 12) {
                    WorkspaceSheetHeader(title: host.alias, icon: "server.rack",
                                         detail: "\(host.user)@\(host.hostName):\(host.port)")
                    HStack(spacing: 8) {
                        Button("测试连通") {
                            let isGit = host.user == "git"
                                || host.hostName.contains("github")
                                || host.hostName.contains("gitlab")
                                || host.hostName.contains("gitee")
                                || host.hostName.contains("bitbucket")
                                || host.hostName.contains("codeberg")
                            if isGit, let kid = host.keyID, let bound = appState.payload.keys.first(where: { $0.id == kid }) {
                                Task {
                                    _ = await appState.testKeyConnectivity(
                                        key: bound,
                                        user: host.user,
                                        host: host.hostName,
                                        port: host.port,
                                        isGitService: true
                                    )
                                }
                            } else {
                                Task { await appState.verifyHost(host) }
                            }
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))

                        Button("巡检 sshd") {
                            Task { await appState.auditRemoteHost(host) }
                        }
                        .buttonStyle(WorkspaceButtonStyle())

                        Menu {
                            Button("编辑主机…") { showEdit = true }
                            Divider()
                            Button("删除主机…", role: .destructive) { confirmDeleteHost = true }
                        } label: {
                            Label("更多", systemImage: "ellipsis")
                        }
                        .fixedSize()
                        .controlSize(.large)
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

                if let report = appState.remoteAuditReports[host.alias] {
                    Divider()

                    WorkspaceSection(title: "sshd 巡检结果") {
                        VStack(alignment: .leading, spacing: 10) {
                            Text(report.checkedAt.formatted()).font(.ksDetail).foregroundStyle(Color.ksMuted)
                            HStack(spacing: 16) {
                                Text("密码登录：\(report.passwordAuthentication)")
                                Text("Root 登录：\(report.permitRootLogin)")
                                Text("最大重试：\(report.maxAuthTries)")
                            }
                            .font(.ksDetail)

                            if report.findings.isEmpty {
                                Label("未发现明显 sshd 高危配置！", systemImage: "checkmark.seal.fill")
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
                Task { await appState.deleteHost(host.id) }
            }
        } message: {
            Text("将从 KeySentry 受管主机列表及 ~/.ssh/config.d/keysentry.conf 中移除该配置（不会删除保险库内的密钥）。")
        }
    }
}

struct EditHostSheet: View {
    @Bindable var appState: AppState
    let existing: ManagedHost?
    @Environment(\.dismiss) private var dismiss

    @State private var alias = ""
    @State private var hostName = ""
    @State private var user = "root"
    @State private var port = "22"
    @State private var selectedKeyID: UUID?
    @State private var localError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspaceSheetHeader(title: existing == nil ? "添加主机" : "编辑主机", icon: "server.rack")
            WorkspaceFieldGroup(title: "主机别名") {
                TextField("例如 staging", text: $alias).workspaceTextInput()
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
                    guard let portNumber = Int(port.trimmingCharacters(in: .whitespaces)) else {
                        localError = "端口必须是数字"
                        return
                    }
                    // Start from the existing host so fields this sheet doesn't edit (extra options, notes,
                    // keepalive settings) survive an edit.
                    var host = existing ?? ManagedHost(alias: "", hostName: "")
                    host.alias = alias.trimmingCharacters(in: .whitespaces)
                    host.hostName = hostName.trimmingCharacters(in: .whitespaces)
                    host.user = user.trimmingCharacters(in: .whitespaces).isEmpty ? "root" : user.trimmingCharacters(in: .whitespaces)
                    host.port = portNumber
                    host.keyID = selectedKeyID
                    do {
                        try host.validate()
                    } catch {
                        localError = error.localizedDescription
                        return
                    }
                    dismiss()
                    Task { await appState.upsertHost(host) }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(alias.isEmpty || hostName.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
        .onAppear {
            if let existing {
                alias = existing.alias
                hostName = existing.hostName
                user = existing.user
                port = "\(existing.port)"
                selectedKeyID = existing.keyID
            } else {
                selectedKeyID = appState.payload.keys.first?.id
            }
        }
    }
}
