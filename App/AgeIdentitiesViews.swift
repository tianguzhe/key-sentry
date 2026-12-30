import AppKit
import KeySentryAgent
import KeySentryCore
import SwiftUI

// MARK: - age Identities Page

struct AgeIdentitiesWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var showGenerate = false
    @State private var showImport = false
    @State private var showIntegrationGuide = false

    private var identities: [ManagedAgeIdentity] { appState.payload.ageIdentities }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "密钥", subtitle: "\(identities.count) 把 age 后量子密钥") {
                HStack(spacing: 8) {
                    KeysTabPicker(appState: appState)
                    Button { showIntegrationGuide = true } label: { Label("接入指南", systemImage: "book") }
                        .buttonStyle(WorkspaceButtonStyle())
                    Button { showImport = true } label: { Label("导入私钥", systemImage: "square.and.arrow.down") }
                        .buttonStyle(WorkspaceButtonStyle())
                    Button { showGenerate = true } label: { Label("生成密钥", systemImage: "plus") }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        .keyboardShortcut("n", modifiers: [.command, .shift])
                }
            }

            BackupReminderBanner(appState: appState)

            if let error = appState.ageServerError {
                HStack {
                    WorkspaceErrorLabel(message: "age 解密服务未运行，age 暂时无法使用这些密钥：\(error)")
                    Spacer(minLength: 8)
                    Button("重试") { appState.startAgeServer() }.buttonStyle(WorkspaceButtonStyle())
                }
                .padding(.horizontal, WorkspaceMetrics.pageInset)
                .padding(.bottom, 12)
            }

            Group {
                if identities.isEmpty {
                    WorkspaceEmptyState(title: "还没有 age 密钥",
                                        detail: "让其他 App 通过 age 解密文件，私钥始终留在保险库中，由你审批每个请求。使用后量子混合算法（ML-KEM-768 + X25519），需要 age 1.3 或更高版本。",
                                        icon: "lock.doc")
                    {
                        HStack(spacing: 8) {
                            Button("接入指南") { showIntegrationGuide = true }.buttonStyle(WorkspaceButtonStyle())
                            Button("导入私钥") { showImport = true }.buttonStyle(WorkspaceButtonStyle())
                            Button("生成密钥") { showGenerate = true }.buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        }
                    }
                } else {
                    HSplitView {
                        WorkspaceRecordList(records: identities, selection: $appState.selectedAgeIdentityID) { identity, selected, select in
                            Button(action: select) {
                                WorkspaceRecordRow(title: identity.name, detail: "创建于 \(WorkspaceFormat.date(identity.createdAt))",
                                                   icon: "lock.doc", selected: selected)
                            }
                        }
                        .frame(minWidth: 220, idealWidth: 244, maxWidth: 292)

                        Group {
                            if let identity = identities.first(where: { $0.id == appState.selectedAgeIdentityID }) {
                                AgeIdentityDetail(appState: appState, identity: identity, onOpenGuide: { showIntegrationGuide = true })
                                    .id(identity.id)
                            } else {
                                WorkspaceEmptyState(title: "选择一把 age 密钥", detail: "查看公钥、句柄文件和使用记录。", icon: "lock.doc") {}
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
        .onChange(of: identities.map(\.id), initial: true) { _, ids in
            if !ids.contains(where: { $0 == appState.selectedAgeIdentityID }) { appState.selectedAgeIdentityID = ids.first }
        }
        .sheet(isPresented: $showGenerate) { AgeIdentityNameSheet(appState: appState, existing: nil) }
        .sheet(isPresented: $showImport) { ImportAgeIdentitySheet(appState: appState) }
        .sheet(isPresented: $showIntegrationGuide) { AgeIntegrationGuideSheet() }
    }
}

private struct AgeIdentityDetail: View {
    let appState: AppState
    let identity: ManagedAgeIdentity
    let onOpenGuide: () -> Void
    @State private var showRename = false
    @State private var showExport = false
    @State private var confirmDelete = false
    @State private var showEncryptCommand = false

    private static let recentUseLimit = 5

    private var recentUses: [SigningAuditEntry] {
        Array(appState.auditEntries.lazy.filter { $0.eventKind == .ageDecrypt && $0.keyID == identity.id }.prefix(Self.recentUseLimit))
    }

    private var isBackedUp: Bool {
        !appState.payload.ageIdentitiesMissingFromBackup.contains { $0.id == identity.id }
    }

    private var originText: String {
        switch identity.origin {
        case .generated: "由 KeySentry 生成"
        case let .imported(fileName): fileName.map { "导入自 \($0)" } ?? "从剪贴板导入"
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 12) {
                    WorkspaceIcon(icon: "lock.doc", size: 44)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(verbatim: identity.name).font(.ksHeading).foregroundStyle(Color.ksInk)
                            .accessibilityAddTraits(.isHeader)
                        Text(verbatim: "ML-KEM-768 + X25519 · \(originText) · \(WorkspaceFormat.date(identity.createdAt))")
                            .font(.ksDetail).foregroundStyle(Color.ksMuted)
                    }
                }
                HStack(spacing: 8) {
                    Button { copy(identity.recipient, "「\(identity.name)」的公钥") } label: {
                        Label("复制公钥", systemImage: "document.on.document")
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    Button("导出句柄文件…") { exportHandle() }
                        .buttonStyle(WorkspaceButtonStyle())
                        .help("供只支持选择私钥文件（age -d -i）的 App 使用，不含私钥")
                    WorkspaceMenu("更多", icon: "ellipsis") {
                        Button("重命名…") { showRename = true }
                        Button("导出公钥文件…") { exportRecipient() }
                        Button("导出受口令保护的私钥…") { showExport = true }
                        Divider()
                        Button("删除密钥…", role: .destructive) { confirmDelete = true }
                    }
                }

                Divider()

                WorkspaceSection(title: "公钥") {
                    // The recipient is ~1960 characters, so show its fingerprint and copy the whole key.
                    CopyableKeyField(title: "SHA-256 指纹", value: identity.fingerprintSHA256, font: .ksMono)
                    Text(verbatim: identity.recipient).font(.ksMono).foregroundStyle(Color.ksMuted)
                        .lineLimit(1).truncationMode(.middle)
                    DisclosureGroup("查看加密命令与说明", isExpanded: $showEncryptCommand) {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("把公钥发给加密方，对方不需要安装 KeySentry。公钥较长，建议先导出为文件，再用下面的命令加密：")
                                .font(.ksDetail).foregroundStyle(Color.ksMuted)
                                .fixedSize(horizontal: false, vertical: true)
                            CopyableKeyField(title: "加密命令", value: "age -R 公钥文件.txt -o 加密文件.age 原文件", font: .ksMono)
                        }
                        .padding(.top, 8)
                    }
                    .font(.ksDetail)
                }

                Divider()

                recentUseSection

                Divider()

                HStack {
                    Text("其他 App 或终端如何通过 age 调用此密钥？")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                    Spacer()
                    Button("查看接入指南…", action: onOpenGuide)
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }
            .font(.ksBody)
            .padding(18)
            .frame(maxWidth: 832, alignment: .leading)
            .frame(maxWidth: .infinity)
        }
        .sheet(isPresented: $showRename) { AgeIdentityNameSheet(appState: appState, existing: identity) }
        .sheet(isPresented: $showExport) { ExportAgeIdentitySheet(appState: appState, identity: identity) }
        .confirmationDialog("确认删除 age 密钥「\(identity.name)」？", isPresented: $confirmDelete) {
            Button("确认删除", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteAgeIdentity(identity.id) }
            }
        } message: {
            Text((isBackedUp ? "" : "这把密钥尚未包含在任何备份中。")
                + "用这把密钥加密的文件，如果没有其他备份或已导出的私钥，将永久无法解密。已导出的句柄文件也会失效。")
        }
    }

    private var recentUseSection: some View {
        WorkspaceSection(title: "最近使用") {
            let entries = recentUses
            if entries.isEmpty {
                Text("还没有 App 请求用这把密钥解密。").font(.ksDetail).foregroundStyle(Color.ksMuted)
            } else {
                VStack(spacing: 2) {
                    ForEach(entries) { entry in
                        Button {
                            appState.focusedSigningLogEntryID = entry.id
                            appState.selectedSection = .logs
                        } label: { AgeRecentUseRow(entry: entry) }
                            .buttonStyle(WorkspaceSelectionStyle(selected: false))
                            .accessibilityHint("在「活动」中查看")
                    }
                }
            }
        }
    }

    private func copy(_ text: String, _ what: String) {
        if WorkspaceClipboard.copy(text) { appState.statusBanner = "已复制\(what)" }
    }

    private func exportRecipient() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(identity.fileNameStem)-public.txt"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        appState.exportAgeRecipient(identity, to: url)
    }

    private func exportHandle() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "keysentry-\(identity.fileNameStem).txt"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        appState.exportAgeHandle(identity, to: url)
    }
}

private struct AgeIntegrationGuideSheet: View {
    @Environment(\.dismiss) private var dismiss
    private static let pluginDirectory = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers").path

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "age 接入指南", icon: "book",
                                 detail: "配置一次即可让其他 App 或终端通过 KeySentry 解密，每次解密仍需你在弹窗中手动批准。")

            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    WorkspaceSection(title: "接入图形界面 App") {
                        Text("App 启动 age 时，需把下面的插件目录加入 age 子进程的 PATH（图形界面 App 不会读取 ~/.zshrc）。")
                            .font(.ksDetail).foregroundStyle(Color.ksMuted)
                            .fixedSize(horizontal: false, vertical: true)
                        CopyableKeyField(title: "插件目录", value: Self.pluginDirectory, font: .ksMono)
                        CopyableKeyField(title: "age 参数（自动匹配密钥）", value: "-d -j keysentry", font: .ksMono)
                        Text("如果 App 只能选择私钥文件，或只想指定单把密钥，请在密钥详情页点击「导出句柄文件…」配合 age -d -i 使用（句柄文件不含私钥）。")
                            .font(.ksDetail).foregroundStyle(Color.ksMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    Divider()

                    WorkspaceSection(title: "在终端中使用") {
                        Text("第一条命令只对当前终端窗口有效；写入 ~/.zshrc 后长期生效。")
                            .font(.ksDetail).foregroundStyle(Color.ksMuted)
                            .fixedSize(horizontal: false, vertical: true)
                        CopyableKeyField(title: "添加插件路径", value: "export PATH=\"\(Self.pluginDirectory):$PATH\"", font: .ksMono)
                        CopyableKeyField(title: "解密命令", value: "age -d -j keysentry -o 输出文件 加密文件.age", font: .ksMono)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 380)

            WorkspaceSheetFooter {
                Spacer()
                Button("完成") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 540)
        .background(Color.ksSurface)
    }
}

private struct AgeRecentUseRow: View {
    let entry: SigningAuditEntry

    var body: some View {
        let detail = entry.parsedDetail
        HStack(spacing: 8) {
            SigningSourceIcon(name: detail.sourceDisplayName)
            Text(verbatim: detail.sourceDisplayName).font(.ksLabel).foregroundStyle(Color.ksInk)
                .lineLimit(1).truncationMode(.middle)
            if let files = detail.operationDetail {
                Text(verbatim: files).font(.ksDetail).foregroundStyle(Color.ksMuted).fixedSize()
            }
            Spacer(minLength: 8)
            WorkspacePill(title: entry.decision.shortLabel, color: entry.decision.statusColor).fixedSize()
            Text(WorkspaceFormat.relative(entry.timestamp)).font(.ksDetail).foregroundStyle(Color.ksMuted).fixedSize()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

private extension ManagedAgeIdentity {
    /// The name made safe as a suggested file name; the save panel still lets the user change it.
    var fileNameStem: String {
        name.components(separatedBy: CharacterSet(charactersIn: "/:").union(.whitespacesAndNewlines)).joined(separator: "-")
    }
}

// MARK: - Sheets

/// Asks for a name, either to generate a new identity or to rename `existing`.
private struct AgeIdentityNameSheet: View {
    let appState: AppState
    let existing: ManagedAgeIdentity?
    @Environment(\.dismiss) private var dismiss
    @State private var name: String

    init(appState: AppState, existing: ManagedAgeIdentity?) {
        self.appState = appState
        self.existing = existing
        _name = State(initialValue: existing?.name ?? "")
    }

    private var trimmedName: String { name.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: existing == nil ? "生成 age 密钥" : "重命名 age 密钥", icon: "lock.doc",
                                 detail: existing == nil ? "后量子混合密钥（ML-KEM-768 + X25519），加密存入保险库。" : nil)
            WorkspaceFieldGroup(title: "密钥名称") {
                TextField("例如 工作文档", text: $name).workspaceTextInput().accessibilityLabel("密钥名称")
            }
            if existing == nil { AgeDowngradeNote(appState: appState) }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button(existing == nil ? "生成并存入保险库" : "保存") {
                    let name = trimmedName
                    dismiss()
                    appState.performWorkspaceTask {
                        if let existing {
                            await appState.editAgeIdentity(existing.id) { $0.name = name }
                        } else {
                            await appState.generateAgeIdentity(name: name)
                        }
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(trimmedName.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
    }
}

/// Shown before the first age identity is stored, which raises the vault's data version.
private struct AgeDowngradeNote: View {
    let appState: AppState

    var body: some View {
        if appState.payload.ageIdentities.isEmpty {
            Label("保险库存入 age 密钥后，不支持 age 的旧版 KeySentry 将无法打开它。", systemImage: "info.circle")
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .fixedSize(horizontal: false, vertical: true)
        }
    }
}

private struct ImportAgeIdentitySheet: View {
    let appState: AppState
    @Environment(\.dismiss) private var dismiss

    /// Pasted text stays in this view's state until imported; the change count tells whether the clipboard still
    /// holds that key when it is time to clear it.
    private enum Source {
        case file(URL)
        case pasted(text: String, pasteboardChangeCount: Int)
    }

    @State private var source: Source?
    @State private var name = ""
    @State private var passphrase = ""
    @State private var deleteSource = false
    @State private var localError: String?
    @State private var working = false
    @State private var dropTargeted = false

    private var isFile: Bool { if case .file = source { true } else { false } }

    private var sourceDescription: String {
        switch source {
        case let .file(url): url.path
        case .pasted: "已从剪贴板读取私钥文本"
        case nil: "未选择私钥 · 可将 age 私钥文件拖到此处"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "导入 age 私钥", icon: "square.and.arrow.down",
                                 detail: "支持 age-keygen -pq 生成的私钥文件，包括用 age -p 加了口令的文件。")

            HStack {
                Text(sourceDescription)
                    .font(.ksDetail).foregroundStyle(Color.ksMuted)
                    .lineLimit(1).truncationMode(.middle)
                Spacer()
                Button("粘贴", action: paste).help("从剪贴板读取私钥文本，导入成功后清空剪贴板")
                Button("选择文件…") {
                    let panel = NSOpenPanel()
                    panel.showsHiddenFiles = true
                    panel.canChooseDirectories = false
                    if panel.runModal() == .OK, let url = panel.url { selectFile(url) }
                }
            }
            .padding(8)
            .background(dropTargeted ? Color.ksSelection : Color.clear, in: RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(dropTargeted ? Color.ksAccent : Color.ksLine, style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
            }

            WorkspaceFieldGroup(title: "显示名称") {
                TextField("选择文件后自动填入", text: $name).workspaceTextInput().accessibilityLabel("显示名称")
            }
            WorkspaceFieldGroup(title: "私钥文件口令") {
                SecureField("未设置口令时留空", text: $passphrase).workspaceTextInput().accessibilityLabel("私钥文件口令")
            }
            if isFile {
                Toggle("导入成功后删除原文件", isOn: $deleteSource)
                Text("删除前会先覆写，但 APFS / SSD 上无法保证物理擦除。请先确认已有其他备份，或导入后尽快备份保险库。")
                    .font(.ksDetail).foregroundStyle(Color.ksMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            AgeDowngradeNote(appState: appState)
            if let localError { WorkspaceErrorLabel(message: localError) }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button(action: submit) {
                    HStack(spacing: 6) {
                        if working { ProgressView().controlSize(.small) }
                        Text(working ? "正在导入…" : "导入")
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(source == nil)
            }
        }
        .disabled(working)
        .interactiveDismissDisabled(working)
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first, url.isFileURL else { return false }
            selectFile(url)
            return true
        } isTargeted: { dropTargeted = $0 }
    }

    private func selectFile(_ url: URL) {
        source = .file(url)
        localError = nil
        if name.isEmpty { name = url.deletingPathExtension().lastPathComponent }
    }

    private func paste() {
        let pasteboard = NSPasteboard.general
        guard let text = pasteboard.string(forType: .string), text.uppercased().contains("AGE-SECRET-KEY-") else {
            localError = "剪贴板中没有 age 私钥，私钥应以「AGE-SECRET-KEY-PQ-1」开头。"
            return
        }
        source = .pasted(text: text, pasteboardChangeCount: pasteboard.changeCount)
        localError = nil
    }

    private func submit() {
        guard let source else { return }
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        let finalName = trimmed.isEmpty ? "导入的 age 密钥" : trimmed
        let pass = passphrase.isEmpty ? nil : passphrase
        working = true
        localError = nil
        appState.performWorkspaceTask {
            defer { working = false }
            do {
                switch source {
                case let .file(url):
                    try await appState.importAgeIdentities(from: .file(url), passphrase: pass, name: finalName, deletingSource: deleteSource)
                case let .pasted(text, changeCount):
                    try await appState.importAgeIdentities(from: .text(text), passphrase: pass, name: finalName, deletingSource: false)
                    // Leave the clipboard alone if the user copied something else meanwhile.
                    if NSPasteboard.general.changeCount == changeCount { NSPasteboard.general.clearContents() }
                }
                dismiss()
            } catch {
                localError = error.localizedDescription
            }
        }
    }
}

private struct ExportAgeIdentitySheet: View {
    let appState: AppState
    let identity: ManagedAgeIdentity
    @Environment(\.dismiss) private var dismiss
    @State private var passphrase = ""
    @State private var confirm = ""
    @State private var exportError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "导出受口令保护的 age 私钥", icon: "lock.doc",
                                 detail: "导出的文件可在没有 KeySentry 的电脑上直接用于 age -d -i，解密时输入口令。")
            WorkspaceFieldGroup(title: "导出口令") {
                SecureField("至少 8 位", text: $passphrase).workspaceTextInput().accessibilityLabel("导出口令")
            }
            PasswordStrengthLabel(password: passphrase)
            WorkspaceFieldGroup(title: "确认导出口令") {
                SecureField("再次输入口令", text: $confirm).workspaceTextInput().accessibilityLabel("确认导出口令")
            }
            if !confirm.isEmpty, passphrase != confirm { WorkspaceErrorLabel(message: "两次输入的口令不一致") }
            if let exportError { WorkspaceErrorLabel(message: exportError) }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("选择保存位置并导出…", action: export)
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(passphrase.count < 8 || passphrase != confirm)
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(identity.fileNameStem)-private.age"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try appState.store.validateExportDestination(url) } catch {
            exportError = error.localizedDescription
            return
        }
        let secret = passphrase
        passphrase = ""
        confirm = ""
        dismiss()
        appState.performWorkspaceTask { await appState.exportAgeIdentity(identity, to: url, passphrase: secret) }
    }
}

// MARK: - Approval

struct AgeDecryptApprovalModal: View {
    let request: AgeDecryptApprovalRequest
    let appState: AppState
    var arrowCenterX: CGFloat
    let onResolve: (ApprovalDecision) -> Void

    private var caller: AgentCallerInfo { request.caller }

    private var heading: String {
        "\(caller.displaySource ?? "未识别的程序") 请求解密文件"
    }

    /// Any program can launch the plugin, so its signature must not read as proof of who is asking.
    private var signatureLabel: String {
        caller.processName == "age-plugin-keysentry" ? "插件代码签名" : "已验证代码签名"
    }

    var body: some View {
        ApprovalPopoverContainer(
            title: heading,
            icon: AuditEventKind.ageDecrypt.icon,
            detail: "批准后，调用方可以解密并读取文件内容",
            expiresAt: request.expiresAt,
            arrowCenterX: arrowCenterX,
            onDeny: { onResolve(.deny) }
        ) {
            VStack(alignment: .leading, spacing: 10) {
                ApprovalSourceValue(caller: caller)
                ApprovalValue(label: "解密密钥") { Text(verbatim: request.identityName).font(.ksLabel).lineLimit(2) }
                field("文件数", "\(request.fileCount) 个")
                // The plugin protocol carries no file names; age's own command line is the only hint.
                field("发起命令", caller.commandLine.isEmpty ? "无法读取" : caller.commandLine)
                if let identity = caller.verifiedIdentity {
                    field(signatureLabel, identity.label)
                } else {
                    Label("调用方身份未验证", systemImage: "exclamationmark.shield")
                        .font(.ksDetail.weight(.medium))
                        .foregroundStyle(Color.ksWarning)
                }
                if appState.queuedApprovalCount > 1 {
                    Text("另有 \(appState.queuedApprovalCount - 1) 个请求等待审批")
                        .font(.ksDetail).foregroundStyle(Color.ksMuted)
                }
            }
            .padding(13)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color.ksCanvas, in: RoundedRectangle(cornerRadius: 8))
            .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ksLine).allowsHitTesting(false) }

            ApprovalDetails(height: 156) {
                VStack(alignment: .leading, spacing: 10) {
                    if !caller.commandLine.isEmpty { field("完整命令", caller.commandLine, limit: nil) }
                    field("发起进程链", caller.chainDescription, limit: nil)
                    field("密钥的 SHA-256 指纹", request.identityFingerprint, limit: nil)
                }
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } approveActions: {
            // A Return key intended for Terminal must never approve a decryption.
            Button("批准本次") { onResolve(.approveOnce) }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
        }
    }

    private func field(_ title: String, _ value: String, note: String? = nil, limit: Int? = 2) -> some View {
        ApprovalValue(label: title) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: value)
                    .font(.ksMono).foregroundStyle(Color.ksInk)
                    .lineLimit(limit).truncationMode(.middle)
                    .textSelection(.enabled)
                if let note { Text(note).font(.ksDetail).foregroundStyle(Color.ksMuted) }
            }
        }
    }
}
