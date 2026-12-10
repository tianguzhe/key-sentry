import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

// MARK: - Keys Workspace

struct KeysWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var searchText: String = ""
    @State private var showGenerateSheet: Bool = false
    @State private var showImportSheet: Bool = false
    @State private var editingKey: ManagedSSHKey?
    @State private var keyPendingDeletion: ManagedSSHKey?

    private var filteredKeys: [ManagedSSHKey] {
        if searchText.isEmpty { return appState.payload.keys }
        let q = searchText.lowercased()
        return appState.payload.keys.filter {
            $0.name.lowercased().contains(q)
                || $0.comment.lowercased().contains(q)
                || $0.notes.lowercased().contains(q)
                || $0.tags.contains(where: { $0.lowercased().contains(q) })
                || $0.algorithm.displayName.lowercased().contains(q)
                || $0.fingerprintSHA256.lowercased().contains(q)
        }
    }

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    TextField("搜索密钥名称、指纹或算法...", text: $searchText)
                        .textFieldStyle(.roundedBorder)
                    Button { showGenerateSheet = true } label: {
                        Image(systemName: "plus")
                    }
                    .help("生成新密钥")
                    Button { showImportSheet = true } label: {
                        Image(systemName: "square.and.arrow.down")
                    }
                    .help("导入现有私钥")
                }
                .padding(10)

                Divider()

                if filteredKeys.isEmpty {
                    ContentUnavailableView(
                        "暂无托管密钥",
                        systemImage: "key.slash",
                        description: Text("点击右上角生成 Ed25519 新密钥，或前往「零明文迁移」接管 ~/.ssh/ 现有密钥。")
                    )
                } else {
                    List(filteredKeys, selection: $appState.selectedKeyID) { key in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(key.name)
                                    .font(.headline)
                                    .lineLimit(1)
                                Spacer()
                                RiskBadge(severity: key.effectiveRisk)
                            }
                            HStack(spacing: 6) {
                                Text(key.algorithm.displayName)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text("·")
                                    .foregroundStyle(.secondary)
                                Text(key.category.label)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                if key.certificate != nil {
                                    Text("CA 证书")
                                        .font(.caption2)
                                        .padding(.horizontal, 4)
                                        .background(Color.blue.opacity(0.15))
                                        .foregroundStyle(.blue)
                                        .clipShape(RoundedRectangle(cornerRadius: 4))
                                }
                            }
                            Text(key.fingerprintSHA256)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                        }
                        .padding(.vertical, 4)
                        .tag(key.id)
                        .contextMenu {
                            Button("重命名 / 编辑信息...") {
                                editingKey = key
                            }
                            Button("复制公钥") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(key.publicKeyLine, forType: .string)
                                appState.statusBanner = "已复制「\(key.name)」公钥"
                            }
                            Divider()
                            Button("删除", role: .destructive) {
                                keyPendingDeletion = key
                            }
                        }
                    }
                    .listStyle(.inset)
                }
            }
            .frame(minWidth: 260, idealWidth: 300, maxWidth: 380)

            if let selectedID = appState.selectedKeyID,
               let key = appState.payload.keys.first(where: { $0.id == selectedID }) {
                KeyDetailInspector(appState: appState, key: key)
            } else {
                ContentUnavailableView("选择一把密钥查看详情", systemImage: "key.viewfinder")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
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
            Text("删除后将无法恢复，请确保已导出 .keysentry 备份或不再需要登录关联服务器。")
        }
    }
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

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text(key.name)
                                .font(.title2.bold())
                            RiskBadge(severity: key.effectiveRisk)
                        }
                        Text("\(key.algorithm.displayName) · \(key.category.label)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        if !key.tags.isEmpty {
                            HStack(spacing: 6) {
                                ForEach(key.tags, id: \.self) { tag in
                                    Text("#\(tag)")
                                        .font(.caption2)
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(Color.ksAccent.opacity(0.12))
                                        .foregroundStyle(Color.ksAccent)
                                        .clipShape(Capsule())
                                }
                            }
                            .padding(.top, 2)
                        }
                        if !key.notes.isEmpty {
                            Text(key.notes)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .padding(.top, 2)
                        }
                    }
                    Spacer()

                    HStack(spacing: 8) {
                        Button("重命名 / 编辑") { showEditMetaSheet = true }
                            .buttonStyle(.bordered)

                        Button("测试 Git / SSH 连通") { showTestSheet = true }
                            .buttonStyle(.bordered)

                        Button("复制公钥") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(key.publicKeyLine, forType: .string)
                            appState.statusBanner = "已复制「\(key.name)」的公钥到剪贴板"
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Color.ksAccent)

                        Button("一键部署到服务器") { showDeploySheet = true }
                            .buttonStyle(.bordered)
                    }
                }

                if key.algorithm.securityLevel >= .warning {
                    HStack(alignment: .top, spacing: 10) {
                        Image(systemName: "exclamationmark.octagon.fill")
                            .foregroundStyle(key.algorithm.securityLevel == .critical ? .red : .orange)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("算法安全警告：\(key.algorithm.displayName)")
                                .font(.subheadline.bold())
                            Text(key.algorithm.securityReason)
                                .font(.caption)
                            Button("一键生成 Ed25519 替代密钥") {
                                Task { await appState.rotateWeakKeyToEd25519(key.id) }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(.orange)
                            .controlSize(.small)
                        }
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background((key.algorithm.securityLevel == .critical ? Color.red : Color.orange).opacity(0.1))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                }

                GroupBox("SSH Agent 签名审批策略") {
                    VStack(alignment: .leading, spacing: 10) {
                        Picker("审批模式", selection: policyBinding) {
                            Text("每次弹窗确认（最高安全）").tag(0)
                            Text("批准后免确认 5 分钟").tag(1)
                            Text("批准后免确认 30 分钟").tag(2)
                            Text("保险库解锁期间自动放行").tag(3)
                        }
                        .pickerStyle(.radioGroup)

                        Text("收到终端或 Git 签名请求时，KeySentry 将校验调用进程 PID 与父进程链，防恶意程序静默盗签。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                GroupBox("指纹与公钥") {
                    VStack(alignment: .leading, spacing: 8) {
                        LabeledContent("SHA-256 指纹") {
                            Text(key.fingerprintSHA256)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                        if !key.comment.isEmpty {
                            LabeledContent("注释") {
                                Text(key.comment).font(.caption)
                            }
                        }
                        Text(key.publicKeyLine)
                            .font(.system(.caption2, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color.secondary.opacity(0.08))
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                    }
                    .padding(6)
                }

                GroupBox("OpenSSH CA 证书（*-cert.pub）") {
                    VStack(alignment: .leading, spacing: 8) {
                        if let cert = key.certificate {
                            HStack {
                                Text(cert.keyID.isEmpty ? cert.certType : cert.keyID)
                                    .font(.subheadline.bold())
                                Spacer()
                                RiskBadge(severity: cert.isExpired() ? .critical : (cert.isExpiringSoon() ? .warning : .safe))
                            }
                            Text("Principals: \(cert.validPrincipals.joined(separator: ", "))")
                                .font(.caption)
                            Text("有效期：\(cert.validAfter.formatted()) → \(cert.validBefore.formatted())")
                                .font(.caption)
                                .foregroundStyle(cert.isExpired() ? .red : .secondary)
                            Text("CA 指纹：\(cert.caFingerprintSHA256)")
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                        } else {
                            Text("未关联 CA 证书。若服务器使用 OpenSSH CA 签发短期证书，可在此导入并由 Agent 自动签发。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Button(key.certificate == nil ? "导入 CA 证书 (*-cert.pub)" : "更新 CA 证书") {
                            certInput = ""
                            showCertSheet = true
                        }
                        .controlSize(.small)
                    }
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                HStack {
                    Button("高强度 OpenSSH 导出 (bcrypt)...") {
                        showExportSheet = true
                    }
                    .buttonStyle(.bordered)

                    Spacer()

                    Button("从保险库删除", role: .destructive) {
                        confirmDelete = true
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(20)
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
                Text("粘贴 OpenSSH CA 证书内容（*-cert.pub）")
                    .font(.headline)
                TextEditor(text: $certInput)
                    .font(.system(.caption, design: .monospaced))
                    .frame(height: 120)
                    .border(Color.secondary.opacity(0.3))
                HStack {
                    Spacer()
                    Button("取消") { showCertSheet = false }
                    Button("校验证书公钥并关联") {
                        let txt = certInput
                        showCertSheet = false
                        Task { await appState.attachCertificate(to: key.id, certText: txt) }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ksAccent)
                    .disabled(certInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .padding(20)
            .frame(width: 460)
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
            Text("重命名 / 编辑密钥信息")
                .font(.headline)

            TextField("显示名称（例如：GitHub-个人 / DMIT-美西 / RN-104）", text: $name)
                .textFieldStyle(.roundedBorder)

            Picker("用途分类", selection: $category) {
                ForEach(KeyCategory.allCases) { cat in
                    Text(cat.label).tag(cat)
                }
            }

            TextField("标签（英文或中文逗号分隔，例如：github, 主力）", text: $tagsText)
                .textFieldStyle(.roundedBorder)

            VStack(alignment: .leading, spacing: 4) {
                Text("备注").font(.caption).foregroundStyle(.secondary)
                TextEditor(text: $notes)
                    .font(.body)
                    .frame(height: 80)
                    .border(Color.secondary.opacity(0.25))
            }

            HStack {
                Spacer()
                Button("取消") { dismiss() }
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
                        appState.statusBanner = "已更新密钥名称为「\(copy.name)」"
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .disabled(name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 440)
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
            Text("生成新 SSH 密钥（仅存于加密保险库）")
                .font(.headline)

            TextField("名称（例如：VPS 主力 / GitHub）", text: $name)
                .textFieldStyle(.roundedBorder)
            TextField("公钥注释（-C）", text: $comment)
                .textFieldStyle(.roundedBorder)

            Picker("算法", selection: $kind) {
                Text("Ed25519（强烈推荐）").tag("ed25519")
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

            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("生成并存入保险库") {
                    let pol: ApprovalPolicy = policyTag == 0 ? .alwaysAsk : (policyTag == 1 ? .approveForMinutes(5) : .autoWhileUnlocked)
                    dismiss()
                    Task {
                        await appState.generateKey(name: name, kind: kind, category: category, comment: comment, policy: pol)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
            }
        }
        .padding(20)
        .frame(width: 420)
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
            Text("导入现有私钥到加密保险库")
                .font(.headline)

            HStack {
                Text(fileURL?.path ?? "未选择私钥文件")
                    .font(.caption)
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

            TextField("显示名称", text: $name)
                .textFieldStyle(.roundedBorder)
            SecureField("原私钥口令（若无口令可留空）", text: $passphrase)
                .textFieldStyle(.roundedBorder)

            Picker("用途分类", selection: $category) {
                ForEach(KeyCategory.allCases) { cat in
                    Text(cat.label).tag(cat)
                }
            }

            Toggle("导入成功后删除原磁盘文件（先覆写再删除）", isOn: $shredSourceAfterImport)
                .font(.caption)

            if let localError {
                Text(localError).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("取消") { dismiss() }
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
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .disabled(fileURL == nil)
            }
        }
        .padding(20)
        .frame(width: 440)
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
            Text("一键部署公钥「\(key.name)」到服务器")
                .font(.headline)

            TextField("目标服务器 IP 或域名", text: $host)
                .textFieldStyle(.roundedBorder)
            HStack {
                TextField("用户名", text: $user).textFieldStyle(.roundedBorder)
                TextField("端口", text: $port).textFieldStyle(.roundedBorder).frame(width: 90)
            }
            TextField("同时保存为主机别名（可选，例如 dmit）", text: $alias)
                .textFieldStyle(.roundedBorder)

            let snippet = RemoteSSHTools.deployCommandSnippet(
                publicKeyLine: key.publicKeyLine,
                user: user.isEmpty ? "root" : user,
                host: host.isEmpty ? "<服务器IP>" : host,
                port: Int(port) ?? 22
            )
            GroupBox("首次密码登录服务器时可复制下方命令在终端执行") {
                HStack {
                    Text(snippet)
                        .font(.system(.caption2, design: .monospaced))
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

            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("直接推送（需当前可免密连入）") {
                    let h = host, u = user.isEmpty ? "root" : user, p = Int(port) ?? 22, a = alias
                    dismiss()
                    Task {
                        await appState.deployPublicKey(key: key, user: u, host: h, port: p, saveAlias: a)
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .disabled(host.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 480)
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
            Text("高强度导出 OpenSSH 私钥（方便迁移到 Linux / 其他设备）")
                .font(.headline)
            Text("将使用 bcrypt 100 轮密钥派生 + aes256-gcm@openssh.com 加密导出，可直接被 OpenSSH / Linux 使用。切勿导出无口令明文私钥。")
                .font(.caption)
                .foregroundStyle(.secondary)

            SecureField("设置导出强口令（至少 8 位）", text: $passphrase)
                .textFieldStyle(.roundedBorder)
            SecureField("确认导出强口令", text: $confirm)
                .textFieldStyle(.roundedBorder)

            HStack {
                Spacer()
                Button("取消") { dismiss() }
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
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .disabled(passphrase.count < 8 || passphrase != confirm)
            }
        }
        .padding(20)
        .frame(width: 440)
    }
}

// MARK: - Hosts Workspace

struct HostsWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var showAddHost = false
    @State private var presetHostDraft: ManagedHost?

    var body: some View {
        HSplitView {
            VStack(spacing: 0) {
                HStack {
                    Text("受管主机（~/.ssh/config.d/keysentry.conf）")
                        .font(.caption.bold())
                        .foregroundStyle(.secondary)
                    Spacer()
                    Menu {
                        Button("自定义 VPS / 服务器...") {
                            presetHostDraft = nil
                            showAddHost = true
                        }
                        Divider()
                        ForEach([GitHostPreset.github, .github443, .gitlab, .gitee, .bitbucket, .codeberg]) { preset in
                            Button("添加 \(preset.label)") {
                                let gitKey = appState.payload.keys.first(where: { $0.category == .git }) ?? appState.payload.keys.first
                                presetHostDraft = ManagedHost(
                                    alias: preset.defaultAlias,
                                    hostName: preset.defaultHost,
                                    user: preset.defaultUser,
                                    port: preset.defaultPort,
                                    keyID: gitKey?.id
                                )
                                showAddHost = true
                            }
                        }
                    } label: {
                        Image(systemName: "plus")
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }
                .padding(10)

                Divider()

                if appState.payload.hosts.isEmpty {
                    ContentUnavailableView("暂无受管主机", systemImage: "server.rack", description: Text("点击 + 添加主机，或通过「零明文迁移」导入现有 ~/.ssh/config。"))
                } else {
                    List(appState.payload.hosts, selection: $appState.selectedHostID) { host in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(host.alias).font(.headline)
                            Text("\(host.user)@\(host.hostName):\(host.port)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 3)
                        .tag(host.id)
                    }
                    .listStyle(.inset)
                }
            }
            .frame(minWidth: 240, idealWidth: 280, maxWidth: 340)

            if let hid = appState.selectedHostID,
               let host = appState.payload.hosts.first(where: { $0.id == hid }) {
                HostDetailInspector(appState: appState, host: host)
            } else {
                ContentUnavailableView("选择一个主机查看详情与远端巡检", systemImage: "network")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .sheet(isPresented: $showAddHost) {
            EditHostSheet(appState: appState, existing: presetHostDraft)
        }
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
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(host.alias).font(.title2.bold())
                        Text("\(host.user)@\(host.hostName):\(host.port)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("验证 Agent 连通") {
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
                    .buttonStyle(.borderedProminent)
                    .tint(Color.ksAccent)

                    Button("远端 sshd 安全巡检") {
                        Task { await appState.auditRemoteHost(host) }
                    }
                    .buttonStyle(.bordered)

                    Button("编辑") { showEdit = true }
                        .buttonStyle(.bordered)
                }

                GroupBox("绑定密钥与连接参数") {
                    VStack(alignment: .leading, spacing: 6) {
                        let boundKey = appState.payload.keys.first { $0.id == host.keyID }
                        LabeledContent("绑定密钥") {
                            Text(boundKey.map { "\($0.name) (\($0.algorithm.displayName))" } ?? "未指定（将由 Agent 自动尝试）")
                        }
                        LabeledContent("SSH 命令") {
                            HStack {
                                Text("ssh \(host.alias)").font(.system(.caption, design: .monospaced))
                                Button("复制") {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString("ssh \(host.alias)", forType: .string)
                                }
                                .controlSize(.mini)
                            }
                        }
                        LabeledContent("保活心跳") {
                            Text("ServerAliveInterval \(host.serverAliveInterval)s × \(host.serverAliveCountMax)")
                                .font(.caption)
                        }
                        if !host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            LabeledContent("附加 SSH 选项") {
                                Text(host.extraOptions.trimmingCharacters(in: .whitespacesAndNewlines))
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .textSelection(.enabled)
                            }
                        }
                    }
                    .padding(6)
                }

                if let report = appState.remoteAuditReports[host.alias] {
                    GroupBox("远端 sshd 安全巡检结果（\(report.checkedAt.formatted())）") {
                        VStack(alignment: .leading, spacing: 10) {
                            HStack(spacing: 16) {
                                Text("密码登录：\(report.passwordAuthentication)")
                                Text("Root 登录：\(report.permitRootLogin)")
                                Text("最大重试：\(report.maxAuthTries)")
                            }
                            .font(.caption)

                            if report.findings.isEmpty {
                                Label("未发现明显 sshd 高危配置！", systemImage: "checkmark.seal.fill")
                                    .foregroundStyle(Color.ksAccent)
                            } else {
                                ForEach(report.findings) { f in
                                    HStack(alignment: .top, spacing: 8) {
                                        RiskBadge(severity: f.severity)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(f.title).font(.subheadline.bold())
                                            Text(f.recommendation).font(.caption).foregroundStyle(.secondary)
                                        }
                                    }
                                }
                                HStack {
                                    Text("建议加固脚本（先确认私钥可登录再执行）：")
                                        .font(.caption.bold())
                                    Spacer()
                                    Button("复制加固命令") {
                                        NSPasteboard.general.clearContents()
                                        NSPasteboard.general.setString(report.hardeningSnippet, forType: .string)
                                        appState.statusBanner = "已复制 \(host.alias) 的 sshd 加固脚本"
                                    }
                                    .controlSize(.small)
                                }
                                Text(report.hardeningSnippet)
                                    .font(.system(.caption2, design: .monospaced))
                                    .padding(8)
                                    .background(Color.secondary.opacity(0.08))
                                    .clipShape(RoundedRectangle(cornerRadius: 6))
                            }
                        }
                        .padding(6)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                HStack {
                    Spacer()
                    Button("删除主机配置", role: .destructive) {
                        confirmDeleteHost = true
                    }
                }
            }
            .padding(20)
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
            Text(existing == nil ? "新增受管主机" : "编辑主机")
                .font(.headline)
            TextField("别名（例如 rn / vps-198）", text: $alias).textFieldStyle(.roundedBorder)
            TextField("IP 或域名", text: $hostName).textFieldStyle(.roundedBorder)
            HStack {
                TextField("用户名", text: $user).textFieldStyle(.roundedBorder)
                TextField("端口", text: $port).textFieldStyle(.roundedBorder).frame(width: 90)
            }
            Picker("绑定密钥", selection: $selectedKeyID) {
                Text("不绑定").tag(UUID?.none)
                ForEach(appState.payload.keys) { key in
                    Text("\(key.name) (\(key.algorithm.displayName))").tag(UUID?.some(key.id))
                }
            }
            if let localError {
                Text(localError).font(.caption).foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("取消") { dismiss() }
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
                .buttonStyle(.borderedProminent)
                .tint(Color.ksAccent)
                .disabled(alias.isEmpty || hostName.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 420)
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
