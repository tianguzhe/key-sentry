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
    @State private var showConnectSSH = false
    @State private var editingKey: ManagedSSHKey?
    @State private var testingKey: ManagedSSHKey?
    @State private var keyPendingDeletion: ManagedSSHKey?
    @FocusState private var gridFocused: Bool
    @State private var gridColumns = 1

    private nonisolated static let cardMinWidth: CGFloat = 214
    private nonisolated static let cardSpacing: CGFloat = 14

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

    private var connectSSHReminder: some View {
        HStack(spacing: 10) {
            Image(systemName: "link")
                .foregroundStyle(Color.ksWarning)
                .accessibilityHidden(true)
            Text("SSH 尚未接入，ssh 和 git 还不会使用保险库中的密钥。")
                .foregroundStyle(Color.ksInk)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("稍后") { appState.connectSSHReminderSnoozed = true }
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                .help("重新打开 KeySentry 后会再次提醒")
            Button("接入 SSH…") { showConnectSSH = true }
                .buttonStyle(WorkspaceButtonStyle())
        }
        .font(.ksBody)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.ksWarningFill, in: RoundedRectangle(cornerRadius: 8))
        .padding(.horizontal, WorkspaceMetrics.pageInset)
        .padding(.bottom, 12)
    }

    var body: some View {
        VStack(spacing: 0) {
            WorkspacePageHeader(title: "密钥", subtitle: "\(appState.payload.keys.count) 把密钥 · \(appState.payload.keys.count(where: { $0.certificate != nil })) 份关联证书") {
                HStack(spacing: 8) {
                    KeysTabPicker(appState: appState)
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

            // One reminder at a time, in setup order: a key first (empty state), then SSH, then a backup.
            if !appState.payload.keys.isEmpty, !appState.isTakeoverEnabled, !appState.connectSSHReminderSnoozed {
                connectSSHReminder
            } else {
                BackupReminderBanner(appState: appState)
            }

            if appState.payload.keys.isEmpty {
                let localKeyCount = appState.scanReport.localPrivateKeys.count { !$0.alreadyInVault }
                WorkspaceEmptyState(title: "钥匙柜还是空的",
                                    detail: localKeyCount > 0
                                        ? "在 ~/.ssh 中发现 \(localKeyCount) 个私钥文件，可以迁入保险库，也可以生成新的 SSH 密钥。"
                                        : "可以生成新的 SSH 密钥，也可以把本机 ~/.ssh 里的私钥迁进来。",
                                    icon: "key")
                {
                    HStack(spacing: 8) {
                        Button("迁移本机密钥") { appState.openSecurity(.migration) }
                            .buttonStyle(WorkspaceButtonStyle(kind: localKeyCount > 0 ? .primary : .secondary))
                        Button("生成密钥") { showGenerateSheet = true }
                            .buttonStyle(WorkspaceButtonStyle(kind: localKeyCount > 0 ? .secondary : .primary))
                    }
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
        // Attached here, not to the reminder: connecting removes the reminder, which would close the sheet before
        // it shows the backup file and any agent conflicts.
        .sheet(isPresented: $showConnectSSH) { ConnectSSHSheet(appState: appState, disconnect: false) }
        .sheet(item: $testingKey) { key in
            ConnectivityTestSheet(appState: appState, initialKeyID: key.id)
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
        return ScrollViewReader { proxy in
            ScrollView {
                if filteredKeys.isEmpty {
                    WorkspaceEmptyState(title: "没有匹配的密钥", detail: "试试名称、主机地址、标签或部分指纹。", icon: "magnifyingglass") {}
                        .padding(.top, 60)
                } else {
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: Self.cardMinWidth), spacing: Self.cardSpacing)],
                              spacing: Self.cardSpacing)
                    {
                        ForEach(filteredKeys) { key in
                            let selected = appState.selectedKeyID == key.id
                            let compactCard = appState.selectedKeyID != nil && gridColumns == 1
                            Button {
                                appState.selectedKeyID = selected ? nil : key.id
                                gridFocused = true
                            } label: {
                                KeyTagCard(key: key, detail: hosts[key.id] ?? keyListDetail(for: key),
                                           backgroundGit: appState.backgroundGit.contains(key),
                                           // One column left beside the drawer: show a list instead of tall cards.
                                           compact: compactCard)
                            }
                            .buttonStyle(KeyTagButtonStyle(selected: selected))
                            .modifier(QuickCopyOverlay(appState: appState, key: key, enabled: !compactCard))
                            .accessibilityAddTraits(selected ? [.isSelected] : [])
                            .accessibilityHint(selected ? "关闭详情" : "打开详情")
                            .contextMenu {
                                Button("复制公钥") { copyPublicKey(key, in: appState) }
                                Button("连通测试…") { testingKey = key }
                                Button("编辑密钥信息…") { editingKey = key }
                                Divider()
                                Button("删除", role: .destructive) { keyPendingDeletion = key }
                            }
                            .id(key.id)
                        }
                    }
                    .padding(.horizontal, WorkspaceMetrics.pageInset)
                    .padding(.top, 4)
                    .padding(.bottom, WorkspaceMetrics.pageBottomInset)
                }
            }
            // Same rule `GridItem.adaptive` uses, so ↑/↓ move exactly one visual row as the drawer opens and closes.
            .onGeometryChange(for: Int.self) { geometry in
                let available = geometry.size.width - 2 * WorkspaceMetrics.pageInset
                return max(1, Int((available + Self.cardSpacing) / (Self.cardMinWidth + Self.cardSpacing)))
            } action: { gridColumns = $0 }
            .focusable(interactions: .edit)
            .focused($gridFocused)
            .focusEffectDisabled()
            .onKeyPress(keys: [.upArrow, .downArrow, .leftArrow, .rightArrow]) { press in
                moveSelection(press.key)
            }
            // Only while the grid has focus, so Cmd-C in the search field still copies its text.
            .onCopyCommand {
                guard let key = filteredKeys.first(where: { $0.id == appState.selectedKeyID }) else { return [] }
                appState.statusBanner = "已复制「\(key.name)」的公钥"
                return [NSItemProvider(object: key.publicKeyLine as NSString)]
            }
            .onChange(of: appState.selectedKeyID) { _, id in
                if let id, gridFocused { withAnimation { proxy.scrollTo(id) } }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// Arrow keys walk the visible (filtered) keys; the first press selects the first key. Stops at the edges
    /// instead of wrapping, matching Finder's icon view.
    private func moveSelection(_ key: KeyEquivalent) -> KeyPress.Result {
        let ids = filteredKeys.map(\.id)
        guard !ids.isEmpty else { return .ignored }
        guard let current = appState.selectedKeyID.flatMap({ ids.firstIndex(of: $0) }) else {
            appState.selectedKeyID = ids[0]
            return .handled
        }
        let step = switch key {
        case .leftArrow: -1
        case .rightArrow: 1
        case .upArrow: -gridColumns
        default: gridColumns
        }
        if ids.indices.contains(current + step) { appState.selectedKeyID = ids[current + step] }
        return .handled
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

struct KeysTabPicker: View {
    @Bindable var appState: AppState

    var body: some View {
        WorkspaceSegmentedControl(title: "密钥类型", options: KeysSubTab.allCases,
                                  selection: $appState.selectedKeysTab) { $0.title }
    }
}

struct BackupReminderBanner: View {
    let appState: AppState

    var body: some View {
        let unbacked = appState.unbackedKeyIDsToRemind
        if !unbacked.isEmpty {
            // Private keys live only in the vault: without a backup, a lost Mac or master password loses them.
            banner("\(unbacked.count) 把密钥还没有备份。更换 Mac 或忘记主密码时，它们将无法找回。",
                   snoozeHelp: "新增未备份的密钥或重新打开 KeySentry 后会再次提醒")
            {
                appState.snoozedBackupReminderKeyIDs.formUnion(unbacked)
            }
        } else if let staleness = appState.backupStalenessToRemind {
            banner(staleness == .configurationChanged
                ? "上次备份后修改过密钥、主机或 Git 路由，建议重新备份。"
                : "上次备份已超过 30 天，建议重新备份。",
                snoozeHelp: "重新打开 KeySentry 后会再次提醒")
            {
                appState.outdatedBackupReminderSnoozed = true
            }
        }
    }

    private func banner(_ text: String, snoozeHelp: String, snooze: @escaping () -> Void) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "externaldrive.badge.exclamationmark")
                .foregroundStyle(Color.ksWarning)
                .accessibilityHidden(true)
            Text(text)
                .foregroundStyle(Color.ksInk)
                .frame(maxWidth: .infinity, alignment: .leading)
            Button("稍后", action: snooze)
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                .help(snoozeHelp)
            Button("去备份") { appState.openSecurity(.backup) }
                .buttonStyle(WorkspaceButtonStyle())
        }
        .font(.ksBody)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.ksWarningFill, in: RoundedRectangle(cornerRadius: 8))
        .padding(.horizontal, WorkspaceMetrics.pageInset)
        .padding(.bottom, 12)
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
    let backgroundGit: Bool
    let compact: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                WorkspaceIcon(icon: key.category.symbolName, size: 36)
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: key.name)
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(Color.ksInk)
                    Text(key.category.label)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
                .lineLimit(1)
                Spacer(minLength: 0)
                if backgroundGit {
                    Image(systemName: "bolt.circle")
                        .foregroundStyle(Color.ksWarning)
                        .help("自动放行 Git，锁定后仍可使用")
                        .accessibilityLabel("自动放行 Git，锁定后仍可使用")
                }
                if key.certificate != nil {
                    Image(systemName: "checkmark.seal")
                        .foregroundStyle(Color.ksAccent)
                        .help("已关联 OpenSSH 证书")
                        .accessibilityLabel("已关联证书")
                }
                if key.effectiveRisk >= .warning {
                    RiskBadge(severity: key.effectiveRisk).fixedSize()
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, compact ? 8 : 12)

            if !compact { usage }
        }
        .background(Color.ksSurface)
        .clipShape(RoundedRectangle(cornerRadius: 10))
        .accessibilityElement(children: .combine)
    }

    private var usage: some View {
        VStack(alignment: .leading, spacing: 0) {
            Rectangle().fill(Color.ksLine).frame(height: 1).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 4) {
                Text(verbatim: detail)
                    .foregroundStyle(Color.ksInk)
                Text(lastUsedText)
                    .foregroundStyle(Color.ksMuted)
            }
            .font(.ksDetail)
            .lineLimit(1)
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var lastUsedText: String {
        guard let date = key.lastUsedAt else { return "尚未用于签名" }
        return "上次签名：\(WorkspaceFormat.relative(date))"
    }
}

/// Copy button shown while a key card is hovered. The state lives per card so moving the pointer across the grid
/// does not re-evaluate every card.
private struct QuickCopyOverlay: ViewModifier {
    let appState: AppState
    let key: ManagedSSHKey
    let enabled: Bool
    @State private var hovering = false
    @State private var copied = false

    func body(content: Content) -> some View {
        content
            .overlay(alignment: .bottomTrailing) {
                if enabled, hovering || copied {
                    Button {
                        copyPublicKey(key, in: appState)
                        copied = true
                    } label: {
                        let shape = RoundedRectangle(cornerRadius: 6)
                        Image(systemName: copied ? "checkmark" : "document.on.document")
                            .font(.ksDetail.weight(.medium))
                            .foregroundStyle(copied ? Color.ksSuccess : Color.ksInk)
                            .frame(width: 26, height: 26)
                            .background(Color.ksSurface, in: shape)
                            .overlay { shape.strokeBorder(copied ? Color.ksSuccess.opacity(0.5) : Color.ksLine) }
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .padding(8)
                    .help("复制公钥")
                    .accessibilityLabel("复制「\(key.name)」的公钥")
                }
            }
            .onHover { hovering = $0 }
            .task(id: copied) {
                guard copied else { return }
                try? await Task.sleep(for: .seconds(1.5))
                if !Task.isCancelled { copied = false }
            }
    }
}

private struct KeyTagButtonStyle: ButtonStyle {
    var selected: Bool
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 10)
        configuration.label
            .contentShape(shape)
            .opacity(configuration.isPressed ? 0.88 : 1)
            .overlay {
                shape.strokeBorder(borderColor, lineWidth: selected ? 2 : 1)
                    .allowsHitTesting(false)
            }
            .onHover { hovering = $0 }
    }

    private var borderColor: Color {
        if selected { return .ksAccent }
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
    @State private var confirmDelete = false
    @State private var showPublicKey = false
    @State private var showBackgroundGitOption = false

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
                            Button(key.certificate == nil ? "关联 OpenSSH CA 证书…" : "更新 OpenSSH CA 证书…") {
                                showCertSheet = true
                            }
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

                        backgroundGitSetting
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                if let cert = key.certificate {
                    Divider()

                    WorkspaceSection(title: "OpenSSH CA 证书") {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(cert.keyID.isEmpty ? cert.certType : cert.keyID)
                                    .font(.ksLabel)
                                Spacer()
                                TimelineView(.explicit([Date(), cert.validAfter, cert.validBefore.addingTimeInterval(-7 * 86400), cert.validBefore].sorted())) { context in
                                    let state = cert.validity(at: context.date)
                                    WorkspacePill(title: state.rawValue, color: state == .valid ? .ksSuccess : (state == .expired ? .ksDanger : .ksWarning))
                                }
                            }
                            Text("证书主体：\(cert.validPrincipals.joined(separator: "、"))")
                                .font(.ksDetail)
                            Text("本地有效期：\(WorkspaceFormat.dateTime(cert.validAfter)) → \(WorkspaceFormat.dateTime(cert.validBefore))")
                                .font(.ksDetail)
                                .foregroundStyle(cert.isExpired() ? Color.ksDanger : .ksMuted)
                            Text("CA 指纹：\(cert.caFingerprintSHA256)")
                                .font(.ksMono)
                                .foregroundStyle(Color.ksMuted)
                            Button("更新 CA 证书") {
                                showCertSheet = true
                            }
                            .buttonStyle(WorkspaceButtonStyle())
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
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
            AttachCertificateSheet(appState: appState, key: key)
        }
        .confirmationDialog("确认删除密钥「\(key.name)」？", isPresented: $confirmDelete) {
            Button("确认删除", role: .destructive) {
                appState.performWorkspaceTask { await appState.deleteKey(key.id) }
            }
        } message: {
            Text(appState.deletionSummary(for: key.id))
        }
    }

    @ViewBuilder
    private var backgroundGitSetting: some View {
        let enabled = appState.backgroundGit.contains(key)
        if enabled {
            backgroundGitRow(enabled: true)
        } else {
            DisclosureGroup("临时后台 Git 自动放行（默认关闭）", isExpanded: $showBackgroundGitOption) {
                backgroundGitRow(enabled: false)
                    .padding(.top, 8)
            }
            .font(.ksDetail)
        }
    }

    private func backgroundGitRow(enabled: Bool) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("自动放行 Git 推送和拉取（包括锁定期间）")
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksInk)
                Text("仅本次运行有效。锁定后私钥仍保留在 Agent 内存中，退出后需重新开启。开启时，审批频率会收紧至 5 分钟，已有更严格的设置保持不变。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            Toggle("自动放行 Git 推送和拉取（包括锁定期间）", isOn: Binding(
                get: { enabled },
                set: { enabled in
                    appState.performWorkspaceTask {
                        await appState.setBackgroundGit(enabled, for: key)
                    }
                }
            ))
            .toggleStyle(.switch)
            .labelsHidden()
        }
        .padding(12)
        // Amber while on: the key stays usable after the vault locks, which should not look like a normal state.
        .background(enabled ? Color.ksWarningFill : Color.ksInset, in: RoundedRectangle(cornerRadius: 8))
    }

    private var policyBinding: Binding<Int> {
        Binding(
            get: {
                switch key.approvalPolicy {
                case .alwaysAsk: 0
                case let .approveForMinutes(m) where m <= 10: 1
                case .approveForMinutes: 2
                case .autoWhileUnlocked: 3
                }
            },
            set: { newVal in
                let policy: ApprovalPolicy = switch newVal {
                case 0: .alwaysAsk
                case 1: .approveForMinutes(5)
                case 2: .approveForMinutes(30)
                default: .autoWhileUnlocked
                }
                appState.performWorkspaceTask { await appState.editKey(key.id) { $0.approvalPolicy = policy } }
            }
        )
    }
}

struct CopyableKeyField: View {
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
                .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 8))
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
                // Plain Return belongs to the notes editor (new line), so saving takes Command-Return.
                .keyboardShortcut(.return, modifiers: .command)
                .help("保存（⌘↩）")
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
    @State private var showAdvanced = false
    @FocusState private var nameFocused: Bool

    private var algorithmLabel: String {
        switch kind {
        case "rsa4096": "RSA-4096"
        case "ed25519": "Ed25519"
        default: "ECDSA P-384"
        }
    }

    private var policyLabel: String {
        switch policyTag {
        case 1: "免确认 5 分钟"
        case 3: "免确认 30 分钟"
        case 2: "解锁期间自动放行"
        default: "每次确认"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "生成 SSH 密钥", icon: "key",
                                 detail: "新密钥将加密存入本机保险库，默认使用 ECDSA P-384 与每次签名确认。")

            WorkspaceFieldGroup(title: "密钥名称") {
                TextField("例如 GitHub 工作账号", text: $name)
                    .workspaceTextInput()
                    .focused($nameFocused)
            }

            KeyCategoryPicker(selection: $category)

            DisclosureGroup("高级选项（\(algorithmLabel) · \(policyLabel)）", isExpanded: $showAdvanced) {
                VStack(alignment: .leading, spacing: 12) {
                    Picker("算法", selection: $kind) {
                        Text("ECDSA P-384（推荐默认）").tag("ecdsaP384")
                        Text("Ed25519").tag("ed25519")
                        Text("RSA-4096（传统兼容）").tag("rsa4096")
                    }

                    Picker("默认审批策略", selection: $policyTag) {
                        Text("每次弹窗确认").tag(0)
                        Text("批准后免确认 5 分钟").tag(1)
                        Text("批准后免确认 30 分钟").tag(3)
                        Text("解锁期间自动放行").tag(2)
                    }

                    WorkspaceFieldGroup(title: "公钥注释") {
                        TextField("可选", text: $comment).workspaceTextInput()
                    }
                }
                .padding(.top, 10)
            }
            .font(.ksDetail)
            .disclosureGroupStyle(WorkspaceDisclosureGroupStyle())

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("生成并存入保险库") {
                    let pol: ApprovalPolicy = switch policyTag {
                    case 1: .approveForMinutes(5)
                    case 3: .approveForMinutes(30)
                    case 2: .autoWhileUnlocked
                    default: .alwaysAsk
                    }
                    dismiss()
                    appState.performWorkspaceTask {
                        await appState.generateKey(name: name, kind: kind, category: category, comment: comment, policy: pol)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 450)
        .background(Color.ksSurface)
        .onAppear { nameFocused = true }
    }
}

struct ImportKeySheet: View {
    @Bindable var appState: AppState
    @Environment(\.dismiss) private var dismiss

    /// Where the private key comes from. Pasted text is held only in this view's state until imported, and the
    /// pasteboard change count tells whether the clipboard still holds that key when it is time to clear it.
    private enum Source {
        case file(URL)
        case pasted(text: String, pasteboardChangeCount: Int)
    }

    @State private var source: Source?
    @State private var name = ""
    @State private var passphrase = ""
    @State private var category: KeyCategory = .vps
    @State private var localError: String?
    @State private var dropTargeted = false

    private var sourceDescription: String {
        switch source {
        case let .file(url): url.path
        case .pasted: "已从剪贴板读取私钥文本"
        case nil: "未选择私钥 · 可将私钥文件拖到此处"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "导入私钥", icon: "square.and.arrow.down",
                                 detail: "选择、拖入或粘贴私钥，加密存入保险库。")

            HStack {
                Text(sourceDescription)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Button("粘贴") { pasteFromClipboard() }
                    .help("从剪贴板读取私钥文本，导入成功后清空剪贴板")
                Button("选择文件…") {
                    let panel = NSOpenPanel()
                    panel.directoryURL = KeySentryPaths.sshDirectory
                    panel.showsHiddenFiles = true
                    panel.canChooseFiles = true
                    panel.canChooseDirectories = false
                    if panel.runModal() == .OK, let url = panel.url {
                        selectFile(url)
                    }
                }
            }
            .padding(8)
            .background(dropTargeted ? Color.ksSelection : Color.clear, in: RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8)
                    .strokeBorder(dropTargeted ? Color.ksAccent : Color.ksLine, style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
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

            Text("导入后可在「安全中心 › 零明文迁移」中验证连接并删除原文件。")
                .font(.ksDetail)

            if let localError {
                Text(localError).font(.ksDetail).foregroundStyle(Color.ksDanger)
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("导入", action: submit)
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(source == nil)
            }
        }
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
        if name.isEmpty { name = url.lastPathComponent }
    }

    private func pasteFromClipboard() {
        let pasteboard = NSPasteboard.general
        guard let text = pasteboard.string(forType: .string)?.trimmingCharacters(in: .whitespacesAndNewlines),
              text.hasPrefix("-----BEGIN") || text.hasPrefix("PuTTY-User-Key-File")
        else {
            // The codec explains wrong PEM types (public key, certificate, .ppk); this only catches non-key text.
            localError = "剪贴板中没有私钥文本，私钥应以「-----BEGIN … PRIVATE KEY-----」开头。"
            return
        }
        source = .pasted(text: text, pasteboardChangeCount: pasteboard.changeCount)
        localError = nil
    }

    private func submit() {
        guard let source else { return }
        let pass = passphrase.isEmpty ? nil : passphrase
        let policy: ApprovalPolicy = category.isHighValue ? .alwaysAsk : .approveForMinutes(5)
        appState.performWorkspaceTask {
            do {
                // Both import paths return the stored key when the fingerprint is already in the vault; the
                // chosen name and category are then ignored, so say so instead of "imported".
                let existingIDs = Set(appState.payload.keys.map(\.id))
                let imported: ManagedSSHKey
                switch source {
                case let .file(url):
                    imported = try await appState.importPrivateKeyFile(
                        url: url, passphrase: pass, name: name, category: category, policy: policy
                    ).key
                case let .pasted(text, changeCount):
                    imported = try await appState.importPrivateKeyText(
                        text, passphrase: pass, name: name, category: category, policy: policy
                    )
                    // Leave the clipboard alone if the user copied something else meanwhile.
                    if NSPasteboard.general.changeCount == changeCount { NSPasteboard.general.clearContents() }
                }
                passphrase = ""
                self.source = nil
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
}

struct AttachCertificateSheet: View {
    @Bindable var appState: AppState
    let key: ManagedSSHKey
    @Environment(\.dismiss) private var dismiss

    @State private var certText = ""
    @State private var localError: String?
    @State private var working = false
    @State private var dropTargeted = false

    /// A certificate line is well under 16 KiB even with many principals; refuse anything far larger so a mis-dropped
    /// file is not read into a text view.
    private static let maxCertificateFileSize = 64 * 1024

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspaceSheetHeader(title: "关联 CA 证书", icon: "checkmark.seal",
                                 detail: "粘贴、选择或拖入 OpenSSH 公钥证书（*-cert.pub）。")
            TextEditor(text: $certText)
                .font(.ksMono)
                .frame(height: 120)
                .padding(6)
                .workspaceSurface(cornerRadius: 8)
                .overlay {
                    if dropTargeted {
                        RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ksAccent, lineWidth: 2).allowsHitTesting(false)
                    }
                }
                .accessibilityLabel("OpenSSH 公钥证书")
            if let localError {
                WorkspaceErrorLabel(message: localError)
            }
            WorkspaceSheetFooter {
                Button("选择文件…", action: chooseFile)
                    .buttonStyle(WorkspaceButtonStyle())
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("校验证书公钥并关联", action: submit)
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    // Plain Return belongs to the certificate text editor.
                    .keyboardShortcut(.return, modifiers: .command)
                    .help("校验并关联（⌘↩）")
                    .disabled(certText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || working)
            }
        }
        .disabled(working)
        .interactiveDismissDisabled(working)
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
        .dropDestination(for: URL.self) { urls, _ in
            guard let url = urls.first, url.isFileURL else { return false }
            load(url)
            return true
        } isTargeted: { dropTargeted = $0 }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.directoryURL = KeySentryPaths.sshDirectory
        panel.showsHiddenFiles = true
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url { load(url) }
    }

    private func load(_ url: URL) {
        do {
            let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
            guard size <= Self.maxCertificateFileSize else {
                localError = "「\(url.lastPathComponent)」太大，不像 OpenSSH 证书文件（*-cert.pub）。"
                return
            }
            certText = try String(contentsOf: url, encoding: .utf8)
            localError = nil
        } catch {
            localError = "无法读取「\(url.lastPathComponent)」：\(error.localizedDescription)"
        }
    }

    private func submit() {
        let text = certText
        working = true
        localError = nil
        appState.performWorkspaceTask {
            do {
                try await appState.attachCertificate(to: key.id, certText: text)
                dismiss()
            } catch {
                // Keep the sheet and its input so a wrong file can be replaced without starting over.
                localError = error.localizedDescription
                working = false
            }
        }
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
            let target = try ManagedHost(alias: alias.isEmpty ? address : alias, hostName: address,
                                         user: login.isEmpty ? "root" : login, port: ManagedHost.parsePort(port))
            try target.validate()
            if !alias.isEmpty, let conflict = appState.payload.aliasConflict(for: alias, excluding: nil) { throw conflict }
            return target
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            WorkspaceSheetHeader(title: "部署公钥", icon: "server.rack", detail: key.name)
            if serverRejectedKey {
                Label("服务器刚刚拒绝了这把密钥，通常说明还没有其他可免密登录的方式，直接推送多半会失败。请复制下方命令在终端执行，用服务器密码完成部署，再到「连接」中点「测试连接」。",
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
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                        .controlSize(.small)
                    }
                }
            } else if case let .failure(error) = destination, !host.isEmpty || port != "22" {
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
                // Return follows the primary styling: when the server rejected the key, pushing is no longer the
                // suggested action and must be clicked deliberately.
                .keyboardShortcut(serverRejectedKey ? nil : .defaultAction)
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
            PasswordStrengthLabel(password: passphrase)
            WorkspaceFieldGroup(title: "确认导出口令") {
                SecureField("再次输入口令", text: $confirm).workspaceTextInput()
                    .accessibilityLabel("确认导出口令")
            }
            if !confirm.isEmpty, passphrase != confirm {
                WorkspaceErrorLabel(message: "两次输入的密码不一致")
            }

            if let exportError { Text(exportError).font(.ksDetail).foregroundStyle(Color.ksDanger) }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("选择保存位置并导出…") {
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
                .keyboardShortcut(.defaultAction)
                .disabled(passphrase.count < 8 || passphrase != confirm)
            }
        }
        .padding(24)
        .frame(width: 460)
        .background(Color.ksSurface)
    }
}
