import AppKit
import KeySentryCore
import SwiftUI

struct MainWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var confirmGlobalAgent = false
    @State private var showAgentSettings = false
    @State private var showAgentDiagnostics = false
    @State private var showEnableTouchID = false
    @State private var statusBannerHovered = false
    /// The window's real scheme; the cabinet bar forces `.dark`, so popovers anchored in it restore this one.
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(spacing: 0) {
            cabinetBar
            workspace
            // The full log page already shows everything the strip would.
            if appState.selectedSection != .logs {
                SigningActivityStrip(appState: appState)
            }
        }
        // The cabinet bar replaces the hidden title bar, so the layout starts at the window's top edge.
        .ignoresSafeArea(edges: .top)
        .onChange(of: appState.pendingBackupFile, initial: true) { _, url in
            if url != nil { appState.selectedSection = .backup }
        }
        .sheet(isPresented: $showAgentDiagnostics) {
            AgentDiagnosticsView(appState: appState)
        }
        .sheet(isPresented: $showEnableTouchID) {
            EnableTouchIDSheet(appState: appState)
        }
        .alert("启用全局接管？", isPresented: $confirmGlobalAgent) {
            Button("取消", role: .cancel) {}
            Button("启用全局接管", role: .destructive) { Task { await appState.setGlobalAgent(true) } }
        } message: {
            Text(globalAgentWarning)
        }
        .alert("生成并启用托管 SSH 配置？", isPresented: $appState.confirmWildcardActivation) {
            Button("取消", role: .cancel) {}
            Button("生成配置") { Task { await appState.toggleTakeover(true, allowWildcardActivation: true) } }
        } message: {
            Text("现有 SSH 配置中的通配 Include 会立即载入 keysentry.conf。")
        }
    }

    private var workspace: some View {
        VStack(spacing: 0) {
            if let deadline = appState.idleLockDeadline {
                HStack(spacing: 10) {
                    Image(systemName: "clock.badge.exclamationmark")
                        .foregroundStyle(Color.ksWarning)
                        .accessibilityHidden(true)
                    // One interpolated Text so the sentence wraps and is read by VoiceOver as a whole.
                    Text("保险库将在 \(Text(timerInterval: Date.now ... max(Date.now, deadline), countsDown: true).monospacedDigit()) 后因空闲自动锁定，未保存的编辑会丢失。")
                        .foregroundStyle(Color.ksInk)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    // Any click already counts as activity; the button makes the way out explicit.
                    Button("保持解锁") { appState.noteVaultActivity() }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                }
                .font(.ksBody)
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(Color.ksWarning.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                .padding(.horizontal, WorkspaceMetrics.pageInset)
                .padding(.top, 12)
            }
            if let issue = appState.configSyncError {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Color.ksDanger)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("SSH 配置未同步")
                            .font(.ksLabel)
                            .foregroundStyle(Color.ksDanger)
                        Text(issue)
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksMuted)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 8)
                    Button("重试同步") {
                        Task {
                            if await appState.retryConfigSync() { appState.statusBanner = "SSH 配置已同步" }
                        }
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                }
                .padding(10)
                .background(Color.ksDanger.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ksDanger.opacity(0.25)) }
                .padding(.horizontal, WorkspaceMetrics.pageInset)
                .padding(.top, 12)
            }
            if let error = appState.errorBanner {
                BannerBar(text: error, isError: true) { appState.errorBanner = nil }
                    .padding(.horizontal, WorkspaceMetrics.pageInset)
                    .padding(.top, 12)
            } else if let status = appState.statusBanner {
                BannerBar(text: status, isError: false, revealFile: appState.statusBannerFileURL) { appState.statusBanner = nil }
                    .padding(.horizontal, WorkspaceMetrics.pageInset)
                    .padding(.top, 12)
                    .onHover { statusBannerHovered = $0 }
                    // A banner removed under the pointer gets no exit event; reset so the next one still fades.
                    .onDisappear { statusBannerHovered = false }
                    // Success messages fade on their own; errors stay until dismissed. Hovering pauses the timer
                    // because the text is selectable, and longer summaries stay up proportionally longer.
                    .task(id: StatusBannerTimer(text: status, paused: statusBannerHovered)) {
                        guard !statusBannerHovered else { return }
                        let seconds = min(15, 4 + Double(status.count) / 10)
                        guard await (try? Task.sleep(for: .seconds(seconds))) != nil else { return }
                        if appState.statusBanner == status { appState.statusBanner = nil }
                    }
            }

            Group {
                switch appState.selectedSection {
                case .keys:
                    switch appState.selectedKeysTab {
                    case .ssh: KeysWorkspaceView(appState: appState)
                    case .age: AgeIdentitiesWorkspaceView(appState: appState)
                    }
                case .hosts: HostsWorkspaceView(appState: appState)
                case .migration: MigrationWizardView(appState: appState)
                case .audit: RiskAuditView(appState: appState)
                case .logs: SigningAuditLogView(appState: appState)
                case .backup: BackupAndExportView(appState: appState)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Color.ksCanvas)
    }

    /// Full-width dark "key cabinet" bar that doubles as the (hidden) title bar.
    private var cabinetBar: some View {
        HStack(spacing: 18) {
            HStack(spacing: 7) {
                Image(systemName: "key.horizontal.fill")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Color.ksBrass)
                    .accessibilityHidden(true)
                Text("KeySentry")
                    .font(.system(size: 17, weight: .semibold, design: .serif))
                    .foregroundStyle(Color.ksInk)
                    .accessibilityAddTraits(.isHeader)
            }
            .fixedSize()

            HStack(spacing: 2) {
                ForEach(Array(SidebarSection.allCases.enumerated()), id: \.element) { index, section in
                    let selected = appState.selectedSection == section
                    Button {
                        appState.noteVaultActivity()
                        appState.selectedSection = section
                    } label: {
                        // Text-only tabs: six icon+title tabs would not fit the 980 pt minimum window width.
                        Text(section.title)
                            .font(.ksBody.weight(selected ? .semibold : .regular))
                            .lineLimit(1)
                            .padding(.horizontal, 10)
                            .frame(minHeight: 28)
                    }
                    .buttonStyle(CabinetTabStyle(selected: selected))
                    .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                    .help("\(section.title)（⌘\(index + 1)）")
                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                }
            }
            .fixedSize()

            Spacer(minLength: 8)

            Button {
                showAgentSettings.toggle()
            } label: {
                HStack(spacing: 7) {
                    Circle()
                        .fill(appState.isAgentRunning ? Color.ksSuccess : Color.ksDanger)
                        .frame(width: 7, height: 7)
                        .accessibilityHidden(true)
                    Text(appState.isAgentRunning ? "Agent 运行中" : "Agent 未启动")
                        .lineLimit(1)
                        .fixedSize()
                }
            }
            .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            .accessibilityHint("打开 SSH Agent 设置")
            .popover(isPresented: $showAgentSettings, arrowEdge: .bottom) {
                agentSettings.environment(\.colorScheme, colorScheme)
            }

            Button {
                Task { await appState.lockVault(reason: "已手动锁定保险库") }
            } label: {
                Label("锁定", systemImage: "lock")
            }
            .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            .keyboardShortcut("l", modifiers: [.command, .shift])
            .help("锁定保险库（⇧⌘L）")
        }
        // Leave room for the traffic-light buttons of the hidden title bar; 40 pt keeps the tabs close to the
        // lights' vertical center so the bar reads as the title bar itself.
        .padding(.leading, 84)
        .padding(.trailing, 14)
        .frame(height: 40)
        .frame(maxWidth: .infinity)
        .background(Color.ksCabinet)
        // The cabinet stays dark in both appearances; adaptive tokens inside resolve to their dark values.
        .environment(\.colorScheme, .dark)
    }

    private var agentSettings: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "SSH Agent 设置", icon: "bolt.horizontal",
                                 detail: "管理 SSH 客户端如何连接 KeySentry。")

            if !appState.isAgentRunning {
                HStack {
                    Label("SSH Agent 未在运行，ssh 无法使用保险库中的密钥。", systemImage: "exclamationmark.circle")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksDanger)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 8)
                    Button("重启 Agent") { Task { await appState.restartAgent() } }
                        .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 4) {
                Toggle("生成托管 SSH 配置", isOn: Binding(
                    get: { appState.hasManagedSSHConfig },
                    set: { enabled in
                        Task {
                            await appState.toggleTakeover(enabled)
                            if appState.confirmWildcardActivation { showAgentSettings = false }
                        }
                    }
                ))
                Text("由你决定是否将托管配置加入 SSH 的 Include。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                if appState.hasManagedSSHConfig {
                    Button("复制 Include") { appState.copyManagedSSHInclude() }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Toggle("将 KeySentry 用作默认 Agent", isOn: Binding(
                    get: { appState.isGlobalAgentEnabled },
                    set: { enabled in
                        if enabled {
                            appState.refreshAgentConflicts()
                            showAgentSettings = false
                            confirmGlobalAgent = true
                        } else {
                            Task { await appState.setGlobalAgent(false) }
                        }
                    }
                ))
                .disabled(!appState.hasManagedSSHConfig)
                Text("为没有指定 Agent 的 SSH 连接提供 KeySentry。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }

            Divider()

            Picker("保险库空闲锁定", selection: Binding(
                get: { appState.idleLockMinutes },
                set: { appState.setIdleLockMinutes($0) }
            )) {
                ForEach(AppState.idleLockChoices, id: \.self) { minutes in
                    Text(minutes == 0 ? "关闭" : "\(minutes) 分钟").tag(minutes)
                }
            }

            touchIDSetting

            Toggle(appState.launchAtLoginStatus == .requiresApproval ? "登录时启动（待系统批准）" : "登录时启动",
                   isOn: Binding(
                       get: { appState.launchAtLoginStatus == .enabled || appState.launchAtLoginStatus == .requiresApproval },
                       set: { appState.setLaunchAtLogin($0) }
                   ))
            Button("SSH Agent 自检…", systemImage: "stethoscope") {
                appState.refreshManagedSSHConfigStatus()
                showAgentSettings = false
                showAgentDiagnostics = true
            }
            .buttonStyle(WorkspaceButtonStyle())
        }
        .toggleStyle(.switch)
        .font(.ksBody)
        .padding(24)
        .frame(width: 384)
        .background(Color.ksSurface)
    }

    @ViewBuilder private var touchIDSetting: some View {
        let availability = BiometricAvailability.current
        VStack(alignment: .leading, spacing: 4) {
            Toggle("使用 Touch ID 解锁", isOn: Binding(
                get: { appState.isTouchIDUnlockEnabled },
                set: { enabled in
                    if enabled {
                        // Enabling needs the master password, which a popover cannot hold reliably.
                        showAgentSettings = false
                        showEnableTouchID = true
                    } else {
                        Task { await appState.disableTouchIDUnlock() }
                    }
                }
            ))
            // Turning it off must stay possible even when the sensor is unavailable.
            .disabled(!appState.isTouchIDUnlockEnabled && availability != .available)
            if case let .unavailable(reason) = availability, !appState.isTouchIDUnlockEnabled {
                Text(reason)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            } else {
                Text("每次启动 KeySentry 后，首次解锁仍需输入主密码。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }
        }
    }

    private var globalAgentWarning: String {
        var message = """
        托管配置已载入时，未指定 Agent 的 SSH 连接将使用 KeySentry。保险库锁定或 KeySentry 停止运行时，依赖保险库密钥的连接可能失败。
        """
        if !appState.agentConflicts.isEmpty {
            message += "\n\n检测到其他 Agent 配置\n"
            message += appState.agentConflicts.map { "• \($0.location) · \($0.detail)" }.joined(separator: "\n")
        }
        if appState.launchAtLoginStatus != .enabled {
            message += "\n\n可在 SSH Agent 设置中开启「登录时启动」。"
        }
        return message
    }
}

/// Section tab in the cabinet bar: the selected section is a solid brass tag, like the tag on a cabinet key.
private struct CabinetTabStyle: ButtonStyle {
    var selected: Bool
    @Environment(\.isFocused) private var isFocused
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 6)
        configuration.label
            .foregroundStyle(selected ? Color.ksOnAction : Color.ksInk)
            .contentShape(shape)
            .background(background(isPressed: configuration.isPressed), in: shape)
            .overlay {
                if isFocused {
                    shape.strokeBorder(selected ? Color.ksOnAction.opacity(0.7) : Color.ksAccent, lineWidth: 2)
                        .padding(selected ? 2 : 0)
                        .allowsHitTesting(false)
                }
            }
            .onHover { hovering = $0 }
    }

    private func background(isPressed: Bool) -> Color {
        if selected { return isPressed ? .ksActionHover : .ksAction }
        return hovering || isPressed ? .ksInset : .clear
    }
}

private struct StatusBannerTimer: Equatable {
    let text: String
    let paused: Bool
}

struct BannerBar: View {
    let text: String
    let isError: Bool
    var revealFile: URL?
    let dismiss: () -> Void

    var body: some View {
        let color = isError ? Color.ksDanger : Color.ksSuccess
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: isError ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                .foregroundStyle(color)
                .accessibilityHidden(true)
            Text(text)
                .foregroundStyle(Color.ksInk)
                .lineSpacing(3)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let revealFile {
                Button("在 Finder 中显示") { NSWorkspace.shared.activateFileViewerSelecting([revealFile]) }
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            }
            Button(action: dismiss) {
                Image(systemName: "xmark")
                    .frame(width: 26, height: 26)
                    .contentShape(Rectangle())
            }
            .buttonStyle(WorkspaceSelectionStyle(selected: false))
            .foregroundStyle(Color.ksMuted)
            .accessibilityLabel("关闭提示")
        }
        .font(.ksBody)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Color.ksSurface, in: RoundedRectangle(cornerRadius: 8))
        .overlay(alignment: .leading) {
            Capsule().fill(color).frame(width: 3).padding(.vertical, 7).allowsHitTesting(false)
        }
    }
}

struct RiskBadge: View {
    let severity: RiskSeverity

    var body: some View {
        WorkspacePill(title: severity.label, color: color)
    }

    private var color: Color {
        switch severity {
        case .critical: .ksDanger
        case .warning: .ksWarning
        case .info: .ksInfo
        case .safe: .ksSuccess
        }
    }
}

/// Latest signing requests grouped visually by source, operation, and result.
struct SigningActivityStrip: View {
    @Bindable var appState: AppState
    @AppStorage("KeySentry.activityStripExpanded") private var expanded = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private static let expandedLimit = 5

    var body: some View {
        let entries = appState.auditEntries
        VStack(spacing: 0) {
            Rectangle().fill(Color.ksLine).frame(height: 1).accessibilityHidden(true)
            HStack(spacing: 12) {
                Text("最近签名")
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksMuted)
                    .fixedSize()
                if let latest = entries.first {
                    if !expanded {
                        SigningActivityRow(entry: latest, compact: true)
                    } else {
                        Text("最近 \(min(entries.count, Self.expandedLimit)) 次")
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksMuted)
                    }
                } else {
                    Text("还没有签名请求。用 ssh 或 git 连接服务器后，这里会显示是哪个程序在用哪把密钥。")
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                if !entries.isEmpty {
                    Button {
                        withAnimation(reduceMotion ? nil : .snappy(duration: 0.25)) { expanded.toggle() }
                    } label: {
                        Label(expanded ? "收起" : "展开", systemImage: expanded ? "chevron.down" : "chevron.up")
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                    Button("全部记录") { appState.selectedSection = .logs }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .frame(height: 42)

            if expanded, !entries.isEmpty {
                VStack(spacing: 0) {
                    ForEach(entries.prefix(Self.expandedLimit)) { entry in
                        SigningActivityRow(entry: entry, compact: false)
                            .padding(.horizontal, WorkspaceMetrics.pageInset)
                            .frame(minHeight: 34)
                    }
                }
                .padding(.bottom, 8)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .background(Color.ksSurface)
    }
}

private struct SigningActivityRow: View {
    let entry: SigningAuditEntry
    var compact: Bool

    var body: some View {
        let detail = entry.parsedDetail
        let allowed = entry.decision.wasAllowed
        HStack(spacing: 12) {
            WorkspaceSigningSource(name: detail.sourceDisplayName)

            HStack(spacing: 8) {
                Label(detail.actionKind.shortTitle, systemImage: detail.actionKind.icon)
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksInk)
                    .fixedSize()

                if let target = detail.primaryTarget {
                    Text(verbatim: target)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(target)
                }
            }
            .layoutPriority(1)

            if detail.isForwarded {
                WorkspacePill(title: "Agent 转发", icon: "exclamationmark.shield", color: .ksDanger)
            }

            Spacer(minLength: 4)

            if !compact {
                Text(verbatim: entry.keyName)
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(1)
            }

            Label(entry.decision.shortLabel, systemImage: allowed ? "checkmark.circle.fill" : "xmark.octagon.fill")
                .font(.ksDetail.weight(.semibold))
                .foregroundStyle(entry.decision.statusColor)
                .fixedSize()
                .frame(width: compact ? nil : 76, alignment: .leading)

            Text(WorkspaceFormat.time(entry.timestamp))
                .font(.ksDetail.monospacedDigit())
                .foregroundStyle(Color.ksMuted)
                .fixedSize()
                .frame(width: compact ? nil : 48, alignment: .trailing)
        }
        .help(detail.processChain.joined(separator: " ← "))
        .accessibilityElement(children: .combine)
    }
}

struct EnableTouchIDSheet: View {
    @Bindable var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @FocusState private var passwordFocused: Bool
    @State private var password = ""
    @State private var errorText: String?
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "开启 Touch ID 解锁", icon: "touchid",
                                 detail: "保险库密钥将由这台 Mac 的安全隔区保护，只有已录入的指纹能取出。")
            WorkspaceFieldGroup(title: "主密码") {
                SecureField("输入主密码以确认", text: $password)
                    .workspaceTextInput()
                    .focused($passwordFocused)
                    .accessibilityLabel("主密码")
            }
            Text("每次启动 KeySentry 后，首次解锁仍需输入主密码。新增或删除指纹、修改主密码后，需要重新开启。")
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .fixedSize(horizontal: false, vertical: true)
            if let errorText {
                WorkspaceErrorLabel(message: errorText)
            }
            WorkspaceSheetFooter {
                Spacer()
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button(action: submit) {
                    HStack(spacing: 6) {
                        if working { ProgressView().controlSize(.small) }
                        Text("开启")
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || working)
            }
        }
        .disabled(working)
        .interactiveDismissDisabled(working)
        .padding(24)
        .frame(width: 430)
        .background(Color.ksSurface)
        .onAppear { passwordFocused = true }
    }

    private func submit() {
        guard !password.isEmpty, !working else { return }
        let input = password
        password = ""
        working = true
        errorText = nil
        Task {
            errorText = await appState.enableTouchIDUnlock(masterPassword: input)
            working = false
            if errorText == nil { dismiss() } else { passwordFocused = true }
        }
    }
}
