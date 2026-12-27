import AppKit
import KeySentryCore
import SwiftUI

struct MainWorkspaceView: View {
    @Bindable var appState: AppState
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        VStack(spacing: 0) {
            navigationBar
            workspace
            // The full log page already shows everything the strip would.
            if appState.selectedSection != .logs {
                SigningActivityStrip(appState: appState)
            }
        }
        // The navigation bar replaces the hidden title bar, so the layout starts at the window's top edge.
        .ignoresSafeArea(edges: .top)
        .onChange(of: appState.pendingBackupFile, initial: true) { _, url in
            if url != nil { appState.openSecurity(.backup) }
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
                .background(Color.ksWarningFill, in: RoundedRectangle(cornerRadius: 8))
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
                BannerBar(text: error) { appState.errorBanner = nil }
                    .padding(.horizontal, WorkspaceMetrics.pageInset)
                    .padding(.top, 12)
            }

            Group {
                switch appState.selectedSection {
                case .keys:
                    switch appState.selectedKeysTab {
                    case .ssh: KeysWorkspaceView(appState: appState)
                    case .age: AgeIdentitiesWorkspaceView(appState: appState)
                    }
                case .hosts: HostsWorkspaceView(appState: appState)
                case .logs: SigningAuditLogView(appState: appState)
                case .security: SecurityCenterView(appState: appState)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(Color.ksCanvas)
        .statusToast(appState)
    }

    /// Full-width bar that doubles as the (hidden) title bar.
    private var navigationBar: some View {
        HStack(spacing: 18) {
            HStack(spacing: 7) {
                WorkspaceIcon(icon: "key.horizontal.fill", size: 22)
                Text("KeySentry")
                    .font(.system(size: 15, weight: .semibold))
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
                        HStack(spacing: 5) {
                            Text(section.title)
                                .font(.ksBody.weight(selected ? .semibold : .regular))
                                .lineLimit(1)
                            if section == .security, appState.securitySummary.needsAttention {
                                Circle()
                                    .fill(appState.scanReport.criticalCount > 0 ? Color.ksDanger : Color.ksWarning)
                                    .frame(width: 6, height: 6)
                                    .accessibilityLabel("有待处理项")
                            }
                        }
                        .padding(.horizontal, 10)
                        .frame(minHeight: 28)
                    }
                    .buttonStyle(NavigationTabStyle(selected: selected))
                    .keyboardShortcut(KeyEquivalent(Character(String(index + 1))), modifiers: .command)
                    .help("\(section.title)（⌘\(index + 1)）")
                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                }
            }
            .fixedSize()

            Spacer(minLength: 8)

            Button {
                openSettings()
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
            .help("打开设置（⌘,）")
            .accessibilityHint("打开设置")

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
        .background(Color.ksSurface)
        .overlay(alignment: .bottom) {
            Rectangle().fill(Color.ksLine).frame(height: 1).allowsHitTesting(false)
        }
    }
}

/// Section tab in the navigation bar.
private struct NavigationTabStyle: ButtonStyle {
    var selected: Bool
    @Environment(\.isFocused) private var isFocused
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 6)
        configuration.label
            .foregroundStyle(selected ? Color.ksAccent : Color.ksInk)
            .contentShape(shape)
            .background(background(isPressed: configuration.isPressed), in: shape)
            .overlay {
                if isFocused {
                    shape.strokeBorder(Color.ksAccent, lineWidth: 2)
                        .allowsHitTesting(false)
                }
            }
            .onHover { hovering = $0 }
    }

    private func background(isPressed: Bool) -> Color {
        if selected { return .ksSelection }
        return hovering || isPressed ? .ksInset : .clear
    }
}

extension View {
    /// Floats success messages over the bottom edge, so showing and hiding them never moves the content.
    func statusToast(_ appState: AppState) -> some View { modifier(StatusToastModifier(appState: appState)) }
}

private struct StatusToastModifier: ViewModifier {
    let appState: AppState
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var id = UUID()

    private struct Timer: Equatable {
        let revision: UInt64
        let paused: Bool
    }

    func body(content: Content) -> some View {
        // Errors stay in the layout until dismissed; a success message waits for them.
        let status = appState.errorBanner == nil ? appState.statusBanner : nil
        content.overlay(alignment: .bottom) {
            ZStack {
                if let status { toast(status).transition(.opacity) }
            }
            .animation(reduceMotion ? nil : .easeOut(duration: 0.2), value: status)
        }
    }

    private func toast(_ status: String) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "checkmark.circle.fill")
                .foregroundStyle(Color.ksSuccess)
                .accessibilityHidden(true)
            Text(status)
                .foregroundStyle(Color.ksInk)
                .lineSpacing(3)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if let file = appState.statusBannerFileURL {
                Button("在 Finder 中显示") { NSWorkspace.shared.activateFileViewerSelecting([file]) }
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            }
            BannerCloseButton { appState.statusBanner = nil }
        }
        .font(.ksBody)
        .padding(.leading, 14)
        .padding(.trailing, 8)
        .padding(.vertical, 7)
        .background(Color.ksSurface, in: RoundedRectangle(cornerRadius: 10))
        .overlay { RoundedRectangle(cornerRadius: 10).strokeBorder(Color.ksLine) }
        .shadow(color: .black.opacity(0.18), radius: 12, y: 4)
        .onHover { hovering in
            if hovering { appState.hoveredStatusToasts.insert(id) } else { appState.hoveredStatusToasts.remove(id) }
        }
        // A toast removed under the pointer gets no exit event; reset so the next one still fades.
        .onDisappear { appState.hoveredStatusToasts.remove(id) }
        // Hovering pauses the timer because the text is selectable; longer messages stay up proportionally longer.
        .task(id: Timer(revision: appState.statusRevision, paused: !appState.hoveredStatusToasts.isEmpty)) {
            let revision = appState.statusRevision
            guard appState.hoveredStatusToasts.isEmpty else { return }
            let seconds = min(15, 4 + Double(status.count) / 10)
            guard await (try? Task.sleep(for: .seconds(seconds))) != nil else { return }
            if appState.statusRevision == revision { appState.statusBanner = nil }
        }
        // Outside the background: caps long messages while short ones stay as narrow as their text.
        .frame(maxWidth: 560)
        .padding(.horizontal, WorkspaceMetrics.pageInset)
        .padding(.bottom, 16)
    }
}

private struct BannerCloseButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "xmark")
                .frame(width: 26, height: 26)
                .contentShape(Rectangle())
        }
        .buttonStyle(WorkspaceSelectionStyle(selected: false))
        .foregroundStyle(Color.ksMuted)
        .accessibilityLabel("关闭提示")
    }
}

/// In-layout message that stays until dismissed.
struct BannerBar: View {
    let text: String
    var isError = true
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
            BannerCloseButton(action: dismiss)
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
        let runs = SigningAuditRun.runs(from: appState.auditEntries, limit: expanded ? Self.expandedLimit : 1)
        VStack(spacing: 0) {
            Rectangle().fill(Color.ksLine).frame(height: 1).accessibilityHidden(true)
            HStack(spacing: 12) {
                Text("最近签名")
                    .font(.ksLabel)
                    .foregroundStyle(Color.ksMuted)
                    .fixedSize()
                if let latest = runs.first {
                    if !expanded {
                        Button { openLog(for: latest) } label: {
                            SigningActivityRow(run: latest, compact: true)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(WorkspaceSelectionStyle(selected: false))
                    } else {
                        Text("最近 \(runs.count) 项")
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
                if !runs.isEmpty {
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

            if expanded, !runs.isEmpty {
                VStack(spacing: 2) {
                    ForEach(runs) { run in
                        Button { openLog(for: run) } label: {
                            SigningActivityRow(run: run, compact: false)
                                .padding(.horizontal, 8)
                                .frame(minHeight: 34)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(WorkspaceSelectionStyle(selected: false))
                        .padding(.horizontal, WorkspaceMetrics.pageInset - 8)
                    }
                }
                .padding(.bottom, 8)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .background(Color.ksSurface)
    }

    private func openLog(for run: SigningAuditRun) {
        appState.focusedSigningLogEntryID = run.latest.id
        appState.selectedSection = .logs
    }
}

private struct SigningActivityRow: View {
    let run: SigningAuditRun
    var compact: Bool

    private var entry: SigningAuditEntry { run.latest }

    var body: some View {
        let detail = entry.parsedDetail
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
                if run.entries.count > 1 {
                    Text("\(run.entries.count) 次").font(.ksDetail.monospacedDigit()).foregroundStyle(Color.ksMuted).fixedSize()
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

            Label(entry.decision.shortLabel, systemImage: entry.decision.statusIcon)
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
