import KeySentryCore
import SwiftUI

struct MainWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var confirmGlobalAgent = false
    @State private var showAgentSettings = false

    var body: some View {
        HStack(spacing: 0) {
            sidebar
            Rectangle().fill(Color.ksLine).frame(width: 1)
            workspace
        }
        .alert("启用全局接管？", isPresented: $confirmGlobalAgent) {
            Button("取消", role: .cancel) {}
            Button("启用全局接管", role: .destructive) { appState.setGlobalAgent(true) }
        } message: {
            Text(globalAgentWarning)
        }
    }

    private var workspace: some View {
        VStack(spacing: 0) {
            if let error = appState.errorBanner {
                BannerBar(text: error, isError: true) { appState.errorBanner = nil }
                    .padding(.horizontal, WorkspaceMetrics.pageInset)
                    .padding(.top, 12)
            } else if let status = appState.statusBanner {
                BannerBar(text: status, isError: false) { appState.statusBanner = nil }
                    .padding(.horizontal, WorkspaceMetrics.pageInset)
                    .padding(.top, 12)
            }

            Group {
                switch appState.selectedSection {
                case .keys: KeysWorkspaceView(appState: appState)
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

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 17) {
            HStack(spacing: 8) {
                WorkspaceIcon(icon: "lock.shield.fill", size: 29)
                Text("KeySentry")
                    .font(.ksHeading)
                    .foregroundStyle(Color.ksInk)
                    .accessibilityAddTraits(.isHeader)
            }
            .padding(.horizontal, 7)

            VStack(spacing: 3) {
                ForEach(SidebarSection.allCases) { section in
                    let selected = appState.selectedSection == section
                    Button {
                        appState.selectedSection = section
                    } label: {
                        HStack(spacing: 9) {
                            Image(systemName: section.icon)
                                .frame(width: 18)
                                .accessibilityHidden(true)
                            Text(section.title)
                                .lineLimit(1)
                        }
                        .font(.ksBody.weight(selected ? .semibold : .regular))
                        .foregroundStyle(selected ? Color.ksAccent : Color.ksInk)
                        .padding(.horizontal, 10)
                        .frame(maxWidth: .infinity, minHeight: 34, alignment: .leading)
                    }
                    .buttonStyle(WorkspaceSelectionStyle(selected: selected))
                    .accessibilityAddTraits(selected ? [.isSelected] : [])
                }
            }

            Spacer()

            VStack(alignment: .leading, spacing: 5) {
                Divider().padding(.bottom, 4)

                Button {
                    showAgentSettings.toggle()
                } label: {
                    HStack(spacing: 8) {
                        Circle()
                            .fill(appState.isAgentRunning ? Color.ksSuccess : Color.ksDanger)
                            .frame(width: 7, height: 7)
                            .accessibilityHidden(true)
                        Text(appState.isAgentRunning ? "Agent 运行中" : "Agent 未启动")
                            .lineLimit(1)
                            .fixedSize()
                        Spacer(minLength: 0)
                        Image(systemName: "gearshape")
                            .foregroundStyle(Color.ksMuted)
                            .accessibilityHidden(true)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                .accessibilityHint("打开 SSH Agent 设置")
                .popover(isPresented: $showAgentSettings, arrowEdge: .trailing) { agentSettings }

                Button {
                    Task { await appState.lockVault(reason: "已手动锁定保险库") }
                } label: {
                    Label("锁定保险库", systemImage: "lock")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                .keyboardShortcut("l", modifiers: [.command, .shift])
            }
        }
        .padding(.horizontal, 12)
        .padding(.top, 19)
        .padding(.bottom, 12)
        .frame(width: 176)
        .frame(maxHeight: .infinity, alignment: .topLeading)
        .background(Color.ksNavigation)
    }

    private var agentSettings: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "SSH Agent 设置", icon: "bolt.horizontal",
                                 detail: "管理 SSH 客户端如何连接 KeySentry。")

            Divider()

            VStack(alignment: .leading, spacing: 4) {
                Toggle("SSH 自动接管", isOn: Binding(
                    get: { appState.isTakeoverEnabled },
                    set: { appState.toggleTakeover($0) }
                ))
                Text("为已登记的主机配置 KeySentry Agent。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }

            VStack(alignment: .leading, spacing: 4) {
                Toggle("全局接管 SSH（Host *）", isOn: Binding(
                    get: { appState.isGlobalAgentEnabled },
                    set: { enabled in
                        if enabled {
                            appState.refreshAgentConflicts()
                            showAgentSettings = false
                            confirmGlobalAgent = true
                        } else {
                            appState.setGlobalAgent(false)
                        }
                    }
                ))
                .disabled(!appState.isTakeoverEnabled)
                Text("未登记的主机也使用 KeySentry Agent。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
            }

            Divider()

            Toggle(appState.launchAtLoginStatus == .requiresApproval ? "登录时启动（待系统批准）" : "登录时启动",
                   isOn: Binding(
                       get: { appState.launchAtLoginStatus == .enabled || appState.launchAtLoginStatus == .requiresApproval },
                       set: { appState.setLaunchAtLogin($0) }
                   ))
        }
        .toggleStyle(.switch)
        .font(.ksBody)
        .padding(24)
        .frame(width: 384)
        .background(Color.ksSurface)
    }

    private var globalAgentWarning: String {
        var message = """
        启用后，git、VS Code Remote、scp 等本机 SSH 客户端会使用 KeySentry Agent。保险库已锁定或 KeySentry 未运行时，依赖密钥的连接可能失败。
        """
        if appState.agentConflicts.isEmpty {
            message += "\n\n未检测到会被覆盖的其他 Agent 配置。"
        } else {
            message += "\n\n以下配置将被覆盖\n"
            message += appState.agentConflicts.map { "• \($0.location) · \($0.detail)" }.joined(separator: "\n")
        }
        if appState.launchAtLoginStatus != .enabled {
            message += "\n\n可在 SSH Agent 设置中开启「登录时启动」。"
        }
        return message
    }
}

struct BannerBar: View {
    let text: String
    let isError: Bool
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
        case .critical: return .ksDanger
        case .warning: return .ksWarning
        case .info: return .ksInfo
        case .safe: return .ksSuccess
        }
    }
}
