import KeySentryCore
import SwiftUI

struct MainWorkspaceView: View {
    @Bindable var appState: AppState
    @State private var confirmGlobalAgent = false

    var body: some View {
        NavigationSplitView {
            List(SidebarSection.allCases, selection: $appState.selectedSection) { section in
                HStack {
                    Label(section.title, systemImage: section.icon)
                    Spacer()
                    badgeView(for: section)
                }
                .tag(section)
            }
            .listStyle(.sidebar)
            .navigationSplitViewColumnWidth(min: 195, ideal: 215, max: 250)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 8) {
                    Divider()
                    HStack(spacing: 6) {
                        Circle()
                            .fill(appState.isAgentRunning ? Color.ksAccent : Color.red)
                            .frame(width: 8, height: 8)
                        Text(appState.isAgentRunning ? "Agent 监听中" : "Agent 未启动")
                            .font(.caption)
                        Spacer()
                        Button {
                            Task { await appState.lockVault(reason: "已手动锁定保险库") }
                        } label: {
                            Image(systemName: "lock.fill")
                        }
                        .buttonStyle(.borderless)
                        .help("立即锁定保险库并清空内存密钥")
                    }

                    Toggle(isOn: Binding(
                        get: { appState.isTakeoverEnabled },
                        set: { appState.toggleTakeover($0) }
                    )) {
                        Text("SSH 自动接管")
                            .font(.caption)
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)

                    Toggle(isOn: Binding(
                        get: { appState.isGlobalAgentEnabled },
                        set: { enable in
                            if enable {
                                appState.refreshAgentConflicts()
                                confirmGlobalAgent = true
                            } else {
                                appState.setGlobalAgent(false)
                            }
                        }
                    )) {
                        Text("全局接管所有 ssh（Host *）")
                            .font(.caption)
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .disabled(!appState.isTakeoverEnabled)
                    .help("开启后，未在 KeySentry 登记的主机也只向 KeySentry 获取密钥")

                    Toggle(isOn: Binding(
                        get: { appState.launchAtLoginStatus == .enabled || appState.launchAtLoginStatus == .requiresApproval },
                        set: { appState.setLaunchAtLogin($0) }
                    )) {
                        Text(appState.launchAtLoginStatus == .requiresApproval ? "登录时启动（待系统批准）" : "登录时启动")
                            .font(.caption)
                    }
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 10)
            }
        } detail: {
            VStack(spacing: 0) {
                if let err = appState.errorBanner {
                    BannerBar(text: err, isError: true) { appState.errorBanner = nil }
                } else if let ok = appState.statusBanner {
                    BannerBar(text: ok, isError: false) { appState.statusBanner = nil }
                }

                Group {
                    switch appState.selectedSection {
                    case .keys:
                        KeysWorkspaceView(appState: appState)
                    case .hosts:
                        HostsWorkspaceView(appState: appState)
                    case .migration:
                        MigrationWizardView(appState: appState)
                    case .audit:
                        RiskAuditView(appState: appState)
                    case .logs:
                        SigningAuditLogView(appState: appState)
                    case .backup:
                        BackupAndExportView(appState: appState)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .alert("启用全局接管？", isPresented: $confirmGlobalAgent) {
            Button("启用", role: .destructive) { appState.setGlobalAgent(true) }
            Button("取消", role: .cancel) {}
        } message: {
            Text(globalAgentWarning)
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button {
                    appState.refreshScan()
                    appState.statusBanner = "已完成本地与保险库风险扫描（评分 \(appState.scanReport.score)/100）"
                } label: {
                    Label("重新扫描", systemImage: "arrow.clockwise")
                }

                Button {
                    Task { await appState.lockVault(reason: "已手动锁定保险库") }
                } label: {
                    Label("锁定", systemImage: "lock.shield")
                }
            }
        }
    }

    private var globalAgentWarning: String {
        var text = """
        启用后，本机所有 ssh 连接（git、VS Code Remote、scp、rsync 等）都只向 KeySentry 获取密钥：
        • KeySentry 未运行或保险库已锁定时，依赖密钥的 ssh 登录会失败
        • 会覆盖其他 SSH Agent 与 SSH_AUTH_SOCK 环境变量
        """
        if appState.agentConflicts.isEmpty {
            text += "\n\n未检测到会被覆盖的其他 Agent 配置。"
        } else {
            text += "\n\n检测到以下配置将被覆盖：\n"
            text += appState.agentConflicts.map { "• \($0.location)：\($0.detail)" }.joined(separator: "\n")
        }
        if appState.launchAtLoginStatus != .enabled {
            text += "\n\n建议同时开启「登录时启动」，避免 KeySentry 未运行时 ssh 失效。"
        }
        return text
    }

    @ViewBuilder
    private func badgeView(for section: SidebarSection) -> some View {
        switch section {
        case .keys:
            Text("\(appState.payload.keys.count)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        case .hosts:
            Text("\(appState.payload.hosts.count)")
                .font(.caption2)
                .foregroundStyle(.secondary)
        case .migration:
            let count = appState.scanReport.localPrivateKeys.count
            if count > 0 {
                Text("\(count)")
                    .font(.caption2.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Color.orange.opacity(0.2))
                    .foregroundStyle(.orange)
                    .clipShape(Capsule())
            } else {
                Image(systemName: "checkmark.circle.fill")
                    .font(.caption2)
                    .foregroundStyle(Color.ksAccent)
            }
        case .audit:
            let crit = appState.scanReport.criticalCount
            if crit > 0 {
                Text("\(crit)")
                    .font(.caption2.bold())
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Color.red.opacity(0.2))
                    .foregroundStyle(.red)
                    .clipShape(Capsule())
            }
        default:
            EmptyView()
        }
    }
}

struct BannerBar: View {
    let text: String
    let isError: Bool
    let dismiss: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? .red : Color.ksAccent)
            Text(text)
                .font(.caption)
                .lineLimit(2)
            Spacer()
            Button(action: dismiss) {
                Image(systemName: "xmark")
                    .font(.caption2)
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(isError ? Color.red.opacity(0.1) : Color.ksAccent.opacity(0.1))
    }
}

struct RiskBadge: View {
    let severity: RiskSeverity

    var body: some View {
        Text(severity.label)
            .font(.caption2.bold())
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(color.opacity(0.16))
            .foregroundStyle(color)
            .clipShape(Capsule())
    }

    private var color: Color {
        switch severity {
        case .critical: return .red
        case .warning: return .orange
        case .info: return .blue
        case .safe: return .ksAccent
        }
    }
}
