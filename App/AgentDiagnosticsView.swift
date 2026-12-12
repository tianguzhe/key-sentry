import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

struct AgentDiagnosticsView: View {
    let appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var hostID: UUID?
    @State private var status: LocalStatus?
    @State private var refreshCount = 0
    @State private var confirmTakeover = false

    private struct LocalStatus: Sendable {
        let socket: String
        let socketOK: Bool
        let configuration: SSHAgentConfiguration?
        let configurationError: String?
        let conflicts: [AgentConflict]
        let misplacedIncludes: [AgentConflict]
    }

    private struct Probe: Equatable {
        let alias: String
        let refreshCount: Int
    }

    private var selectedHost: ManagedHost? {
        appState.payload.hosts.first { $0.id == hostID }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "SSH Agent 自检", icon: "stethoscope",
                                 detail: "检查本机连接路径，并按需验证选定主机。")
            Picker("主机", selection: $hostID) {
                Text("仅检查本机").tag(UUID?.none)
                ForEach(appState.payload.hosts) { host in
                    Text(verbatim: host.alias).tag(Optional(host.id))
                }
            }

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    row("保险库", detail: appState.isUnlocked ? "已解锁" : "已锁定", passed: appState.isUnlocked)
                    if let status {
                        row("Agent socket", detail: status.socket, passed: status.socketOK)
                        configurationRows(status)
                        if status.conflicts.isEmpty {
                            row("其他 Agent", detail: "未发现其他 Agent 配置", passed: true)
                        } else {
                            ForEach(status.conflicts) { conflict in
                                row("其他 Agent · \(conflict.location)", detail: conflict.detail, passed: nil)
                                if let source = conflict.sourceURL {
                                    Button("在 Finder 中显示配置文件") { NSWorkspace.shared.activateFileViewerSelecting([source]) }
                                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                                        .accessibilityHint(conflict.location)
                                }
                            }
                        }
                    } else {
                        ProgressView("正在检查本机…").controlSize(.small)
                    }
                    if let host = selectedHost {
                        authenticationRow(host)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 260)

            WorkspaceSheetFooter {
                Button("重新检查") {
                    appState.refreshManagedSSHConfigStatus()
                    refreshCount += 1
                }
                    .buttonStyle(WorkspaceButtonStyle())
                // Offered only when the socket is unreachable: restarting cuts every live ssh/git connection.
                if !appState.isAgentRunning || status?.socketOK == false {
                    Button("重启 Agent") {
                        Task {
                            await appState.restartAgent()
                            refreshCount += 1
                        }
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                }
                Spacer()
                Button("完成") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 530)
        .background(Color.ksSurface)
        .task(id: Probe(alias: selectedHost?.alias ?? "", refreshCount: refreshCount)) {
            let alias = selectedHost?.alias ?? ""
            status = nil
            let result = await withCheckedContinuation { continuation in
                DispatchQueue.global(qos: .utility).async {
                    continuation.resume(returning: Self.runLocalProbe(alias: alias))
                }
            }
            if !Task.isCancelled { status = result }
        }
        .confirmationDialog("生成托管 SSH 配置？", isPresented: $confirmTakeover, titleVisibility: .visible) {
            Button("生成配置") {
                Task {
                    await appState.toggleTakeover(true, allowWildcardActivation: true)
                    refreshCount += 1
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("现有通配 Include 若匹配 keysentry.conf，生成后 SSH 会立即载入。否则请复制 Include，粘贴到 ~/.ssh/config 的第一行。")
        }
    }

    @ViewBuilder
    private func configurationRows(_ status: LocalStatus) -> some View {
        if let config = status.configuration {
            switch config.managedFile {
            case .owned: row("托管配置文件", detail: "已生成 keysentry.conf", passed: true)
            case .missing: row("托管配置文件", detail: "尚未生成 keysentry.conf", passed: false)
            case .foreign: row("托管配置文件", detail: "同名文件或路径已被其他配置占用", passed: false)
            }
            row("SSH 配置 Include", detail: config.includesManagedConfig ? "已载入 KeySentry 托管配置" : "未载入 KeySentry 托管配置",
                passed: config.includesManagedConfig)
            if config.managedFile != .foreign && (!config.managedConfigExists || appState.configSyncError != nil) {
                if let error = appState.configSyncError { row("同步结果", detail: error, passed: false) }
                let wasEnabled = appState.hasManagedSSHConfig || config.managedConfigExists
                Button(wasEnabled ? "重试同步" : "生成托管配置…") {
                    if appState.hasManagedSSHConfig { syncConfiguration() } else { confirmTakeover = true }
                }
                .buttonStyle(WorkspaceButtonStyle())
                .disabled(!appState.isUnlocked)
            }
            if config.managedConfigExists && !config.includesManagedConfig {
                // Already added but in the wrong place: copying it again would not help, so point at the line.
                ForEach(status.misplacedIncludes) { include in
                    row("Include 位置 · \(include.location)", detail: include.detail, passed: false)
                    if let source = include.sourceURL {
                        Button("在 Finder 中显示配置文件") { NSWorkspace.shared.activateFileViewerSelecting([source]) }
                            .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                            .accessibilityHint(include.location)
                    }
                }
                Button("复制 Include") { appState.copyManagedSSHInclude() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .help("粘贴到 ~/.ssh/config 的第一行，任何 Host 段之前。")
            }
            if selectedHost != nil {
                switch config.selection {
                case .keySentry: row("配置选择的 Agent", detail: "KeySentry", passed: true)
                case .environment: row("配置选择的 Agent", detail: "由 SSH_AUTH_SOCK 决定。此处的登录测试以 KeySentry 为默认 Agent。", passed: nil)
                case .disabled: row("配置选择的 Agent", detail: "此主机的 IdentityAgent 已关闭", passed: false)
                case .other(let path): row("配置选择的 Agent", detail: path, passed: false)
                case .dynamic: row("配置选择的 Agent", detail: "含运行时配置，请以下方实际登录结果为准", passed: nil)
                }
                if !config.identityFiles.isEmpty {
                    row("静态配置的身份文件", detail: config.identityFiles.joined(separator: "\n"), passed: nil)
                }
            }
        } else if let error = status.configurationError {
            row("SSH 配置", detail: error, passed: false)
        }
    }

    private func syncConfiguration() {
        appState.noteVaultActivity()
        Task {
            await appState.retryConfigSync()
            refreshCount += 1
        }
    }

    private func authenticationRow(_ host: ManagedHost) -> some View {
        let check = appState.hostChecks[host.id]?[.publicKeyDiagnostic]
        return VStack(alignment: .leading, spacing: 7) {
            row("远端公钥认证", detail: check.map { appState.hostCheckLabel($0, kind: .publicKeyDiagnostic) } ?? "尚未执行",
                passed: check.flatMap { $0.running ? nil : !$0.failed })
            if let check, let reason = check.failureReason, reason.involvesHostIdentity {
                HostFingerprintCheckButton(endpoint: check.hostKeyEndpoint, reason: reason)
            }
            Button("测试实际登录") {
                appState.performWorkspaceTask { await appState.testConfiguredLogin(host, diagnosePublicKey: true) }
            }
            .buttonStyle(WorkspaceButtonStyle())
            .disabled(!appState.isUnlocked || check?.running == true)
        }
    }

    private func row(_ title: String, detail: String, passed: Bool?) -> some View {
        HStack(alignment: .top, spacing: 9) {
            let icon = passed.map { $0 ? "checkmark.circle" : "exclamationmark.circle" } ?? "info.circle"
            Image(systemName: icon)
                .foregroundStyle(passed.map { $0 ? Color.ksSuccess : .ksWarning } ?? .ksMuted)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.ksLabel)
                Text(verbatim: detail).font(.ksDetail).foregroundStyle(Color.ksMuted).textSelection(.enabled)
            }
        }
    }

    private nonisolated static func runLocalProbe(alias: String) -> LocalStatus {
        let conflicts = SSHConfigManager.detectAgentConflicts()
        let configuration = Result { try SSHConfigManager.agentConfiguration(for: alias) }
        var environment = ProcessInfo.processInfo.environment
        environment["LC_ALL"] = "C"
        environment["SSH_AUTH_SOCK"] = KeySentryPaths.agentSocketURL.path
        let socket: (String, Bool)
        do {
            let result = try ProcessRunner.run("/usr/bin/ssh-add", arguments: ["-l"], environment: environment, timeout: 3)
            if result.exitCode == 0 {
                socket = ("可连接 · \(result.stdout.split(whereSeparator: \.isNewline).count) 个可用身份", true)
            } else if result.exitCode == 1, result.stdout.contains("The agent has no identities.") {
                socket = ("可连接 · 当前没有可用身份", true)
            } else {
                let error = result.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
                socket = (error.isEmpty ? "Agent 未返回可用响应" : error, false)
            }
        } catch {
            socket = (error.localizedDescription, false)
        }
        switch configuration {
        case .success(let config):
            return LocalStatus(socket: socket.0, socketOK: socket.1, configuration: config, configurationError: nil, conflicts: conflicts,
                               misplacedIncludes: SSHConfigManager.misplacedManagedIncludes())
        case .failure(let error):
            return LocalStatus(socket: socket.0, socketOK: socket.1, configuration: nil, configurationError: error.localizedDescription, conflicts: conflicts,
                               misplacedIncludes: [])
        }
    }
}
