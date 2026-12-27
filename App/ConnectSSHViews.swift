import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

/// Opens the reviewed flow that connects ssh to KeySentry, or disconnects it. Every entry point uses this button or
/// presents `ConnectSSHSheet` itself, so `~/.ssh/config` is never written without the preview.
struct ConnectSSHButton: View {
    let appState: AppState
    var title = "接入 SSH…"
    var kind = WorkspaceButtonStyle.Kind.secondary
    var disconnect = false
    /// Pass the connection state here instead of wrapping the button in `if`: finishing the flow flips that state,
    /// and removing the whole view would close the sheet before it shows the backup file and any agent conflicts.
    var isNeeded = true
    @State private var presented = false

    var body: some View {
        // The stack stays in place to hold the sheet while the button itself comes and goes.
        ZStack {
            if isNeeded {
                Button(title) { presented = true }
                    .buttonStyle(WorkspaceButtonStyle(kind: kind))
                    .disabled(!appState.isUnlocked)
            }
        }
        .sheet(isPresented: $presented) {
            ConnectSSHSheet(appState: appState, disconnect: disconnect)
        }
    }
}

struct ConnectSSHSheet: View {
    let appState: AppState
    let disconnect: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var phase = Phase.loading
    @State private var errorText: String?
    @State private var working = false

    private enum Phase {
        case loading
        /// `nil`: the user's config needs no edit.
        case review(SSHIncludeChange?)
        /// Reading or planning failed; only the manual route is offered.
        case manual
        case done(backup: URL?)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: disconnect ? "停用 SSH 接入" : "接入 SSH", icon: "link",
                                 detail: disconnect
                                     ? "停用后，ssh 和 git 不再通过 KeySentry 使用保险库中的密钥。"
                                     : "接入后，ssh 和 git 会使用保险库中的密钥，并在签名前请你确认。")
            switch phase {
            case .loading: ProgressView("正在读取 SSH 配置…").controlSize(.small)
            case let .review(change): review(change)
            case .manual: manual
            case let .done(backup): done(backup)
            }
            if let errorText { WorkspaceErrorLabel(message: errorText).textSelection(.enabled) }
            footer
        }
        .disabled(working)
        .interactiveDismissDisabled(working)
        .padding(24)
        .frame(width: 520)
        .background(Color.ksSurface)
        .task { await load() }
        // Locking clears the data this sheet would write.
        .onChange(of: appState.isUnlocked) { _, unlocked in if !unlocked { dismiss() } }
    }

    @ViewBuilder private func review(_ change: SSHIncludeChange?) -> some View {
        step(disconnect ? "删除托管配置 ~/.ssh/config.d/keysentry.conf" : "生成托管配置 ~/.ssh/config.d/keysentry.conf",
             detail: disconnect ? "保险库中的密钥和主机不受影响。" : "只含公钥路径和主机设置，不含私钥。")
        if let change {
            step(disconnect ? "从 \(display(change.fileURL)) 移除 KeySentry 添加的行"
                : change.createsFile ? "新建 \(display(change.fileURL))" : "在 \(display(change.fileURL)) 开头添加一行",
                detail: change.createsFile ? "文件目前不存在。" : "写入前会在 ~/.ssh 中保存一份备份，其余内容保持不变。")
            preview(change)
        } else if disconnect {
            Text("SSH 配置中没有 KeySentry 自动添加的行。若你手动添加过 Include，可以自行删除；留着也不影响连接。")
                .font(.ksDetail).foregroundStyle(Color.ksMuted).fixedSize(horizontal: false, vertical: true)
        } else {
            step("无需修改 ~/.ssh/config", detail: "其中已有载入此配置的 Include，生成后立即生效。")
        }
    }

    private func step(_ title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 9) {
            Image(systemName: disconnect ? "minus.circle" : "plus.circle").foregroundStyle(Color.ksAccent).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.ksLabel).foregroundStyle(Color.ksInk)
                Text(detail).font(.ksDetail).foregroundStyle(Color.ksMuted)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    /// Diff-style preview: the changed lines, then the start of the existing file for orientation.
    private func preview(_ change: SSHIncludeChange) -> some View {
        let changed = change.changedText.split(separator: "\n").map(String.init)
        let tint = change.kind == .install ? Color.ksSuccess : Color.ksDanger
        return VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(changed.enumerated()), id: \.offset) { _, line in
                previewLine(change.kind == .install ? "+" : "−", line, color: tint).background(tint.opacity(0.10))
            }
            if change.kind == .install {
                ForEach(Array(change.currentHead.enumerated()), id: \.offset) { _, line in
                    previewLine(" ", line, color: .ksMuted)
                }
                if !change.createsFile { previewLine(" ", "…", color: .ksMuted) }
            }
        }
        .padding(.vertical, 6)
        .background(Color.ksInset)
        .clipShape(RoundedRectangle(cornerRadius: 8))
        .textSelection(.enabled)
    }

    private func previewLine(_ mark: String, _ line: String, color: Color) -> some View {
        HStack(spacing: 8) {
            Text(mark).frame(width: 10)
            Text(verbatim: line).lineLimit(1).truncationMode(.middle).help(line)
        }
        .font(.system(size: 12, design: .monospaced))
        .foregroundStyle(color)
        .padding(.horizontal, 10)
        .padding(.vertical, 2)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var manual: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(disconnect ? "可以只删除托管配置，再手动删掉 SSH 配置中的这一行：" : "请把这一行粘贴到 ~/.ssh/config 的第一行，任何 Host 段之前：")
                .fixedSize(horizontal: false, vertical: true)
            CopyableKeyField(title: "Include", value: SSHConfigManager.managedIncludeDirective(), font: .ksMono)
        }
    }

    private func done(_ backup: URL?) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            let connected = disconnect ? !appState.hasManagedSSHConfig : appState.isTakeoverEnabled
            Label(disconnect ? "已停用 SSH 接入" : connected ? "已接入，新的 ssh 和 git 连接会使用 KeySentry" : "托管配置已生成，但 SSH 尚未载入",
                  systemImage: connected ? "checkmark.circle" : "exclamationmark.circle")
                .font(.ksLabel)
                .foregroundStyle(connected ? Color.ksSuccess : Color.ksWarning)
            if !disconnect, !appState.agentConflicts.isEmpty {
                Text("检测到 \(appState.agentConflicts.count) 处其他 Agent 配置，部分主机可能仍使用它们。可在「设置 › 自检」中查看。")
                    .font(.ksDetail).foregroundStyle(Color.ksWarning).fixedSize(horizontal: false, vertical: true)
            }
            if let backup {
                HStack {
                    Text(verbatim: "原配置已备份为 \(backup.lastPathComponent)")
                        .font(.ksDetail).foregroundStyle(Color.ksMuted).lineLimit(1).truncationMode(.middle)
                    Button("在 Finder 中显示") { NSWorkspace.shared.activateFileViewerSelecting([backup]) }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }
        }
    }

    private var footer: some View {
        WorkspaceSheetFooter {
            Spacer()
            if case .done = phase {
                Button("完成") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
            } else {
                Button("取消") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button(action: apply) {
                    HStack(spacing: 6) {
                        if working { ProgressView().controlSize(.small) }
                        Text(confirmTitle)
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: disconnect ? .destructive : .primary))
                .keyboardShortcut(disconnect ? nil : .defaultAction)
                .disabled(isLoading)
            }
        }
    }

    private var isLoading: Bool { if case .loading = phase { true } else { false } }

    private var confirmTitle: String {
        if case .manual = phase { return disconnect ? "仅删除托管配置" : "仅生成托管配置" }
        if case .review(.some) = phase { return disconnect ? "移除并停用" : "备份并写入" }
        return disconnect ? "停用" : "生成配置"
    }

    private func load() async {
        do {
            phase = try await .review(appState.planSSHInclude(removing: disconnect))
        } catch {
            errorText = error.localizedDescription
            phase = .manual
        }
    }

    private func apply() {
        let change: SSHIncludeChange? = if case let .review(change) = phase { change } else { nil }
        working = true
        errorText = nil
        Task {
            do {
                let backup = try await disconnect ? appState.disconnectSSH(change) : appState.connectSSH(change)
                phase = .done(backup: backup)
            } catch {
                errorText = error.localizedDescription
                // The plan is spent or stale; show the file as it is now.
                if change != nil { phase = await (try? .review(appState.planSSHInclude(removing: disconnect))) ?? .manual }
            }
            working = false
        }
    }

    private func display(_ url: URL) -> String {
        let home = KeySentryPaths.homeDirectory.path
        return url.path.hasPrefix(home + "/") ? "~" + url.path.dropFirst(home.count) : url.path
    }
}
