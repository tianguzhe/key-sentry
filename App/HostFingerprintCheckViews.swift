import KeySentryAudit
import SwiftUI

struct HostFingerprintCheckButton: View {
    let endpoint: KnownHostEndpoint?
    let reason: SSHFailureReason
    @State private var showingComparison = false

    var body: some View {
        // A first connection has nothing to reconcile yet; the user only needs to see what the server presents.
        Button(reason == .hostUnknown ? "查看主机指纹…" : "核对主机指纹…", systemImage: "key.horizontal") { showingComparison = true }
            .buttonStyle(WorkspaceButtonStyle())
            .sheet(isPresented: $showingComparison) {
                KnownHostComparisonSheet(endpoint: endpoint)
            }
    }
}

private struct KnownHostComparisonSheet: View {
    /// The comparison keeps the snapshot it was computed from, so a removal acts on exactly the lines shown and
    /// is refused if known_hosts changed in between.
    private struct Check {
        let file: KnownHostsFile
        let comparison: KnownHostKeyComparison
    }

    @Environment(\.dismiss) private var dismiss
    @State private var host: String
    @State private var port: String
    @State private var check: Check?
    @State private var errorMessage: String?
    @State private var removalBackup: URL?
    @State private var isChecking = false
    @State private var isRemoving = false
    @State private var confirmingRemoval = false

    init(endpoint: KnownHostEndpoint?) {
        _host = State(initialValue: endpoint?.host ?? "")
        _port = State(initialValue: endpoint.map { String($0.port) } ?? "22")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            WorkspaceSheetHeader(title: "核对远端指纹", icon: "network",
                                 detail: "直连指定主机和端口，查看远端当前提供的主机密钥。")
            HStack(alignment: .top, spacing: 12) {
                WorkspaceFieldGroup(title: "主机") {
                    TextField("域名或 IP 地址", text: $host).workspaceTextInput()
                        .splitsPastedDestination(host: $host, user: nil, port: $port)
                }
                WorkspaceFieldGroup(title: "端口") {
                    TextField("22", text: $port).workspaceTextInput()
                }
                .frame(width: 90)
            }
            .disabled(isChecking || isRemoving)

            if isChecking {
                ProgressView("正在探测远端主机密钥…")
            } else if let errorMessage {
                WorkspaceErrorLabel(message: errorMessage)
            }
            if let removalBackup {
                Label("已备份并删除旧记录。下次连接时 SSH 会请你确认新的主机密钥。", systemImage: "checkmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksSuccess)
                    .help(removalBackup.path)
            }

            if let comparison = check?.comparison {
                let matches = comparison.remoteKeys.count { $0.status == .matches }
                let conflicts = comparison.remoteKeys.count { $0.status == .different || $0.status == .revoked }
                Text("探测到 \(comparison.remoteKeys.count) 把远端密钥 · \(matches) 把匹配 · \(conflicts) 把冲突")
                    .font(.ksLabel)
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        comparisonGroup("远端提供的密钥 · \(comparison.endpoint.address)", keys: comparison.remoteKeys)
                        Divider()
                        comparisonGroup("本机 known_hosts 中匹配该地址的记录", keys: comparison.localKeys)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(height: 244)
                Text("探测结果未经身份验证。更新信任记录前，请通过服务器管理端或其他可信渠道核对指纹。")
                    .font(.ksDetail).foregroundStyle(Color.ksMuted)
                if comparison.localKeys.isEmpty {
                    firstConnectionHint(comparison)
                }
                if !comparison.staleRecordIDs.isEmpty {
                    Button("删除本机旧记录…", systemImage: "trash", role: .destructive) { confirmingRemoval = true }
                        .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                        .disabled(isChecking || isRemoving)
                } else if conflicts > 0 {
                    Text("冲突来自已撤销密钥或通配符规则，KeySentry 不会自动删除，请在 ~/.ssh/known_hosts 中手动处理。")
                        .font(.ksDetail).foregroundStyle(Color.ksWarning)
                }
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("关闭") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("开始核对") { Task { await runCheck() } }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isChecking || isRemoving)
            }
        }
        .padding(24)
        .frame(width: 570)
        .background(Color.ksSurface)
        .onChange(of: host) { clearResult() }
        .onChange(of: port) { clearResult() }
        .alert("删除本机旧记录？", isPresented: $confirmingRemoval, presenting: check) { check in
            Button("删除", role: .destructive) { Task { await removeStaleRecords(check) } }
            Button("取消", role: .cancel) {}
        } message: { check in
            Text("将从 ~/.ssh/known_hosts 移除 \(check.comparison.endpoint.address) 的 \(check.comparison.staleRecordIDs.count) 条旧主机密钥记录，同一行的其他主机不受影响，删除前会自动备份。请先通过可信渠道确认新指纹。")
        }
    }

    /// With no saved key for this exact host and port, the failure is a first connection, not a changed key, so
    /// there is nothing to remove; trust is established by ssh's own prompt after checking the fingerprint.
    private func firstConnectionHint(_ comparison: KnownHostKeyComparison) -> some View {
        let address = comparison.endpoint.address
        let command = comparison.endpoint.port == 22
            ? "ssh \(comparison.endpoint.host)" : "ssh -p \(comparison.endpoint.port) \(comparison.endpoint.host)"
        return VStack(alignment: .leading, spacing: 6) {
            Label("本机从未信任过 \(address)：这是首次连接，不是主机密钥变更，没有旧记录需要删除。", systemImage: "info.circle")
                .font(.ksDetail.weight(.semibold))
            Text("在终端运行 \(command)，确认 ssh 显示的指纹与上方远端密钥一致后输入 yes。")
                .font(.ksDetail)
                .textSelection(.enabled)
            if !comparison.otherPortAddresses.isEmpty {
                Text("known_hosts 中有 \(comparison.otherPortAddresses.joined(separator: "、")) 的记录，但 SSH 按“主机 + 端口”分别信任，它们对 \(address) 不生效。")
                    .font(.ksDetail)
            }
        }
        .foregroundStyle(Color.ksInfo)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func comparisonGroup(_ title: String, keys: [KnownHostKeyComparison.Key]) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(.ksLabel)
            if keys.isEmpty {
                Text("没有匹配的本机记录").font(.ksDetail).foregroundStyle(Color.ksMuted)
            }
            ForEach(keys) { key in
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(verbatim: key.algorithm).font(.ksLabel)
                        WorkspacePill(title: key.status.rawValue, color: color(for: key.status))
                    }
                    Text(verbatim: key.fingerprint).font(.ksMono).textSelection(.enabled)
                }
            }
        }
    }

    private func color(for status: KnownHostKeyComparison.Status) -> Color {
        switch status {
        case .matches: .ksSuccess
        case .different, .unknown: .ksWarning
        case .revoked: .ksDanger
        case .notObserved, .policy: .ksMuted
        }
    }

    private func clearResult() {
        check = nil
        errorMessage = nil
        removalBackup = nil
    }

    private func runCheck() async {
        guard !isChecking else { return }
        clearResult()
        guard let portNumber = Int(port), let endpoint = KnownHostEndpoint(host: host, port: portNumber) else {
            errorMessage = "请输入有效的主机地址和 1–65535 之间的端口。"
            return
        }
        isChecking = true
        defer { isChecking = false }
        do {
            check = try await Task.detached(priority: .utility) {
                let file = try KnownHostsFile.load()
                return Check(file: file, comparison: try RemoteSSHTools.compareKnownHostKeys(at: endpoint, in: file))
            }.value
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func removeStaleRecords(_ check: Check) async {
        guard !isRemoving, !isChecking else { return }
        isRemoving = true
        let backup: URL
        do {
            backup = try await Task.detached(priority: .utility) {
                try check.file.removeHost(check.comparison.endpoint, fromRecords: check.comparison.staleRecordIDs)
            }.value
        } catch {
            isRemoving = false
            errorMessage = error.localizedDescription
            return
        }
        isRemoving = false
        // Re-scan so the sheet shows the trust state that is now on disk.
        await runCheck()
        removalBackup = backup
    }
}
