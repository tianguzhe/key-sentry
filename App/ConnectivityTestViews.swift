import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Git Hosting & Arbitrary SSH Connectivity Test Sheet

struct ConnectivityTestSheet: View {
    @Bindable var appState: AppState
    let initialKeyID: UUID?
    @Environment(\.dismiss) private var dismiss

    @State private var chosenHost: KnownHostTarget?
    @State private var selectedAlias: String?
    @State private var selectedKeyID: UUID? = nil // nil = 自动匹配保险库密钥
    @State private var showKnownHosts = false
    @State private var user = NSUserName()
    @State private var host = ""
    @State private var port: String = "22"
    @State private var localError: String?
    @State private var savedTakeover = false
    @State private var pendingConfigSync = false
    @State private var isTesting: Bool = false
    @State private var lastResult: SSHConnectivityResult?
    @State private var deployKey: ManagedSSHKey?

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            WorkspaceSheetHeader(title: "测试 SSH 连接", icon: "network")

            HStack(alignment: .top, spacing: 12) {
                WorkspaceFieldGroup(title: "主机") {
                    TextField("域名或 IP 地址", text: $host)
                        .workspaceTextInput()
                        .accessibilityLabel("主机")
                        .splitsPastedDestination(host: $host, user: $user, port: $port)
                }

                Button("已记录主机…", systemImage: "clock") { showKnownHosts = true }
                    .buttonStyle(WorkspaceButtonStyle())
                    .padding(.top, 24)
            }
            .disabled(isTesting)

            HStack(spacing: 12) {
                WorkspaceFieldGroup(title: "用户名") {
                    TextField("例如 git", text: $user).workspaceTextInput()
                        .accessibilityLabel("用户名")
                }
                WorkspaceFieldGroup(title: "端口") {
                    TextField("22", text: $port).workspaceTextInput()
                        .accessibilityLabel("端口")
                }
                .frame(width: 86)
            }
            .disabled(isTesting)

            WorkspaceFieldGroup(title: "签名密钥") {
                Picker("签名密钥", selection: $selectedKeyID) {
                    Text("自动匹配").tag(UUID?.none)
                    Divider()
                    ForEach(appState.payload.keys) { key in
                        Text("\(key.name) · \(key.algorithm.displayName)").tag(UUID?.some(key.id))
                    }
                }
                .labelsHidden()
                .controlSize(.large)
                .disabled(isTesting)
            }

            if let localError {
                WorkspaceErrorLabel(message: localError)
            }

            if let result = lastResult {
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Image(systemName: result.succeeded ? "checkmark.circle.fill" : "xmark.octagon.fill")
                            .foregroundStyle(result.succeeded ? Color.ksSuccess : .ksDanger)
                        Text(result.summary)
                            .font(.ksLabel)
                            .foregroundStyle(result.succeeded ? Color.ksSuccess : .ksDanger)
                    }
                    if let reason = result.failureReason, reason.involvesHostIdentity, let target = connectionTarget {
                        HostFingerprintCheckButton(endpoint: KnownHostEndpoint(host: target.hostName, port: target.port), reason: reason)
                    } else if result.failureReason == .publicKeyRejected,
                              let key = appState.payload.keys.first(where: { $0.id == selectedKeyID })
                    {
                        Button("部署「\(key.name)」到此主机…", systemImage: "square.and.arrow.up") { deployKey = key }
                            .buttonStyle(WorkspaceButtonStyle())
                    }
                    if !result.rawOutput.isEmpty {
                        ScrollView {
                            Text(result.rawOutput)
                                .font(.ksMono)
                                .textSelection(.enabled)
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(height: 104)
                        .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 6))
                    }
                }
                .padding(10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background((result.succeeded ? Color.ksSuccess : Color.ksDanger).opacity(0.08))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }

            if let target = connectionTarget, lastResult?.succeeded == true,
               appState.payload.matchingHosts(for: target).count > 1, chosenHost?.alias == nil
            {
                Picker("关联别名", selection: $selectedAlias) {
                    Text("请选择…").tag(String?.none)
                    ForEach(appState.payload.matchingHosts(for: target)) { host in
                        Text(host.alias).tag(Optional(host.alias))
                    }
                }
                .onChange(of: selectedAlias) { savedTakeover = false; pendingConfigSync = false; localError = nil }
            }

            WorkspaceSheetFooter {
                if let result = lastResult, result.succeeded,
                   let keyID = result.matchedKeyID, let target = connectionTarget
                {
                    let alias = chosenHost?.alias ?? selectedAlias
                    let resolved = try? appState.payload.takeoverHost(for: target, selectedAlias: alias)
                    Button(pendingConfigSync ? "重试同步" : (savedTakeover ? "已保存并接入" : "为「\(resolved?.alias ?? alias ?? target.alias)」启用 SSH 接入")) {
                        if pendingConfigSync {
                            appState.performWorkspaceTask {
                                savedTakeover = await appState.retryConfigSync()
                                pendingConfigSync = !savedTakeover
                                localError = appState.configSyncError
                            }
                        } else { enableTakeover(for: target, keyID: keyID) }
                    }
                    .buttonStyle(WorkspaceButtonStyle())
                    .disabled(savedTakeover || appState.isBusy || (alias == nil && appState.payload.matchingHosts(for: target).count > 1))
                }

                Spacer()

                Button("关闭") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)

                Button {
                    runTest()
                } label: {
                    if isTesting {
                        ProgressView().controlSize(.small)
                        Text("正在测试…")
                    } else {
                        Text("测试连接")
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .disabled(appState.payload.keys.isEmpty || connectionTarget == nil || isTesting)
            }
        }
        .padding(24)
        .frame(width: 536)
        .background(Color.ksSurface)
        .onAppear { selectedKeyID = initialKeyID }
        .onChange(of: host) { endpointChanged() }
        .onChange(of: user) { endpointChanged() }
        .onChange(of: port) { endpointChanged() }
        .onChange(of: selectedKeyID) { invalidateResult() }
        .sheet(isPresented: $showKnownHosts) {
            KnownHostPicker(onChoose: applyKnownTarget)
        }
        .sheet(item: $deployKey) { key in
            DeployKeySheet(appState: appState, key: key, rejectedBy: connectionTarget)
        }
    }

    private var connectionTarget: ManagedHost? {
        let address = host.trimmingCharacters(in: .whitespaces)
        let username = user.trimmingCharacters(in: .whitespaces)
        guard let portNumber = Int(port.trimmingCharacters(in: .whitespaces)) else { return nil }
        let target = ManagedHost(alias: address, hostName: address, user: username, port: portNumber)
        guard (try? target.validate()) != nil else { return nil }
        return target
    }

    private func applyKnownTarget(_ target: KnownHostTarget) {
        chosenHost = target
        selectedAlias = nil
        invalidateResult()
        user = target.user
        host = target.host
        port = String(target.port)
    }

    private func endpointChanged() {
        if let choice = chosenHost, choice.host != host || choice.user != user || choice.port != Int(port) {
            chosenHost = nil
        }
        selectedAlias = nil
        invalidateResult()
    }

    private func invalidateResult() {
        lastResult = nil
        savedTakeover = false
        pendingConfigSync = false
        localError = nil
    }

    private func enableTakeover(for target: ManagedHost, keyID: UUID) {
        var savedHost: ManagedHost
        do { savedHost = try appState.payload.takeoverHost(for: target, selectedAlias: chosenHost?.alias ?? selectedAlias) }
        catch { localError = error.localizedDescription; return }
        savedHost.keyID = keyID
        appState.performWorkspaceTask {
            switch await appState.upsertHost(savedHost, enableTakeover: true) {
            case .saved: savedTakeover = true
            case let .savedPendingSync(reason):
                pendingConfigSync = true
                localError = "主机已保存到保险库。\(reason)"
            case let .failed(message): localError = message
            }
        }
    }

    private func runTest() {
        let key = selectedKeyID.flatMap { id in appState.payload.keys.first(where: { $0.id == id }) }
        guard let target = connectionTarget else { return }
        let alias = chosenHost?.alias ?? selectedAlias
        let isGit = target.user == "git"
        isTesting = true
        lastResult = nil
        appState.performWorkspaceTask {
            let res = await appState.testKeyConnectivity(key: key, user: target.user, host: target.hostName,
                                                         port: target.port, isGitService: isGit, configurationAlias: alias)
            if res.target == connectionTarget.map({ "\($0.user)@\($0.hostName):\($0.port)" }),
               key?.id == selectedKeyID
            {
                lastResult = res
            }
            isTesting = false
        }
    }
}

struct KnownHostPicker: View {
    var onChoose: (KnownHostTarget) -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var targets: [KnownHostTarget] = []
    @State private var query = ""
    @State private var selection: KnownHostTarget.ID?

    private var filteredTargets: [KnownHostTarget] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return targets }
        return targets.filter { $0.address.localizedCaseInsensitiveContains(term) || $0.user.localizedCaseInsensitiveContains(term) || ($0.alias?.localizedCaseInsensitiveContains(term) ?? false) }
    }

    private static let rowHeight: CGFloat = 38

    private var listHeight: CGFloat {
        let visibleRows = min(targets.count, 6)
        return visibleRows == 0 ? 180 : CGFloat(visibleRows) * Self.rowHeight + CGFloat(visibleRows - 1) * 3 + 16
    }

    private var selectedTarget: KnownHostTarget? {
        filteredTargets.first { $0.id == selection }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            WorkspaceSheetHeader(title: "已记录主机", icon: "clock", detail: "~/.ssh/known_hosts")
            if !targets.isEmpty {
                WorkspaceSearchField(prompt: "搜索主机或用户名", query: $query)
            }

            Group {
                if targets.isEmpty {
                    WorkspaceEmptyState(title: "暂无主机记录", detail: "建立 SSH 连接后，保存过主机密钥的地址会显示在这里。", icon: "server.rack") {}
                } else if filteredTargets.isEmpty {
                    WorkspaceEmptyState(title: "没有匹配的主机", detail: "试试域名、IP 地址或用户名。", icon: "magnifyingglass") {}
                } else {
                    WorkspaceRecordList(records: filteredTargets, selection: $selection) { target, selected, select in
                        Button(action: select) {
                            HStack(spacing: 9) {
                                Image(systemName: "server.rack")
                                    .foregroundStyle(selected ? Color.ksAccent : Color.ksMuted)
                                    .accessibilityHidden(true)
                                VStack(alignment: .leading) {
                                    Text(verbatim: target.alias ?? target.host).font(.ksLabel)
                                    Text(verbatim: "\(target.user)@\(target.address)").font(.ksDetail)
                                }
                                .lineLimit(1).truncationMode(.middle)
                                .help("\(target.alias ?? target.host) · \(target.user)@\(target.address)")
                                Spacer(minLength: 3)
                            }
                            .padding(.horizontal, 10)
                            .frame(height: Self.rowHeight)
                        }
                        .accessibilityAddTraits(selected ? [.isSelected] : [])
                    }
                }
            }
            .frame(height: listHeight)
            .workspaceSurface(cornerRadius: 8)

            WorkspaceSheetFooter {
                Spacer()
                Button("关闭") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("使用此主机") {
                    if let target = selectedTarget {
                        onChoose(target)
                        dismiss()
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(selectedTarget == nil)
            }
        }
        .padding(24)
        .frame(width: 508)
        .background(Color.ksSurface)
        .task { await refresh() }
    }

    private func refresh() async {
        // Reads ~/.ssh files (including Includes), so keep it off the main actor.
        targets = await Task.detached(priority: .utility) {
            RemoteSSHTools.discoverKnownHostTargets(includeConfigOnlyTargets: false)
        }.value
        if let selection, !targets.contains(where: { $0.id == selection }) { self.selection = nil }
    }
}
