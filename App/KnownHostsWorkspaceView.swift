import AppKit
import KeySentryAudit
import KeySentryCore
import SwiftUI

struct KnownHostsWorkspaceView: View {
    @State private var file: KnownHostsFile?
    @State private var selection: KnownHostRecord.ID?
    @State private var searchText = ""
    @State private var filter = Filter.all
    @State private var pendingRemoval: Removal?
    @State private var isWorking = false
    @State private var errorMessage: String?
    @State private var lastBackup: URL?
    @State private var comparisonRequest: ComparisonRequest?

    private enum Filter: String, CaseIterable, Identifiable {
        case all = "全部"
        case cleanup = "待清理"

        var id: Self { self }
    }

    private struct Removal {
        let snapshot: KnownHostsFile
        let recordIDs: Set<KnownHostRecord.ID>
        let message: String
    }

    private struct ComparisonRequest: Identifiable {
        let id = UUID()
        let file: KnownHostsFile
        let endpoint: KnownHostEndpoint?
    }

    private var duplicates: Set<KnownHostRecord.ID> {
        Set((file?.records ?? []).filter(\.isDuplicate).map(\.id))
    }

    private var filteredRecords: [KnownHostRecord] {
        let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return (file?.records ?? []).filter { record in
            (filter == .all || record.isDuplicate || record.isExpired()) && (query.isEmpty || record.matches(query))
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksDanger)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                Divider()
            } else if let lastBackup {
                Label("已备份原文件并更新记录", systemImage: "checkmark.circle")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksSuccess)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                    .help(lastBackup.path)
                Divider()
            }

            HSplitView {
                recordList
                    .frame(minWidth: 250, idealWidth: 290, maxWidth: 360)
                if let record = filteredRecords.first(where: { $0.id == selection }) {
                    inspector(record)
                        .frame(minWidth: 400, maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                } else {
                    WorkspaceEmptyState(title: "选择一条记录", detail: "查看主机名、指纹、信任类型及证书有效期。", icon: "key.horizontal") {}
                        .frame(minWidth: 400, maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .task { await reload() }
        .onChange(of: filteredRecords.map(\.id)) { _, ids in
            if let selection, !ids.contains(selection) { self.selection = nil }
        }
        .sheet(item: $comparisonRequest) { request in
            KnownHostComparisonSheet(endpoint: request.endpoint, fileURL: request.file.url)
        }
        .alert("删除所选主机记录？", isPresented: Binding(
            get: { pendingRemoval != nil },
            set: { if !$0 { pendingRemoval = nil } }
        ), presenting: pendingRemoval) { request in
            Button("删除", role: .destructive) { Task { await remove(request) } }
            Button("取消", role: .cancel) {}
        } message: { request in
            Text(request.message)
        }
    }

    private var toolbar: some View {
        HStack(spacing: 10) {
            WorkspaceSearchField(prompt: "搜索主机、端口或 SHA-256 指纹", query: $searchText)
                .frame(maxWidth: 330)
            WorkspaceSegmentedControl(title: "记录筛选", options: Filter.allCases, selection: $filter) { $0.rawValue }
            Spacer(minLength: 0)
            Button("核对远端…", systemImage: "network") {
                compareRemote(filteredRecords.first { $0.id == selection })
            }
            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
            .disabled(file == nil || isWorking)
            if let file, !duplicates.isEmpty {
                Button("清理重复…") {
                    pendingRemoval = Removal(snapshot: file, recordIDs: duplicates,
                        message: "将删除 \(duplicates.count) 条重复记录。每组保留第一条，并在删除前备份原文件。")
                }
                .buttonStyle(WorkspaceButtonStyle())
                .disabled(isWorking)
            }
            Button("备份", systemImage: "folder") { revealBackups() }
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
            Button("刷新", systemImage: "arrow.clockwise") { Task { await reload() } }
                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                .disabled(isWorking)
        }
        .padding(12)
    }

    @ViewBuilder private var recordList: some View {
        if file == nil && isWorking {
            ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
        } else if filteredRecords.isEmpty {
            WorkspaceEmptyState(title: "没有匹配的记录", detail: filter == .cleanup
                                ? "此筛选显示重复记录和已过期的主机证书。"
                                : "可按主机名、地址或指纹搜索。哈希主机需要输入完整地址。", icon: "magnifyingglass") {}
        } else {
            WorkspaceRecordList(records: filteredRecords, selection: $selection) { record, selected, select in
                Button(action: select) {
                    WorkspaceRecordRow(title: recordTitle(record), detail: recordSubtitle(record),
                                       icon: record.isHashed ? "number" : "server.rack", selected: selected,
                                       warning: record.isExpired() || record.kind == .revoked)
                }
                .accessibilityAddTraits(selected ? [.isSelected] : [])
            }
        }
    }

    private func inspector(_ record: KnownHostRecord) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                WorkspaceSheetHeader(title: recordTitle(record), icon: "key.horizontal", detail: recordSubtitle(record))

                if !record.hosts.isEmpty {
                    detailField("主机匹配项", value: record.hosts.joined(separator: "\n"))
                }
                if !record.keyType.isEmpty { detailField("密钥算法", value: record.keyType) }
                if let fingerprint = record.fingerprint {
                    VStack(alignment: .leading, spacing: 6) {
                        detailField("SHA-256 指纹", value: fingerprint)
                        Button("复制指纹", systemImage: "doc.on.doc") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(fingerprint, forType: .string)
                        }
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                    }
                }
                if let expiry = record.expiresAt {
                    detailField("证书有效期至", value: expiry.formatted(date: .abbreviated, time: .shortened))
                }
                if !record.comment.isEmpty {
                    detailField(record.kind == .unrecognized ? "原始记录" : "备注", value: record.comment)
                }

                Divider()
                Button("核对远端指纹…", systemImage: "network") { compareRemote(record) }
                    .buttonStyle(WorkspaceButtonStyle())
                    .disabled(isWorking)
                Button("删除此记录…", systemImage: "trash", role: .destructive) {
                    guard let file else { return }
                    let effect = record.kind == .revoked
                        ? "移除这条记录会取消 OpenSSH 对所列主机密钥的显式拒绝。"
                        : "将移除这一行及其全部主机匹配项。下次连接时，SSH 会根据剩余记录重新核验主机密钥。"
                    pendingRemoval = Removal(snapshot: file, recordIDs: [record.id], message: effect + " 删除前会备份原文件。")
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                .disabled(isWorking)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(24)
        }
    }

    private func compareRemote(_ record: KnownHostRecord?) {
        guard let file else { return }
        let endpoints = record?.hosts.compactMap { KnownHostEndpoint(recordHost: $0) } ?? []
        comparisonRequest = ComparisonRequest(file: file, endpoint: endpoints.first)
    }

    private func detailField(_ title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title).font(.ksLabel).foregroundStyle(Color.ksMuted)
            Text(verbatim: value).font(.ksMono).textSelection(.enabled)
        }
    }

    private func recordTitle(_ record: KnownHostRecord) -> String {
        if record.isHashed { return "哈希主机" }
        return record.hosts.first ?? record.kind.rawValue
    }

    private func recordSubtitle(_ record: KnownHostRecord) -> String {
        var parts = [record.kind.rawValue]
        if record.isExpired() { parts.append("已过期") }
        if record.isDuplicate { parts.append("重复") }
        if !record.keyType.isEmpty { parts.append(record.keyType) }
        if record.isHashed || record.hosts.isEmpty {
            parts.append("第 \(record.id) 行")
        }
        return parts.joined(separator: " · ")
    }

    private func revealBackups() {
        let directory = KnownHostsFile.backupDirectory
        if FileManager.default.fileExists(atPath: directory.path) {
            NSWorkspace.shared.open(directory)
        } else {
            errorMessage = "暂无备份。删除第一条记录时会自动创建备份。"
        }
    }

    private func reload() async {
        guard !isWorking else { return }
        isWorking = true
        defer { isWorking = false }
        errorMessage = nil
        do {
            file = try await Task.detached(priority: .utility) { try KnownHostsFile.load() }.value
        } catch {
            file = nil
            errorMessage = error.localizedDescription
        }
    }

    private func remove(_ request: Removal) async {
        guard !isWorking else { return }
        pendingRemoval = nil
        isWorking = true
        errorMessage = nil
        lastBackup = nil
        do {
            lastBackup = try await Task.detached(priority: .utility) {
                try request.snapshot.remove(request.recordIDs)
            }.value
            selection = nil
        } catch {
            errorMessage = error.localizedDescription
            isWorking = false
            return
        }
        isWorking = false
        await reload()
    }
}

struct HostFingerprintCheckButton: View {
    let endpoint: KnownHostEndpoint?
    @State private var showingComparison = false

    var body: some View {
        Button("核对主机指纹…", systemImage: "key.horizontal") { showingComparison = true }
            .buttonStyle(WorkspaceButtonStyle())
            .sheet(isPresented: $showingComparison) {
                KnownHostComparisonSheet(endpoint: endpoint)
            }
    }
}

private struct KnownHostComparisonSheet: View {
    private let fileURL: URL
    @Environment(\.dismiss) private var dismiss
    @State private var host: String
    @State private var port: String
    @State private var comparison: KnownHostKeyComparison?
    @State private var errorMessage: String?
    @State private var isChecking = false

    init(endpoint: KnownHostEndpoint?, fileURL: URL = KeySentryPaths.sshDirectory.appendingPathComponent("known_hosts")) {
        self.fileURL = fileURL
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
                }
                WorkspaceFieldGroup(title: "端口") {
                    TextField("22", text: $port).workspaceTextInput()
                }
                .frame(width: 90)
            }
            .disabled(isChecking)

            if isChecking {
                ProgressView("正在探测远端主机密钥…")
            } else if let errorMessage {
                Label(errorMessage, systemImage: "exclamationmark.circle")
                    .foregroundStyle(Color.ksDanger)
                    .font(.ksDetail)
            }

            if let comparison {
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
            }

            WorkspaceSheetFooter {
                Spacer()
                Button("关闭") { dismiss() }
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                Button("开始核对") { Task { await runCheck() } }
                    .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                    .keyboardShortcut(.defaultAction)
                    .disabled(host.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || isChecking)
            }
        }
        .padding(24)
        .frame(width: 570)
        .background(Color.ksSurface)
        .onChange(of: host) { clearComparison() }
        .onChange(of: port) { clearComparison() }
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

    private func clearComparison() {
        comparison = nil
        errorMessage = nil
    }

    private func runCheck() async {
        guard !isChecking else { return }
        clearComparison()
        guard let portNumber = Int(port), let endpoint = KnownHostEndpoint(host: host, port: portNumber) else {
            errorMessage = "请输入有效的主机地址和 1–65535 之间的端口。"
            return
        }
        isChecking = true
        defer { isChecking = false }
        do {
            comparison = try await Task.detached(priority: .utility) {
                let currentRecords = try KnownHostsFile.load(from: fileURL)
                return try RemoteSSHTools.compareKnownHostKeys(at: endpoint, in: currentRecords)
            }.value
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
