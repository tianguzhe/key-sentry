import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Signing Audit Log View

struct SigningAuditLogView: View {
    @Bindable var appState: AppState
    @State private var searchText = ""
    @State private var filter = OutcomeFilter.all
    @State private var expandedIDs: Set<UUID> = []
    @State private var expandedRunIDs: Set<UUID> = []
    @State private var exportError: String?
    @State private var hostDraft: AuditHostDraft?
    @State private var hostDraftReference: String?
    @State private var derived: DerivedAuditState
    @FocusState private var focusedFilter: OutcomeFilter?

    init(appState: AppState) {
        self.appState = appState
        _derived = State(initialValue: DerivedAuditState(entries: appState.auditEntries))
    }

    private enum OutcomeFilter: String, CaseIterable, Identifiable {
        case all = "全部"
        case allowed = "已放行"
        /// Allowed without anyone confirming: the subset of `allowed` the user never saw a prompt for.
        case automatic = "自动放行"
        case denied = "已拒绝"

        var id: Self { self }

        var icon: String {
            switch self {
            case .all: "list.bullet"
            case .allowed: "checkmark.circle"
            case .automatic: "bolt.circle"
            case .denied: "xmark.circle"
            }
        }

        var color: Color {
            switch self {
            case .all: .ksAccent
            case .allowed: .ksSuccess
            case .automatic: .ksInfo
            case .denied: .ksDanger
            }
        }

        func matches(_ decision: SigningDecision) -> Bool {
            switch self {
            case .all: true
            case .allowed: decision.wasAllowed
            case .automatic: decision == .approvedAuto
            case .denied: !decision.wasAllowed
            }
        }
    }

    fileprivate struct PreparedRow: Identifiable {
        let entry: SigningAuditEntry
        let detail: SigningAuditDetail
        let shortTimeText: String
        let fullTimestampText: String
        let searchFields: [String]
        var id: UUID { entry.id }

        init(entry: SigningAuditEntry) {
            let detail = entry.parsedDetail
            self.entry = entry
            self.detail = detail
            shortTimeText = WorkspaceFormat.time(entry.timestamp, includingSeconds: true)
            fullTimestampText = WorkspaceFormat.dateTimeWithSeconds(entry.timestamp)
            searchFields = [
                entry.eventKind.label,
                entry.keyName,
                entry.keyFingerprint,
                entry.callerChain,
                entry.callerPath,
                entry.callerProcess,
                detail.sourceDisplayName,
                entry.purpose?.label ?? "",
                entry.verifiedCaller?.label ?? "",
                entry.resolvedTargetHost ?? "",
                String(entry.callerPID),
            ]
        }

        func matches(query: String) -> Bool {
            searchFields.contains { $0.localizedCaseInsensitiveContains(query) }
        }
    }

    /// One line of the list: a single request, or a run of identical automatic ones.
    private struct RowRun: Identifiable {
        let id: UUID
        let rows: [PreparedRow]
        var latest: PreparedRow { rows[0] }
        var timeRange: String {
            let from = WorkspaceFormat.time(rows[rows.count - 1].entry.timestamp), to = WorkspaceFormat.time(latest.entry.timestamp)
            return from == to ? to : "\(from)–\(to)"
        }
    }

    private struct DayGroup: Identifiable {
        let day: Date
        let title: String
        let count: Int
        let runs: [RowRun]
        var id: Date { day }
    }

    @MainActor
    private struct DerivedAuditState {
        var allRows: [PreparedRow] = []
        var todayCount = 0
        var matchedCount = 0
        var allowedCount = 0
        var automaticCount = 0
        var deniedCount = 0
        var filteredEntries: [SigningAuditEntry] = []
        var filteredIDs: Set<UUID> = []
        var groups: [DayGroup] = []

        init(entries: [SigningAuditEntry] = []) {
            if !entries.isEmpty {
                rebuildAll(from: entries, searchText: "", filter: .all)
            }
        }

        mutating func rebuildAll(from entries: [SigningAuditEntry], searchText: String, filter: OutcomeFilter) {
            let calendar = Calendar.current
            allRows = entries.map(PreparedRow.init)
            todayCount = entries.count { calendar.isDateInToday($0.timestamp) }
            rebuildFiltered(searchText: searchText, filter: filter, calendar: calendar)
        }

        mutating func rebuildFiltered(searchText: String, filter: OutcomeFilter, calendar: Calendar = .current) {
            let query = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
            let matches = query.isEmpty ? allRows : allRows.filter { $0.matches(query: query) }
            matchedCount = matches.count
            allowedCount = matches.count { $0.entry.decision.wasAllowed }
            automaticCount = matches.count { $0.entry.decision == .approvedAuto }
            deniedCount = matchedCount - allowedCount

            let visibleRows = filter == .all ? matches : matches.filter { filter.matches($0.entry.decision) }
            filteredEntries = visibleRows.map(\.entry)
            filteredIDs = Set(visibleRows.map(\.id))

            let rowsByID = Dictionary(visibleRows.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
            var order: [Date] = []
            var buckets: [Date: [PreparedRow]] = [:]
            for row in visibleRows {
                let day = calendar.startOfDay(for: row.entry.timestamp)
                if buckets[day] == nil {
                    order.append(day)
                    buckets[day] = []
                }
                buckets[day]?.append(row)
            }
            let now = Date()
            groups = order.compactMap { day in
                guard let items = buckets[day] else { return nil }
                let runs = SigningAuditRun.runs(from: items.map(\.entry), calendar: calendar)
                    .map { run in RowRun(id: run.id, rows: run.entries.compactMap { rowsByID[$0.id] }) }
                return DayGroup(day: day, title: SigningAuditLogView.daySectionTitle(for: day, now: now, calendar: calendar),
                                count: items.count, runs: runs)
            }
        }

        func count(for option: OutcomeFilter) -> Int {
            switch option {
            case .all: matchedCount
            case .allowed: allowedCount
            case .automatic: automaticCount
            case .denied: deniedCount
            }
        }
    }

    private var headerSubtitle: String {
        let total = derived.allRows.count
        guard total > 0 else { return "查看最近 \(VaultStore.auditLogRetentionDays) 天的加密审计记录。" }
        if derived.todayCount > 0 {
            return "共 \(total) 条记录 · 今日 \(derived.todayCount) 次"
        }
        return "共 \(total) 条记录 · 保留最近 \(VaultStore.auditLogRetentionDays) 天"
    }

    private static func daySectionTitle(for day: Date, now: Date, calendar: Calendar) -> String {
        let monthDay = WorkspaceFormat.monthDay(day)
        if calendar.isDateInToday(day) {
            return "今天 · \(monthDay)"
        }
        if calendar.isDateInYesterday(day) {
            return "昨天 · \(monthDay)"
        }
        if calendar.isDate(day, equalTo: now, toGranularity: .year) {
            return monthDay
        }
        return WorkspaceFormat.date(day)
    }

    var body: some View {
        let entries = derived.filteredEntries
        let groups = derived.groups
        let visibleExpanded = expandedIDs.union(expandedRunIDs).intersection(derived.filteredIDs)
        let ageIdentityIDs = Set(appState.payload.ageIdentities.map(\.id))
        let existingKeyIDs = ageIdentityIDs.union(appState.payload.keys.map(\.id))

        VStack(spacing: 0) {
            WorkspacePageHeader(title: "活动", subtitle: headerSubtitle) {
                WorkspaceMenu("导出与验证", icon: "checkmark.seal") {
                    Button("导出筛选结果（CSV）…") { export(entries, as: .csv) }
                        .disabled(entries.isEmpty)
                    Button("导出筛选结果（JSON）…") { export(entries, as: .json) }
                        .disabled(entries.isEmpty)
                    Divider()
                    Button("校验审计哈希链") {
                        appState.performWorkspaceTask { await appState.verifyAuditLogChain() }
                    }
                    Button("复制验签公钥（PEM）") {
                        appState.performWorkspaceTask { await appState.copyAuditAttestationPublicKey() }
                    }
                }
                if !visibleExpanded.isEmpty {
                    Button {
                        withAnimation(.snappy(duration: 0.2)) {
                            expandedIDs.removeAll()
                            expandedRunIDs.removeAll()
                        }
                    } label: {
                        Label("收起全部", systemImage: "rectangle.compress.vertical")
                    }
                    .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                }
            }

            VStack(spacing: 0) {
                HStack(spacing: 12) {
                    WorkspaceSearchField(prompt: "搜索软件、密钥、主机或仓库", query: $searchText)
                        .frame(maxWidth: 340)
                    Spacer(minLength: 8)
                    outcomeFilters
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)

                Rectangle().fill(Color.ksLine).frame(height: 1)

                if entries.isEmpty {
                    let empty = appState.auditEntries.isEmpty
                    // With ssh not routed through KeySentry, waiting for records here would wait forever.
                    let notRouted = empty && !appState.isTakeoverEnabled
                    WorkspaceEmptyState(title: empty ? "暂无签名记录" : "没有匹配的记录",
                                        detail: notRouted
                                            ? "SSH 还没有使用 KeySentry，所以不会产生签名记录。接入后，签名会显示在这里。"
                                            : (empty ? "SSH 或 Git 通过 KeySentry Agent 签名后，结果会显示在这里。" : "可以清除搜索词或切换结果筛选。"),
                                        icon: "list.bullet.rectangle")
                    {
                        if empty {
                            ConnectSSHButton(appState: appState, kind: .primary, isNeeded: notRouted)
                        } else {
                            Button("清除筛选") {
                                searchText = ""
                                filter = .all
                            }
                            .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                        }
                    }
                } else {
                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(spacing: 0, pinnedViews: [.sectionHeaders]) {
                                ForEach(groups) { group in
                                    Section {
                                        ForEach(group.runs) { run in
                                            if run.rows.count == 1 {
                                                entryRow(run.latest, ageIdentityIDs: ageIdentityIDs, existingKeyIDs: existingKeyIDs)
                                            } else {
                                                runRows(run, ageIdentityIDs: ageIdentityIDs, existingKeyIDs: existingKeyIDs)
                                            }
                                            if run.id != group.runs.last?.id {
                                                Divider().padding(.horizontal, 16)
                                            }
                                        }
                                    } header: {
                                        dayHeader(title: group.title, count: group.count)
                                    }
                                }
                            }
                            .padding(.bottom, 6)
                        }
                        .onChange(of: appState.focusedSigningLogEntryID, initial: true) { _, id in
                            guard let id else { return }
                            // Defer one turn so the row expanded by the outer handler is laid out before scrolling.
                            Task { @MainActor in
                                proxy.scrollTo(id, anchor: .center)
                                appState.focusedSigningLogEntryID = nil
                            }
                        }
                    }
                }
            }
            .onChange(of: appState.auditEntries) { _, entries in
                derived.rebuildAll(from: entries, searchText: searchText, filter: filter)
            }
            .onChange(of: searchText) { _, newQuery in
                derived.rebuildFiltered(searchText: newQuery, filter: filter)
            }
            .onChange(of: filter) { _, newFilter in
                derived.rebuildFiltered(searchText: searchText, filter: newFilter)
            }
            .onChange(of: appState.focusedSigningLogEntryID, initial: true) { _, id in
                guard let id else { return }
                // A record hidden by the current search or filter could not be revealed, so reset them first.
                if !derived.filteredIDs.contains(id) {
                    searchText = ""
                    filter = .all
                    derived.rebuildFiltered(searchText: "", filter: .all)
                }
                expandedIDs.insert(id)
                if let run = derived.groups.lazy.flatMap(\.runs).first(where: { $0.rows.contains { $0.id == id } }), run.rows.count > 1 {
                    expandedRunIDs.insert(run.id)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: 10))
            .workspaceSurface(cornerRadius: 10)
            .padding(.horizontal, WorkspaceMetrics.pageInset)
            .padding(.bottom, WorkspaceMetrics.pageBottomInset)
        }
        .alert("无法导出签名记录", isPresented: Binding(isPresent: $exportError)) {
            Button("好", role: .cancel) {}
        } message: {
            Text(exportError ?? "")
        }
        .sheet(item: $hostDraft) { host in
            EditHostSheet(appState: appState, existing: nil, defaultKeyID: host.keyID,
                          prefill: (host.alias, host.hostName, host.user, host.port),
                          draftHint: hostDraftReference ?? "请根据原连接核对并填写服务器地址和端口。")
        }
    }

    private func export(_ entries: [SigningAuditEntry], as format: SigningAuditExport) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [format == .csv ? .commaSeparatedText : .json]
        panel.nameFieldStringValue = "KeySentry-签名记录.\(format.rawValue)"
        guard panel.runModal() == .OK, let url = panel.url, appState.isUnlocked else { return }
        do {
            try appState.exportSigningAudit(entries, as: format, to: url)
        } catch {
            exportError = error.localizedDescription
        }
    }

    private func dayHeader(title: String, count: Int) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text(title)
                    .font(.ksDetail.weight(.semibold))
                    .foregroundStyle(Color.ksMuted)
                Spacer()
                Text("\(count) 条")
                    .font(.ksDetail.monospacedDigit())
                    .foregroundStyle(Color.ksMuted.opacity(0.85))
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 7)
            .background(Color.ksInset)

            Rectangle()
                .fill(Color.ksLine.opacity(0.6))
                .frame(height: 1)
        }
    }

    private func entryRow(_ row: PreparedRow, ageIdentityIDs: Set<UUID>, existingKeyIDs: Set<UUID>) -> some View {
        let entry = row.entry
        let isExpanded = expandedIDs.contains(entry.id)
        let draft = isExpanded ? appState.payload.hostDraft(from: entry, defaultUser: NSUserName()) : nil
        let keyExists = entry.keyID.map { existingKeyIDs.contains($0) } ?? false

        return AuditLogEntryRow(
            row: row,
            isExpanded: isExpanded,
            canInspectKey: keyExists,
            onToggle: {
                withAnimation(.snappy(duration: 0.2)) {
                    if isExpanded {
                        expandedIDs.remove(entry.id)
                    } else {
                        expandedIDs.insert(entry.id)
                    }
                }
            },
            onInspectKey: {
                guard let keyID = entry.keyID else { return }
                if ageIdentityIDs.contains(keyID) {
                    appState.selectedAgeIdentityID = keyID
                    appState.selectedKeysTab = .age
                } else {
                    appState.selectedKeyID = keyID
                }
                appState.selectedSection = .keys
            },
            onAddHost: draft.map { candidate in
                {
                    appState.noteVaultActivity()
                    let reference = entry.usesDefaultSSHConfig == true
                        ? SSHConfigManager.approvalHost(for: candidate.originalHost, allowLiteralDestination: true) : nil
                    let original = "原记录中的目标为 \(candidate.originalHost)。"
                    hostDraftReference = original + (reference.map {
                        "当前 SSH 配置参考 \($0.hostName)（端口 \($0.port)）。请核对后填写。"
                    } ?? "请根据原连接核对并填写服务器地址和端口。")
                    hostDraft = candidate
                }
            },
            onCopyAttestation: {
                appState.performWorkspaceTask { await appState.copyAuditAttestationReceipt(for: entry) }
            }
        )
        .id(entry.id)
    }

    @ViewBuilder
    private func runRows(_ run: RowRun, ageIdentityIDs: Set<UUID>, existingKeyIDs: Set<UUID>) -> some View {
        let isExpanded = expandedRunIDs.contains(run.id)
        AuditLogEntryRow(row: run.latest, isExpanded: isExpanded, canInspectKey: false, onToggle: {
            withAnimation(.snappy(duration: 0.2)) {
                if isExpanded { expandedRunIDs.remove(run.id) } else { expandedRunIDs.insert(run.id) }
            }
        }, onInspectKey: {}, onAddHost: nil, onCopyAttestation: {}, repeats: (run.rows.count, run.timeRange))
        if isExpanded {
            ForEach(run.rows) { row in
                entryRow(row, ageIdentityIDs: ageIdentityIDs, existingKeyIDs: existingKeyIDs)
                    .padding(.leading, 20)
                    .background(Color.ksInset.opacity(0.45))
            }
        }
    }

    private var outcomeFilters: some View {
        HStack(spacing: 3) {
            ForEach(OutcomeFilter.allCases) { option in
                let selected = option == filter
                let count = derived.count(for: option)
                Button {
                    filter = option
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: option.icon)
                            .foregroundStyle(option.color)
                            .accessibilityHidden(true)
                        Text(option.rawValue)
                            .font(.ksBody.weight(selected ? .semibold : .medium))
                            .foregroundStyle(selected ? Color.ksAccent : .ksInk)
                        Text(count.formatted())
                            .font(.ksDetail.weight(.medium).monospacedDigit())
                            .foregroundStyle(selected ? Color.ksAccent : .ksMuted)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 2)
                            .background(Color.ksSurface, in: Capsule())
                    }
                    .padding(.horizontal, 7)
                    .frame(minHeight: 29)
                }
                .buttonStyle(WorkspaceSelectionStyle(selected: selected))
                .focused($focusedFilter, equals: option)
                .accessibilityLabel("\(option.rawValue)，\(count) 条")
                .accessibilityAddTraits(selected ? [.isSelected] : [])
            }
        }
        .padding(3)
        .background(Color.ksInset, in: RoundedRectangle(cornerRadius: 9))
        .fixedSize()
        .accessibilityElement(children: .contain)
        .accessibilityLabel("按签名结果筛选")
        .onMoveCommand { direction in
            guard direction == .left || direction == .right,
                  let focusedFilter,
                  let index = OutcomeFilter.allCases.firstIndex(of: focusedFilter) else { return }
            let next = index + (direction == .right ? 1 : -1)
            guard OutcomeFilter.allCases.indices.contains(next) else { return }
            let option = OutcomeFilter.allCases[next]
            self.focusedFilter = option
            filter = option
        }
    }
}

private struct AuditLogEntryRow: View {
    let row: SigningAuditLogView.PreparedRow
    let isExpanded: Bool
    let canInspectKey: Bool
    let onToggle: () -> Void
    let onInspectKey: () -> Void
    let onAddHost: (() -> Void)?
    let onCopyAttestation: () -> Void
    /// Set when the row stands for a run of identical requests; expanding it reveals the individual rows below.
    var repeats: (count: Int, timeRange: String)?

    @State private var isHovered = false
    @State private var copiedField: String?

    private var entry: SigningAuditEntry { row.entry }
    private var detail: SigningAuditDetail { row.detail }

    private var actionTitle: String {
        detail.actionKind.shortTitle
    }

    private var iconTint: Color {
        if !entry.decision.wasAllowed || detail.isForwarded { return .ksDanger }
        return .ksMuted
    }

    private var badgeIcon: String {
        detail.isForwarded ? "exclamationmark.shield" : detail.actionKind.icon
    }

    private var shortTimeText: String {
        row.shortTimeText
    }

    private var fullTimestampText: String {
        row.fullTimestampText
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button(action: onToggle) {
                HStack(spacing: 12) {
                    WorkspaceSigningSource(name: detail.sourceDisplayName)

                    Image(systemName: badgeIcon)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(iconTint)
                        .frame(width: 30, height: 30)
                        .background(iconTint.opacity(0.11), in: RoundedRectangle(cornerRadius: 7))
                        .accessibilityHidden(true)

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(actionTitle)
                                .font(.ksBody.weight(.semibold))
                                .foregroundStyle(Color.ksInk)
                                .fixedSize()

                            if let target = detail.primaryTarget {
                                Text(verbatim: target)
                                    .font(.ksBody)
                                    .foregroundStyle(Color.ksInk.opacity(0.78))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .help(target)
                            }

                            if let repeats {
                                Text("\(repeats.count) 次")
                                    .font(.ksDetail.weight(.medium).monospacedDigit())
                                    .foregroundStyle(Color.ksMuted)
                                    .padding(.horizontal, 7)
                                    .padding(.vertical, 2)
                                    .background(Color.ksInset, in: Capsule())
                                    .fixedSize()
                            }

                            if detail.isForwarded {
                                Text("Agent 转发")
                                    .font(.system(size: 10, weight: .semibold))
                                    .foregroundStyle(Color.ksDanger)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Color.ksDanger.opacity(0.12), in: Capsule())
                                    .fixedSize()
                            }
                        }

                        HStack(spacing: 5) {
                            Image(systemName: "key.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(Color.ksMuted.opacity(0.8))
                                .accessibilityHidden(true)
                            Text(verbatim: entry.keyName)
                                .font(.ksDetail.weight(.medium))
                                .foregroundStyle(Color.ksMuted)
                            if detail.repository != nil, let host = detail.targetHost, !host.isEmpty {
                                Text("·")
                                    .foregroundStyle(Color.ksMuted.opacity(0.55))
                                Text(verbatim: host)
                                    .foregroundStyle(Color.ksMuted)
                            }
                        }
                        .font(.ksDetail)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    HStack(spacing: 12) {
                        WorkspacePill(
                            title: entry.decision.shortLabel,
                            icon: entry.decision.statusIcon,
                            color: entry.decision.statusColor
                        )
                        .fixedSize()

                        Text(repeats?.timeRange ?? shortTimeText)
                            .font(.ksDetail.monospacedDigit())
                            .foregroundStyle(Color.ksMuted)
                            .fixedSize()
                            .frame(minWidth: 80, alignment: .trailing)
                            .help(repeats == nil ? fullTimestampText : "最近一次：\(fullTimestampText)")

                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(Color.ksMuted.opacity(isHovered || isExpanded ? 0.95 : 0.55))
                            .rotationEffect(.degrees(isExpanded ? 90 : 0))
                            .frame(width: 12)
                            .accessibilityHidden(true)
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .background(rowBackground)
            .onHover { isHovered = $0 }
            .accessibilityLabel("来源 \(detail.sourceDisplayName)，\(actionTitle)，\(detail.primaryTarget ?? "")，密钥 \(entry.keyName)，\(entry.decision.shortLabel)，\(repeats.map { "共 \($0.count) 次，最近一次 " } ?? "")\(fullTimestampText)")
            .accessibilityHint(isExpanded ? "点击收起详细信息" : "点击展开详细信息")

            if isExpanded, repeats == nil {
                expandedDetailCard
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
    }

    private var rowBackground: Color {
        if isExpanded { return Color.ksSelection.opacity(0.24) }
        if isHovered { return Color.ksInset.opacity(0.6) }
        return .clear
    }

    private var expandedDetailCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            if detail.isForwarded {
                HStack(spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Color.ksDanger)
                    Text("此签名请求通过远端 SSH Agent 转发渠道发起。")
                        .font(.ksDetail.weight(.medium))
                        .foregroundStyle(Color.ksDanger)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.ksDanger.opacity(0.10), in: RoundedRectangle(cornerRadius: 6))
            }

            AuditDetailField(label: "完整结果") {
                HStack(spacing: 8) {
                    Text(entry.decision.label)
                        .font(.ksBody.weight(.medium))
                        .foregroundStyle(entry.decision.statusColor)
                    Text("·")
                        .foregroundStyle(Color.ksMuted.opacity(0.5))
                    Text(fullTimestampText)
                        .font(.ksDetail.monospacedDigit())
                        .foregroundStyle(Color.ksMuted)
                }
            }

            if let purpose = entry.purpose {
                AuditDetailField(label: "签名用途") { Text(purpose.label).font(.ksBody) }
                AuditDetailField(label: "调用方代码签名") {
                    Text(entry.verifiedCaller?.label ?? "身份未验证").font(.ksDetail)
                }
            }

            AuditDetailField(label: "使用密钥") {
                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(verbatim: entry.keyName)
                            .font(.ksBody.weight(.semibold))
                            .foregroundStyle(Color.ksInk)
                        if canInspectKey {
                            Button {
                                onInspectKey()
                            } label: {
                                Label("定位密钥", systemImage: "arrow.up.right.square")
                            }
                            .buttonStyle(WorkspaceTextActionStyle(color: .ksAccent, font: .ksDetail.weight(.medium)))
                        }
                    }
                    if !entry.keyFingerprint.isEmpty {
                        copyableMonoLine(entry.keyFingerprint, fieldKey: "keyFP")
                    }
                }
            }

            if detail.targetHost != nil || detail.repository != nil || detail.operationDetail != nil {
                AuditDetailField(label: "访问目标") {
                    VStack(alignment: .leading, spacing: 4) {
                        if let host = detail.targetHost, !host.isEmpty {
                            Text(verbatim: host)
                                .font(.ksMono)
                                .foregroundStyle(Color.ksInk)
                        }
                        if let repo = detail.repository, !repo.isEmpty {
                            HStack(spacing: 6) {
                                Text("仓库")
                                    .font(.ksDetail)
                                    .foregroundStyle(Color.ksMuted)
                                Text(verbatim: repo)
                                    .font(.ksMono)
                                    .foregroundStyle(Color.ksInk)
                            }
                        }
                        if let op = detail.operationDetail, !op.isEmpty {
                            Text(verbatim: op)
                                .font(.ksMono)
                                .foregroundStyle(Color.ksMuted)
                        }
                        if let onAddHost {
                            Button("添加为主机…", systemImage: "plus", action: onAddHost)
                                .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                                .help("核对签名记录中的地址后再保存")
                        }
                    }
                }
            }

            if let hostFP = detail.hostKeyFingerprint, !hostFP.isEmpty {
                AuditDetailField(label: "主机校验") {
                    VStack(alignment: .leading, spacing: 4) {
                        Label("已验证会话主机密钥", systemImage: "checkmark.shield")
                            .font(.ksDetail.weight(.medium))
                            .foregroundStyle(Color.ksSuccess)
                        copyableMonoLine(hostFP, fieldKey: "hostFP")
                    }
                }
            }

            AuditDetailField(label: "发起进程") {
                let orderedChain = Array(detail.processChain.reversed())
                AuditTagFlowLayout(spacing: 5, lineSpacing: 5) {
                    ForEach(Array(orderedChain.enumerated()), id: \.offset) { idx, proc in
                        HStack(spacing: 4) {
                            Text(verbatim: proc)
                                .font(.ksDetail.weight(idx == orderedChain.count - 1 ? .semibold : .regular))
                                .foregroundStyle(idx == orderedChain.count - 1 ? Color.ksInk : Color.ksMuted)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(
                                    idx == orderedChain.count - 1 ? Color.ksSurface : Color.ksInset,
                                    in: RoundedRectangle(cornerRadius: 5)
                                )
                                .overlay {
                                    RoundedRectangle(cornerRadius: 5)
                                        .strokeBorder(Color.ksLine.opacity(0.75))
                                        .allowsHitTesting(false)
                                }
                            if idx < orderedChain.count - 1 {
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 8, weight: .semibold))
                                    .foregroundStyle(Color.ksMuted.opacity(0.6))
                                    .accessibilityHidden(true)
                            }
                        }
                    }

                    Text("PID \(entry.callerPID.formatted(.number.grouping(.never)))")
                        .font(.system(size: 11, weight: .medium, design: .monospaced))
                        .foregroundStyle(Color.ksMuted)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Color.ksInset.opacity(0.8), in: Capsule())
                }
            }

            if let command = detail.commandLine {
                AuditDetailField(label: "完整命令") {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(alignment: .top, spacing: 8) {
                            Text(verbatim: command)
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(Color.ksInk)
                                .lineSpacing(3)
                                .fixedSize(horizontal: false, vertical: true)
                                .frame(maxWidth: .infinity, alignment: .leading)

                            copyButton(value: command, fieldKey: "cmd")
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(Color.ksSurface, in: RoundedRectangle(cornerRadius: 6))
                        .overlay {
                            RoundedRectangle(cornerRadius: 6)
                                .strokeBorder(Color.ksLine.opacity(0.85))
                                .allowsHitTesting(false)
                        }
                    }
                }
            }

            AuditDetailField(label: "防篡改与回执") {
                HStack(spacing: 8) {
                    if let link = entry.chainLink {
                        Text(verbatim: "#\(link.sequence) · \(link.entryHash.prefix(12))…")
                            .font(.ksMono)
                            .foregroundStyle(Color.ksMuted)
                            .help("审计哈希链序号 #\(link.sequence)\n条目摘要：\(link.entryHash)")
                    } else {
                        Text("历史记录（无链式锚点）")
                            .font(.ksDetail)
                            .foregroundStyle(Color.ksMuted)
                    }
                    Spacer(minLength: 4)
                    Button("复制脱敏回执", systemImage: "checkmark.seal", action: onCopyAttestation)
                        .buttonStyle(WorkspaceButtonStyle(kind: .quiet))
                        .help("生成 ES256 签名的脱敏验证回执，不含密钥与完整命令行")
                }
            }
        }
        .textSelection(.enabled)
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.ksCanvas, in: RoundedRectangle(cornerRadius: 8))
        .overlay {
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(Color.ksLine)
                .allowsHitTesting(false)
        }
        .padding(.horizontal, 16)
        .padding(.top, 2)
        .padding(.bottom, 12)
        .background(Color.ksSelection.opacity(0.10))
    }

    private func copyableMonoLine(_ value: String, fieldKey: String) -> some View {
        HStack(spacing: 6) {
            Text(verbatim: value)
                .font(.system(size: 12, design: .monospaced))
                .foregroundStyle(Color.ksMuted)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(value)
            copyButton(value: value, fieldKey: fieldKey)
        }
    }

    private func copyButton(value: String, fieldKey: String) -> some View {
        let isCopied = copiedField == fieldKey
        return Button {
            WorkspaceClipboard.copy(value)
            copiedField = fieldKey
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                if copiedField == fieldKey {
                    copiedField = nil
                }
            }
        } label: {
            HStack(spacing: 3) {
                Image(systemName: isCopied ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 10, weight: .medium))
                if isCopied {
                    Text("已复制")
                        .font(.system(size: 11, weight: .medium))
                }
            }
            .foregroundStyle(isCopied ? Color.ksSuccess : Color.ksMuted)
            .padding(.horizontal, 6)
            .padding(.vertical, 3)
            .background(Color.ksInset.opacity(0.9), in: RoundedRectangle(cornerRadius: 5))
        }
        .buttonStyle(.plain)
        .help("复制")
    }
}

private struct AuditDetailField<Content: View>: View {
    let label: String
    @ViewBuilder var content: Content

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .frame(width: 64, alignment: .leading)
                .fixedSize(horizontal: true, vertical: false)
            content
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

private struct AuditTagFlowLayout: Layout {
    var spacing: CGFloat = 6
    var lineSpacing: CGFloat = 6

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache _: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? .infinity
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0, x + size.width > maxWidth {
                x = 0
                y += rowHeight + lineSpacing
                rowHeight = 0
            }
            usedWidth = max(usedWidth, x + size.width)
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
        return CGSize(width: usedWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal _: ProposedViewSize, subviews: Subviews, cache _: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > bounds.minX, x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + lineSpacing
                rowHeight = 0
            }
            subview.place(at: CGPoint(x: x, y: y), proposal: ProposedViewSize(size))
            rowHeight = max(rowHeight, size.height)
            x += size.width + spacing
        }
    }
}

extension SigningDecision {
    var statusColor: Color {
        // Allowed without anyone confirming: neither the green of a human approval nor the red of a refusal.
        if self == .approvedAuto { return .ksInfo }
        return wasAllowed ? .ksSuccess : .ksDanger
    }

    var statusIcon: String {
        if self == .approvedAuto { return "bolt.circle" }
        return wasAllowed ? "checkmark.circle" : "xmark.circle"
    }
}
