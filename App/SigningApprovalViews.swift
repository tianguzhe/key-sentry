import AppKit
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Unified Approval Popover Chrome

/// Routes any `ApprovalRequest` to its domain-specific view inside the shared menu-bar approval chrome.
struct ApprovalPromptModal: View {
    let request: ApprovalRequest
    let appState: AppState
    var arrowCenterX: CGFloat = 215
    let onResolve: (ApprovalDecision) -> Void

    var body: some View {
        switch request {
        case let .sshSigning(signingRequest):
            SigningApprovalModal(
                request: signingRequest,
                appState: appState,
                configuredHost: appState.configuredHost(for: signingRequest),
                arrowCenterX: arrowCenterX
            ) { outcome in
                onResolve(ApprovalDecision(outcome))
            }
        case let .ageDecrypt(decryptRequest):
            AgeDecryptApprovalModal(request: decryptRequest, appState: appState, arrowCenterX: arrowCenterX,
                                    onResolve: onResolve)
        }
    }
}

/// Shared menu-bar popover container enforcing KeySentry's approval invariants: explicit close-to-deny button,
/// optional high-risk warning banner, countdown timer, destructive Cancel/Deny shortcut, and trailing approve
/// buttons that must never bind Return.
struct ApprovalPopoverContainer<Content: View, Actions: View>: View {
    let title: String
    let icon: String
    let detail: String
    var warningMessage: String?
    var expiresAt: Date?
    var arrowCenterX: CGFloat
    let onDeny: () -> Void
    @ViewBuilder let content: Content
    @ViewBuilder let approveActions: Actions

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 8) {
                WorkspaceSheetHeader(title: title, icon: icon, detail: detail)
                Spacer(minLength: 4)
                Button(action: onDeny) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Color.ksMuted)
                        .frame(width: 22, height: 22)
                        .background(Color.ksInset.opacity(0.75), in: Circle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("拒绝并关闭")
                .help("拒绝并关闭")
            }

            if let warningMessage {
                Label(warningMessage, systemImage: "exclamationmark.triangle.fill")
                    .font(.ksBody.weight(.semibold))
                    .foregroundStyle(Color.ksDanger)
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.ksDanger.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
            }

            content

            WorkspaceSheetFooter {
                Button("拒绝", role: .destructive, action: onDeny)
                    .buttonStyle(WorkspaceButtonStyle(kind: .destructive))
                    .keyboardShortcut(.cancelAction)

                if let expiresAt {
                    // Unanswered requests are denied by the agent; saying when avoids a silent failure.
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        Text("\(max(0, Int(expiresAt.timeIntervalSince(context.date).rounded(.up)))) 秒后自动拒绝")
                            .font(.ksDetail)
                            .monospacedDigit()
                            .foregroundStyle(Color.ksMuted)
                    }
                }

                Spacer(minLength: 8)

                approveActions
            }
        }
        .padding(18)
        .padding(.top, 9)
        .frame(width: 430)
        .background(
            PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX)
                .fill(Color.ksSurface)
        )
        .overlay(
            PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX)
                .stroke(Color.ksLine.opacity(0.95), lineWidth: 1)
        )
        .clipShape(PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX))
    }
}

// MARK: - Process-Aware Signing Approval Modal

struct SigningApprovalModal: View {
    let request: SigningApprovalRequest
    let appState: AppState
    var configuredHost: ParsedSSHHostEntry?
    var arrowCenterX: CGFloat = 215
    let onResolve: (SigningApprovalOutcome) -> Void

    private var caller: AgentCallerInfo { request.caller }

    private var heading: (title: String, detail: String, icon: String) {
        if caller.isForwarded { return ("转发的 SSH 签名请求", "请求来自远端服务器", "exclamationmark.shield") }
        switch caller.signingPurpose {
        case .gitSignature: return (caller.signingPurpose.label, "Git · SSH 签名", "signature")
        case .fileSignature: return (caller.signingPurpose.label, "SSH · 文件签名", "doc.badge.checkmark")
        case .other: return (caller.signingPurpose.label, "使用下方密钥签名", "key")
        case .sshLogin: break
        }
        switch caller.requestKind {
        case .gitPush: return ("推送代码", "Git · git push", "arrow.up.right")
        case .gitFetch: return ("读取 Git 仓库", "Git · clone / pull / fetch", "arrow.down.left")
        case .gitTest: return ("测试 Git SSH 连接", "Git · SSH 认证", "link")
        case .git: return ("访问 Git 仓库", "Git · SSH 认证", "point.3.connected.trianglepath.dotted")
        case .login: return ("登录 SSH 主机", "服务器登录", "server.rack")
        case .remoteCommand: return ("执行远端命令", "SSH · 服务器", "terminal")
        case .transfer: return ("传输文件", "SSH · SCP / SFTP / rsync", "arrow.left.arrow.right")
        case .unknown: return ("登录 SSH 主机", "SSH 公钥认证", "server.rack")
        }
    }

    /// Leads with who is asking. A forwarded request comes from a remote host, so naming a local app would mislead.
    private var approvalTitle: String {
        guard !caller.isForwarded, let source = caller.displaySource else { return heading.title }
        return "\(source) · \(heading.title)"
    }

    var body: some View {
        ApprovalPopoverContainer(
            title: approvalTitle,
            icon: heading.icon,
            detail: heading.detail,
            warningMessage: caller.isForwarded ? "只有在预期从远端服务器继续跳转时，才批准此请求。" : nil,
            expiresAt: request.expiresAt,
            arrowCenterX: arrowCenterX,
            onDeny: { onResolve(.deny) }
        ) {
            requestSummary

            ApprovalDetails(height: 156) { technicalDetails }
        } approveActions: {
            if case let .approveForMinutes(minutes) = request.policy {
                Button("放行 \(minutes) 分钟") { onResolve(.approveForMinutes(minutes)) }
                    .buttonStyle(WorkspaceButtonStyle())
            }

            // A Return key intended for Terminal must never approve a signature.
            Button("批准本次") { onResolve(.approveOnce) }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
        }
    }

    private var requestSummary: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !caller.isForwarded { ApprovalSourceValue(caller: caller) }
            summaryField("签名用途", value: caller.signingPurpose.label)
            summaryField(caller.isForwarded ? "本机转发进程" : "调用进程", value: caller.processName)
            if let identity = caller.verifiedIdentity {
                summaryField("已验证代码签名", value: identity.label)
            } else {
                Label("调用方身份未验证 · 仅可批准本次", systemImage: "exclamationmark.shield")
                    .font(.ksDetail.weight(.medium))
                    .foregroundStyle(Color.ksWarning)
            }
            if appState.queuedApprovalCount > 1 {
                Text("另有 \(appState.queuedApprovalCount - 1) 个请求等待审批")
                    .font(.ksDetail).foregroundStyle(Color.ksMuted)
            }
            switch caller.signingPurpose == .sshLogin ? caller.requestKind : .unknown {
            case .gitPush, .gitFetch, .gitTest, .git:
                if !caller.targetDetail.isEmpty {
                    let repo = caller.targetDetail.hasPrefix("仓库：") ? String(caller.targetDetail.dropFirst(3)) : caller.targetDetail
                    summaryField("仓库", value: repo)
                }
                if let route = caller.matchedGitRoute, !route.isEmpty {
                    summaryField("路径路由", value: route, note: "自动选键")
                }
                if !caller.targetHost.isEmpty {
                    summaryField("Git 目标", value: caller.targetHost, note: "来自命令行")
                }
            case .login, .remoteCommand, .transfer:
                if let host = configuredHost {
                    summaryField("主机别名", value: host.alias, note: "本地 SSH 配置")
                    let port = caller.requestedPort ?? host.port
                    let user = caller.signingUser ?? host.user
                    let address = host.hostName.contains(":") ? "[\(host.hostName)]" : host.hostName
                    summaryField("配置中的登录地址", value: "\(user)@\(address):\(port)")
                } else if !caller.targetHost.isEmpty {
                    summaryField("SSH 目标", value: caller.targetHost, note: "来自命令行")
                }
            case .unknown:
                if caller.signingPurpose == .sshLogin, !caller.targetHost.isEmpty {
                    summaryField("SSH 目标", value: caller.targetHost, note: "来自命令行")
                }
            }

            Divider()
            ApprovalValue(label: "签名密钥") {
                HStack(spacing: 7) {
                    Text(verbatim: request.keyName)
                        .font(.ksLabel)
                    Text(request.keyAlgorithm)
                        .font(.ksDetail)
                        .foregroundStyle(Color.ksMuted)
                }
                .lineLimit(2)
            }

            if !caller.boundHostKeyFingerprint.isEmpty {
                ApprovalValue(label: "主机校验") {
                    VStack(alignment: .leading, spacing: 3) {
                        Label("会话已绑定主机密钥", systemImage: "checkmark.shield")
                        Text(verbatim: caller.boundHostKeyFingerprint).font(.ksMono).textSelection(.enabled)
                    }
                    .font(.ksBody)
                    .foregroundStyle(Color.ksSuccess)
                }
            }
        }
        .padding(13)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.ksCanvas, in: RoundedRectangle(cornerRadius: 8))
        .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(Color.ksLine).allowsHitTesting(false) }
    }

    private var technicalDetails: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !caller.boundHostKeyFingerprint.isEmpty {
                summaryField("会话主机密钥指纹", value: caller.boundHostKeyFingerprint, limit: nil)
            }
            if configuredHost != nil, !caller.targetHost.isEmpty {
                summaryField("原始目标 · 来自命令行", value: caller.targetHost, limit: nil)
            }
            if !caller.targetDetail.isEmpty {
                summaryField("操作详情", value: caller.targetDetail, limit: nil)
            }
            summaryField("发起进程链", value: caller.chainDescription, limit: nil)
            if !caller.commandLine.isEmpty {
                summaryField("完整命令", value: caller.commandLine, limit: nil)
            }
            summaryField("所用密钥的 SHA-256 指纹", value: request.keyFingerprint, limit: nil)
        }
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func summaryField(_ title: String, value: String, note: String? = nil, limit: Int? = 2) -> some View {
        ApprovalValue(label: title) {
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: value)
                    .font(.ksMono)
                    .foregroundStyle(Color.ksInk)
                    .lineLimit(limit)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                if let note {
                    Text(note).font(.ksDetail).foregroundStyle(Color.ksMuted)
                }
            }
        }
    }
}

/// "请求详情" section of an approval prompt. Replaces `DisclosureGroup`, whose built-in animation changes the panel's
/// height on every frame; on macOS 27 that made AppKit abort in constraint updates. This resizes the panel once, and
/// the fixed height keeps long selectable text out of the panel's own sizing.
struct ApprovalDetails<Content: View>: View {
    let height: CGFloat
    @ViewBuilder let content: Content
    @State private var expanded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Button { expanded.toggle() } label: {
                HStack(spacing: 6) {
                    Image(systemName: expanded ? "chevron.down" : "chevron.right")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(Color.ksMuted)
                        .frame(width: 14, height: 14)
                        .accessibilityHidden(true)
                    Text("请求详情")
                        .foregroundStyle(Color.ksInk)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            }
            .buttonStyle(WorkspaceSelectionStyle(selected: false))
            .padding(.horizontal, -8)
            .accessibilityValue(expanded ? "已展开" : "已收起")
            if expanded {
                ScrollView { content }.frame(height: height)
            }
        }
        .font(.ksDetail)
        .transaction { $0.animation = nil }
    }
}

extension AgentCallerInfo {
    /// The source app's name for a heading. It is the folder name of an unverified `.app`, so keep it from filling the
    /// heading or breaking lines.
    var displaySource: String? {
        guard let sourceApplication else { return nil }
        let name = sourceApplication.components(separatedBy: .newlines).joined(separator: " ")
        return name.count > 24 ? name.prefix(24) + "…" : name
    }
}

struct ApprovalSourceValue: View {
    let caller: AgentCallerInfo

    var body: some View {
        ApprovalValue(label: "来源应用") {
            HStack(alignment: .top, spacing: 8) {
                SigningSourceIcon(name: caller.sourceApplication ?? caller.processName, size: 28)
                VStack(alignment: .leading, spacing: 3) {
                    Text(verbatim: caller.sourceApplication ?? "未识别").font(.ksLabel).foregroundStyle(Color.ksInk)
                        .lineLimit(2).truncationMode(.middle)
                    Text("来自进程链，未经验证").font(.ksDetail).foregroundStyle(Color.ksWarning)
                }
            }
        }
    }
}

struct ApprovalValue<Value: View>: View {
    var label: String
    @ViewBuilder var value: Value

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.ksDetail)
                .foregroundStyle(Color.ksMuted)
                .frame(width: 86, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Seamless macOS menu-bar popover bubble with an integrated top caret pointing at the status bar icon.
struct PopoverBubbleShape: Shape {
    var cornerRadius: CGFloat = 14
    var arrowWidth: CGFloat = 22
    var arrowHeight: CGFloat = 9
    var arrowCenterX: CGFloat

    func path(in rect: CGRect) -> Path {
        let w = rect.width
        let h = rect.height
        let r = min(cornerRadius, min(w, h - arrowHeight) / 2)
        let top = arrowHeight
        let hw = arrowWidth / 2
        let minArrowX = r + hw + 6
        let maxArrowX = max(minArrowX, w - r - hw - 6)
        let ax = min(max(arrowCenterX, minArrowX), maxArrowX)

        var p = Path()
        p.move(to: CGPoint(x: r, y: top))

        // Lead-in to top caret with smooth base fillets and slightly softened apex
        p.addLine(to: CGPoint(x: ax - hw - 3, y: top))
        p.addQuadCurve(to: CGPoint(x: ax - hw + 2, y: top - 2.4), control: CGPoint(x: ax - hw, y: top))
        p.addLine(to: CGPoint(x: ax - 1.5, y: 1.4))
        p.addQuadCurve(to: CGPoint(x: ax + 1.5, y: 1.4), control: CGPoint(x: ax, y: 0))
        p.addLine(to: CGPoint(x: ax + hw - 2, y: top - 2.4))
        p.addQuadCurve(to: CGPoint(x: ax + hw + 3, y: top), control: CGPoint(x: ax + hw, y: top))

        // Top-right corner
        p.addLine(to: CGPoint(x: w - r, y: top))
        p.addArc(center: CGPoint(x: w - r, y: top + r), radius: r, startAngle: .degrees(-90), endAngle: .degrees(0), clockwise: false)

        // Bottom-right corner
        p.addLine(to: CGPoint(x: w, y: h - r))
        p.addArc(center: CGPoint(x: w - r, y: h - r), radius: r, startAngle: .degrees(0), endAngle: .degrees(90), clockwise: false)

        // Bottom-left corner
        p.addLine(to: CGPoint(x: r, y: h))
        p.addArc(center: CGPoint(x: r, y: h - r), radius: r, startAngle: .degrees(90), endAngle: .degrees(180), clockwise: false)

        // Top-left corner
        p.addLine(to: CGPoint(x: 0, y: top + r))
        p.addArc(center: CGPoint(x: r, y: top + r), radius: r, startAngle: .degrees(180), endAngle: .degrees(270), clockwise: false)

        p.closeSubpath()
        return p
    }
}

// MARK: - Unlock on Demand

/// Master-password prompt, either for a local ssh/git client waiting on the locked vault (the agent holds its
/// request meanwhile, so the original command continues after unlock) or opened from the menu bar (`request` nil).
struct AgentUnlockPrompt: View {
    let request: AgentUnlockRequest?
    let appState: AppState
    var arrowCenterX: CGFloat
    let onDecline: () -> Void
    @State private var password = ""
    @FocusState private var passwordFocused: Bool

    private static let quietMinutes = SSHAgentCoordinator.defaultUnlockDeclineQuietPeriod.components.seconds / 60

    /// Read live: the panel is reused when the waiting client goes away, so `request` alone would go stale.
    private var endedRequest: AgentUnlockRequest? {
        if case let .ended(request) = appState.unlockPrompt { return request }
        return nil
    }

    private var headerDetail: String {
        if let endedRequest { return "「\(endedRequest.source)」的请求已结束" }
        return request.map { "「\($0.source)」正在请求使用保险库中的密钥" } ?? "输入主密码以使用保险库中的密钥"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .top, spacing: 8) {
                WorkspaceSheetHeader(title: "解锁 KeySentry", icon: "lock", detail: headerDetail)
                Spacer(minLength: 4)
                Button(action: onDecline) {
                    Image(systemName: "xmark")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(Color.ksMuted)
                        .frame(width: 22, height: 22)
                        .background(Color.ksInset.opacity(0.75), in: Circle())
                }
                .buttonStyle(.plain)
                .help("暂不解锁")
            }

            if endedRequest != nil {
                Label("原命令已超时或被取消。解锁后，请重新执行该命令。", systemImage: "clock.arrow.circlepath")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksWarning)
                    .fixedSize(horizontal: false, vertical: true)
            } else if let request {
                Text("解锁后请求会自动继续。选择「暂不解锁」后，\(Self.quietMinutes) 分钟内来自此应用的请求会直接失败，不再询问；可在菜单栏恢复。")
                    .font(.ksDetail)
                    .foregroundStyle(Color.ksMuted)
                    .fixedSize(horizontal: false, vertical: true)
                Text(verbatim: request.callerChain)
                    .font(.ksMono)
                    .foregroundStyle(Color.ksMuted)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }

            SecureField("主密码", text: $password)
                .workspaceTextInput()
                .focused($passwordFocused)
                .onSubmit(unlock)
                .onChange(of: password) { _, value in appState.unlockPromptHasInput = !value.isEmpty }
                .accessibilityLabel("主密码")
            if let error = appState.gateError {
                WorkspaceErrorLabel(message: error)
            }

            HStack(spacing: 8) {
                Spacer()
                Button("暂不解锁", action: onDecline)
                    .buttonStyle(WorkspaceButtonStyle())
                    .keyboardShortcut(.cancelAction)
                if appState.canOfferTouchIDUnlock {
                    Button("Touch ID", systemImage: "touchid", action: unlockWithTouchID)
                        .buttonStyle(WorkspaceButtonStyle())
                        .disabled(appState.isBusy)
                }
                Button(action: unlock) {
                    // Argon2id takes about a second; without feedback the greyed-out button reads as a hang.
                    HStack(spacing: 6) {
                        if appState.isBusy { ProgressView().controlSize(.small) }
                        Text(appState.isBusy ? "正在解锁…" : "解锁")
                    }
                }
                .buttonStyle(WorkspaceButtonStyle(kind: .primary))
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || appState.isBusy)
            }
        }
        .padding(18)
        .padding(.top, 9)
        .frame(width: 430)
        .background(
            PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX)
                .fill(Color.ksSurface)
        )
        .overlay(
            PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX)
                .stroke(Color.ksLine.opacity(0.95), lineWidth: 1)
        )
        .clipShape(PopoverBubbleShape(cornerRadius: 14, arrowWidth: 22, arrowHeight: 9, arrowCenterX: arrowCenterX))
        .onAppear {
            passwordFocused = true
            // A client is waiting: go straight to Touch ID, like the password prompt it replaces. Cancelling the
            // system sheet leaves this panel with the password field focused.
            if request != nil, endedRequest == nil { unlockWithTouchID() }
        }
    }

    private func unlockWithTouchID() {
        let reason = request.map { "解锁 KeySentry，供「\($0.source)」使用保险库中的密钥" } ?? "解锁 KeySentry 保险库"
        Task { await appState.unlockVaultWithTouchID(reason: reason) }
    }

    private func unlock() {
        guard !password.isEmpty, !appState.isBusy else { return }
        let input = password
        password = ""
        // On success the agent answers every waiting client and withdraws this prompt; a wrong password shows gateError.
        Task { await appState.unlockVault(masterPassword: input) }
    }
}
