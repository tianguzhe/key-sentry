import Foundation
import KeySentryAgent

/// Unified user decision for any approval prompt in the FIFO queue.
public enum ApprovalDecision: Sendable, Equatable {
    case approveOnce
    case approveForMinutes(Int)
    case deny
    case timedOut

    public init(_ outcome: SigningApprovalOutcome) {
        switch outcome {
        case .approveOnce: self = .approveOnce
        case let .approveForMinutes(minutes): self = .approveForMinutes(minutes)
        case .deny: self = .deny
        case .timedOut: self = .timedOut
        }
    }

    public var signingOutcome: SigningApprovalOutcome {
        switch self {
        case .approveOnce: .approveOnce
        case let .approveForMinutes(minutes): .approveForMinutes(minutes)
        case .deny: .deny
        case .timedOut: .timedOut
        }
    }
}

/// Unified prompt item managed by `AppState.approvalQueue` and `SigningApprovalPanelController`.
///
/// New capability domains (HTTP credential broker, SSH CA certificate issuance, remote Passkey) add cases here
/// so they automatically inherit the FIFO queue, 60-second expiry display, deny-all on lock/sleep/quit, and
/// no-Return-to-approve panel chrome.
public enum ApprovalRequest: Sendable, Identifiable {
    case sshSigning(SigningApprovalRequest)
    case ageDecrypt(AgeDecryptApprovalRequest)

    public var id: UUID {
        switch self {
        case let .sshSigning(request): request.id
        case let .ageDecrypt(request): request.id
        }
    }

    public var expiresAt: Date? {
        switch self {
        case let .sshSigning(request): request.expiresAt
        case let .ageDecrypt(request): request.expiresAt
        }
    }

    /// Short line shown in the menu bar popover while this request is waiting.
    public var menuBarSummary: String {
        switch self {
        case let .sshSigning(request): request.keyName
        case let .ageDecrypt(request): "age 解密 · \(request.identityName)"
        }
    }

    /// Local peer PID if the request originated from a local process on this Mac.
    public var callerPID: Int32? {
        switch self {
        case let .sshSigning(request): request.caller.pid > 0 ? request.caller.pid : nil
        case let .ageDecrypt(request): request.caller.pid > 0 ? request.caller.pid : nil
        }
    }

    public var sshSigningRequest: SigningApprovalRequest? {
        if case let .sshSigning(request) = self { return request }
        return nil
    }
}
