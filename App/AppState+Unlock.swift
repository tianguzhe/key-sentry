import AppKit
import Foundation
import KeySentryAgent
import KeySentryAudit
import KeySentryCore
import Observation
import ServiceManagement
import SwiftUI
import UserNotifications

@MainActor
extension AppState {
    // MARK: - Unlock on Demand

    static let ownApplicationName = Bundle.main.bundleURL.deletingPathExtension().lastPathComponent

    func presentUnlockRequest(_ request: AgentUnlockRequest?) {
        // No vault to unlock yet, or our own tooling (e.g. the self-check's `ssh-add -l`): answer the waiting client
        // now instead of prompting. A spoofed name can only suppress a prompt, never cause one.
        if let request, !isInitialized || request.source == Self.ownApplicationName {
            Task { await agentServer.coordinator.declineUnlock(request.id) }
            return
        }
        if let request {
            // An unlock racing the prompt is already answered by the agent; never prompt while unlocked.
            guard !isUnlocked else { return }
            gateError = nil
            setUnlockPrompt(.agent(request))
        } else if case let .agent(request) = unlockPrompt {
            // Closing the panel under the user's fingers loses what they typed and hides why; keep it as a plain
            // unlock instead. Nothing waits on it any more, so the command has to be run again afterwards.
            setUnlockPrompt(unlockPromptHasInput ? .ended(request) : nil)
        }
    }

    /// Opens the unlock panel without a waiting client (menu bar "解锁…").
    public func showUnlockPrompt() {
        guard isInitialized, !isUnlocked else { return }
        if unlockPrompt == nil { gateError = nil }
        setUnlockPrompt(unlockPrompt ?? .manual(UUID()))
    }

    /// The user closed the panel. For a waiting client that means "not now": the clients fail as locked and that
    /// app is not prompted again for a while.
    public func dismissUnlockPrompt(_ id: UUID) {
        guard let prompt = unlockPrompt, prompt.id == id else { return }
        setUnlockPrompt(nil)
        if case let .agent(request) = prompt {
            Task { await agentServer.coordinator.declineUnlock(request.id) }
        }
    }

    func setUnlockPrompt(_ prompt: UnlockPrompt?) {
        if prompt == nil { unlockPromptHasInput = false }
        unlockPrompt = prompt
        onUnlockPromptChanged?(prompt)
    }
}
