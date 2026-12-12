import AppKit
import CryptoKit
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

// MARK: - Touch ID Unlock

@MainActor
extension AppState {
    /// Shows the Touch ID sheet and unlocks with the recovered vault key. Cancelling is silent so the user can fall
    /// back to the password field; any other failure is reported where the password error would be.
    func unlockVaultWithTouchID(reason: String) async {
        guard canOfferTouchIDUnlock, !isUnlocked, !isBusy else { return }
        gateError = nil
        let key: SymmetricKey
        do {
            let wrap = try await store.biometricUnlockWrap()
            key = try await wrap.unwrap(reason: reason)
        } catch BiometricUnlockError.cancelled {
            return
        } catch {
            if case BiometricUnlockError.invalidated = error {
                // A fingerprint change voids the enclave key for good; keeping the wrap would fail every time.
                do { try await store.disableBiometricUnlock() } catch { gateError = error.localizedDescription }
            }
            isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
            if gateError == nil { gateError = error.localizedDescription }
            return
        }
        // The password may have been typed while the Touch ID sheet was up.
        guard !isUnlocked else { return }
        await unlockVault(usingMasterPassword: false) { [store] in try await store.unlock(biometricKey: key) }
        isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
    }

    /// - Returns: An error message for the enable sheet, or nil on success.
    func enableTouchIDUnlock(masterPassword: String) async -> String? {
        guard isUnlocked else { return VaultError.locked.localizedDescription }
        return await withBusy {
            do {
                try await store.enableBiometricUnlock(masterPassword: masterPassword)
                isTouchIDUnlockEnabled = true
                masterPasswordVerifiedThisLaunch = true
                statusBanner = "已开启 Touch ID 解锁。每次启动 KeySentry 后，首次解锁仍需输入主密码。"
                return nil
            } catch {
                return error.localizedDescription
            }
        }
    }

    func disableTouchIDUnlock() async {
        do {
            try await store.disableBiometricUnlock()
            statusBanner = "已关闭 Touch ID 解锁"
        } catch {
            errorBanner = error.localizedDescription
        }
        isTouchIDUnlockEnabled = await store.isBiometricUnlockEnabled
    }
}
