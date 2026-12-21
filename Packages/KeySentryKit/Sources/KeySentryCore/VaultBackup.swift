import Foundation

public struct BackupImportReport: Sendable {
    public internal(set) var addedKeys = 0
    public internal(set) var addedHosts = 0
    public internal(set) var duplicateKeys: [String] = []
    public internal(set) var duplicateHosts: [String] = []
    public internal(set) var failedKeys: [String] = []
    public internal(set) var failedHosts: [String] = []
    public internal(set) var notes: [String] = []
    public internal(set) var addedAgeIdentities = 0
    public internal(set) var duplicateAgeIdentities: [String] = []
    public internal(set) var failedAgeIdentities: [String] = []

    public var summary: String {
        let base = "密钥：成功 \(addedKeys)，重复 \(duplicateKeys.count)，失败 \(failedKeys.count)；主机：成功 \(addedHosts)，重复 \(duplicateHosts.count)，失败 \(failedHosts.count)"
        let ageTotal = addedAgeIdentities + duplicateAgeIdentities.count + failedAgeIdentities.count
        guard ageTotal > 0 else { return base }
        return base + "；age 密钥：成功 \(addedAgeIdentities)，重复 \(duplicateAgeIdentities.count)，失败 \(failedAgeIdentities.count)"
    }

    public var details: [String] {
        failedKeys.map { "密钥失败 · " + $0 } + failedHosts.map { "主机失败 · " + $0 }
            + failedAgeIdentities.map { "age 密钥失败 · " + $0 }
            + duplicateKeys.map { "重复密钥 · " + $0 } + duplicateHosts.map { "重复主机 · " + $0 }
            + duplicateAgeIdentities.map { "重复 age 密钥 · " + $0 } + notes
    }
}
