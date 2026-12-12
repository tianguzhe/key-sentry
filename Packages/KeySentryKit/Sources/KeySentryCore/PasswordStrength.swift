import Foundation

/// Advisory strength rating for the master password and backup passwords.
///
/// Without biometric unlock the master password is the vault's only secret, and anyone holding `vault.ks` can
/// attack it offline. Argon2id makes each guess expensive, but a password from a common list or a keyboard walk
/// falls to a handful of guesses regardless. This rates guessability only; it never blocks a password the vault
/// accepts (the hard rule stays "at least 8 characters"), so users who know what they are doing are not overruled.
///
/// Deliberately heuristic and dependency-free: it catches the patterns attackers try first (common words,
/// sequences, repeats, one character class) rather than estimating entropy precisely.
public struct PasswordStrength: Sendable, Equatable {
    public enum Level: Int, Sendable, Comparable {
        case tooShort, weak, fair, strong

        public static func < (lhs: Level, rhs: Level) -> Bool { lhs.rawValue < rhs.rawValue }
    }

    public let level: Level
    /// One short sentence in Chinese explaining the rating, suitable for display under the field.
    public let hint: String

    public static let minimumLength = 8
    static let strongLength = 12

    private static let advice = "建议使用 12 位以上，或由几个词组成的短语。"

    /// Lowercased passwords that appear at the top of every leaked-password list. Matched after stripping trailing
    /// digits and symbols, so "Password1!" counts too.
    private static let common: Set<String> = [
        "password", "passw0rd", "iloveyou", "admin", "administrator", "welcome", "letmein", "qwerty", "monkey",
        "dragon", "master", "sunshine", "princess", "football", "baseball", "superman", "trustno1", "abc123",
        "keysentry", "changeme", "secret", "woaini", "nihao",
    ]
    private static let keyboardRows = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "1qaz2wsx", "qazwsxedc"]

    public static func evaluate(_ password: String) -> PasswordStrength {
        let length = password.count
        guard length >= minimumLength else {
            return PasswordStrength(level: .tooShort, hint: "至少需要 \(minimumLength) 位。")
        }
        if let reason = guessablePattern(password) {
            return PasswordStrength(level: .weak, hint: "\(reason)，容易被猜到。\(advice)")
        }
        let classes = characterClassCount(password)
        if length >= strongLength {
            return PasswordStrength(level: .strong, hint: "强度良好。")
        }
        if classes < 2 {
            return PasswordStrength(level: .weak, hint: "只用了一种字符且较短，容易被猜到。\(advice)")
        }
        return PasswordStrength(level: .fair, hint: "可以使用；再长一些（12 位以上）会更安全。")
    }

    /// Returns why the password follows a pattern attackers try first, or nil.
    private static func guessablePattern(_ password: String) -> String? {
        let lower = password.lowercased()
        if Set(lower).count <= 2 { return "重复的字符太多" }
        // "Password1!", "abcdefgh1": judge the stem people actually chose; keep the whole string if it is all digits.
        let stem = String(lower.reversed().drop(while: { $0.isNumber || $0.isPunctuation || $0.isSymbol }).reversed())
        let core = stem.count >= 4 ? stem : lower
        if common.contains(core) { return "这是常见密码" }
        if isSequence(core) { return "是连续的字母或数字" }
        if keyboardRows.contains(where: { $0.contains(core) || core.contains($0) }) { return "是键盘上相邻的按键" }
        return nil
    }

    /// "12345678", "abcdefgh", "87654321": every step moves by the same ±1.
    private static func isSequence(_ text: String) -> Bool {
        let scalars = text.unicodeScalars.map { Int($0.value) }
        guard scalars.count >= 4 else { return false }
        let steps = zip(scalars.dropFirst(), scalars).map { $0 - $1 }
        return steps.allSatisfy { $0 == 1 } || steps.allSatisfy { $0 == -1 }
    }

    /// Lowercase, uppercase, digits, ASCII symbols/space, and anything else (e.g. CJK) as its own class.
    private static func characterClassCount(_ password: String) -> Int {
        var classes = Set<Int>()
        for scalar in password.unicodeScalars {
            switch scalar.value {
            case 0x61 ... 0x7A: classes.insert(0)
            case 0x41 ... 0x5A: classes.insert(1)
            case 0x30 ... 0x39: classes.insert(2)
            case 0x20 ... 0x7E: classes.insert(3)
            default: classes.insert(4)
            }
        }
        return classes.count
    }
}
