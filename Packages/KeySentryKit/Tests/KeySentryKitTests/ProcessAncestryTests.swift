@testable import KeySentryAgent
import XCTest

/// Drives `ProcessInspector.ancestry` with a fake process table (pid → parent, name, path).
final class ProcessAncestryTests: XCTestCase {
    private typealias Process = (parent: Int32, name: String, path: String)

    private func walk(from pid: Int32, in table: [Int32: Process]) -> (chain: [String], classificationCount: Int, sourceApplication: String?) {
        let leaf = table[pid]!
        return ProcessInspector.ancestry(
            of: pid, name: leaf.name, path: leaf.path,
            parentOf: { table[$0]?.parent ?? 1 },
            describe: { (table[$0]?.name ?? "", table[$0]?.path ?? "") }
        )
    }

    /// `git pull` runs `git fetch` as a child, so the terminal app sits five parents above ssh.
    func testGitPullInTerminalFindsAppBeyondClassificationWindow() {
        let table: [Int32: Process] = [
            60: (50, "ssh", "/usr/bin/ssh"),
            50: (40, "git", "/usr/bin/git"),
            40: (30, "git", "/usr/bin/git"),
            30: (20, "zsh", "/bin/zsh"),
            20: (10, "login", "/usr/bin/login"),
            10: (5, "ghostty", "/Applications/Ghostty.app/Contents/MacOS/ghostty"),
            5: (1, "launchd-child", "/sbin/whatever"),
        ]
        let result = walk(from: 60, in: table)
        XCTAssertEqual(result.sourceApplication, "Ghostty")
        // Stops at the app instead of continuing to the root.
        XCTAssertEqual(result.chain, ["ssh", "git", "git", "zsh", "login", "ghostty"])
        // Classification still sees only the original four parents.
        XCTAssertEqual(result.classificationCount, 5)
    }

    /// Once an app is found within the classification window, the walk keeps its old fixed depth.
    func testAppFoundEarlyKeepsFixedDepth() {
        let table: [Int32: Process] = [
            60: (50, "ssh", "/usr/bin/ssh"),
            50: (40, "git", "/usr/bin/git"),
            40: (30, "Codex", "/Applications/Codex.app/Contents/MacOS/Codex"),
            30: (20, "ChatGPT", "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT"),
            20: (10, "a", "/bin/a"),
            10: (5, "b", "/bin/b"),
            5: (1, "c", "/bin/c"),
        ]
        let result = walk(from: 60, in: table)
        XCTAssertEqual(result.sourceApplication, "Codex")
        XCTAssertEqual(result.chain, ["ssh", "git", "Codex", "ChatGPT", "a"])
    }

    /// Without any app (e.g. a launchd job), the search is bounded.
    func testSearchWithoutAppIsBounded() {
        var table: [Int32: Process] = [:]
        for pid in Int32(2) ... 40 { table[pid] = (pid - 1, "p\(pid)", "/bin/p\(pid)") }
        let result = walk(from: 40, in: table)
        XCTAssertNil(result.sourceApplication)
        XCTAssertEqual(result.chain.count, 1 + ProcessInspector.sourceApplicationSearchDepth)
    }

    /// A process that is its own parent must not loop forever.
    func testSelfParentStops() {
        let table: [Int32: Process] = [
            9: (8, "ssh", "/usr/bin/ssh"),
            8: (8, "weird", "/bin/weird"),
        ]
        XCTAssertEqual(walk(from: 9, in: table).chain, ["ssh", "weird"])
    }

    /// A nameless (already exited) parent inside the window must not pull a far ancestor into classification.
    func testClassificationWindowCountsHopsNotNames() {
        let table: [Int32: Process] = [
            60: (50, "ssh", "/usr/bin/ssh"),
            50: (40, "", ""),
            40: (30, "zsh", "/bin/zsh"),
            30: (20, "login", "/usr/bin/login"),
            20: (10, "launcher", "/usr/local/bin/launcher"),
            10: (5, "rsync", "/usr/bin/rsync"),
            5: (1, "Host", "/Applications/Host.app/Contents/MacOS/Host"),
        ]
        let result = walk(from: 60, in: table)
        XCTAssertEqual(result.chain, ["ssh", "zsh", "login", "launcher", "rsync", "Host"])
        XCTAssertEqual(Array(result.chain.prefix(result.classificationCount)), ["ssh", "zsh", "login", "launcher"])
        XCTAssertEqual(result.sourceApplication, "Host")
    }
}
