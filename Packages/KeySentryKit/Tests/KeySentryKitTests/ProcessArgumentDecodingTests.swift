@testable import KeySentryCore
import XCTest

final class ProcessArgumentDecodingTests: XCTestCase {
    func testOnlyCompleteArgumentsAreUsed() {
        let header = withUnsafeBytes(of: Int32(3)) { Array($0) }
        let prefix = header + Array("/usr/bin/ssh\0\0ssh\0git@host\0".utf8)
        let args = prefix + Array("git-upload-pack 'org/app.git'\0".utf8)
        let env = Array("NAME=value\0".utf8)
        let complete = args + env
        XCTAssertEqual(LocalProcessInspector.parseArguments(complete, size: complete.count),
                       ["ssh", "git@host", "git-upload-pack 'org/app.git'"])
        XCTAssertTrue(LocalProcessInspector.parseArguments(complete, size: args.count - 1).isEmpty)
        XCTAssertTrue(LocalProcessInspector.parseArguments(complete, size: prefix.count).isEmpty)
        let invalid = prefix + [0xFF, 0] + env
        XCTAssertTrue(LocalProcessInspector.parseArguments(invalid, size: invalid.count).isEmpty)
    }
}
