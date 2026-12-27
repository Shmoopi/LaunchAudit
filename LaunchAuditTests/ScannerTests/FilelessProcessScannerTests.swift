import XCTest
@testable import LaunchAudit

final class FilelessProcessScannerTests: XCTestCase {

    private typealias Scanner = FilelessProcessScanner

    func testParsesPaddedColumnsAndPathsWithSpaces() {
        let rows = Scanner.parseProcessList("""
            1 root             /sbin/launchd
          295 alice            /Applications/My App.app/Contents/MacOS/My App
        42648 alice            ./evil

        """)
        XCTAssertEqual(rows, [
            .init(pid: 1, user: "root", command: "/sbin/launchd"),
            .init(pid: 295, user: "alice",
                  command: "/Applications/My App.app/Contents/MacOS/My App"),
            .init(pid: 42648, user: "alice", command: "./evil"),
        ])
    }

    func testDeletedBinaryIsMissing() {
        let gone: (String) -> Int32 = { _ in ENOENT }
        for command in ["/tmp/evil", "./evil", ""] {
            XCTAssertEqual(
                Scanner.verdict(kernelPath: .failed(errno: ENOENT), command: command, lstatErrno: gone),
                .missing
            )
        }
    }

    func testReplacedBinaryIsReportedAsSuch() {
        let verdict = Scanner.verdict(
            kernelPath: .failed(errno: ENOENT), command: "/opt/tool", lstatErrno: { _ in 0 }
        )
        XCTAssertEqual(verdict, .replaced)
        let item = Scanner().makeItem(pid: 9, user: "a", command: "/opt/tool", verdict: verdict)
        XCTAssertNil(item.executablePath, "the new file must not vouch for the old code")
    }

    func testUnsearchableDirectoryIsNotAFinding() {
        // `fileExists` is false on EACCES, which flagged root's processes.
        XCTAssertEqual(
            Scanner.verdict(kernelPath: .failed(errno: EPERM), command: "/private/var/root/tool",
                            lstatErrno: { _ in EACCES }),
            .backed
        )
        XCTAssertEqual(
            Scanner.verdict(kernelPath: .path("/private/var/root/tool"),
                            command: "/private/var/root/tool", lstatErrno: { _ in EACCES }),
            .backed
        )
    }

    func testExitedProcessIsNotAFinding() {
        XCTAssertEqual(
            Scanner.verdict(kernelPath: .failed(errno: ESRCH), command: "sh", lstatErrno: { _ in 0 }),
            .backed
        )
    }

    func testLiveProcessHasAKernelPath() {
        guard case .path(let path) = Scanner.kernelPath(forPID: getpid()) else {
            return XCTFail("the test process is on disk")
        }
        XCTAssertTrue(path.hasPrefix("/"))
    }
}
