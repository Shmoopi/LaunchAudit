import XCTest
@testable import LaunchAudit

final class ProcessRunnerTests: XCTestCase {

    private func shell(_ command: String, timeout: TimeInterval = 10) async throws -> String {
        try await ProcessRunner.shared.run("/bin/sh", arguments: ["-c", command], timeout: timeout)
    }

    func testReturnsOutputLargerThanAPipeBuffer() async throws {
        let output = try await shell("/usr/bin/yes | /usr/bin/head -c 1000000")
        XCTAssertEqual(output.count, 1_000_000)
    }

    func testReportsExitStatusAndStderr() async {
        do {
            _ = try await shell("echo oops >&2; exit 3")
            XCTFail("should throw")
        } catch ProcessRunnerError.nonZeroExit(let status, let stderr) {
            XCTAssertEqual(status, 3)
            XCTAssertEqual(stderr, "oops\n")
        } catch {
            XCTFail("unexpected: \(error)")
        }
    }

    func testMissingExecutableThrows() async {
        do {
            _ = try await ProcessRunner.shared.run("/nonexistent/tool")
            XCTFail("should throw")
        } catch {}
    }

    /// The timer was cancelled when the shell exited, and the call then waited for
    /// the background child to let go of the pipe.
    func testBackgroundChildHoldingThePipeDoesNotOutlastTheTimeout() async {
        let start = Date()
        do {
            _ = try await shell("sleep 15 & echo hi", timeout: 1)
            XCTFail("should time out")
        } catch ProcessRunnerError.timeout {
        } catch {
            XCTFail("unexpected: \(error)")
        }
        XCTAssertLessThan(Date().timeIntervalSince(start), 8)
    }

    func testProcessIgnoringTerminationIsKilled() async throws {
        let marker = "launchaudit-\(UUID().uuidString)"
        do {
            _ = try await shell("trap '' TERM; while :; do sleep 0.2; done # \(marker)", timeout: 0.5)
            XCTFail("should time out")
        } catch ProcessRunnerError.timeout {}

        // Gone within the grace period, plus slack for a loaded machine.
        for _ in 0..<80 {
            let listing = try await ProcessRunner.shared.run("/bin/ps", arguments: ["-axo", "command="])
            if !listing.contains(marker) { return }
            try await Task.sleep(for: .milliseconds(100))
        }
        XCTFail("the process survived SIGKILL escalation")
    }

    func testCancellationStopsTheProcess() async {
        let task = Task { try await ProcessRunner.shared.run("/bin/sleep", arguments: ["15"]) }
        try? await Task.sleep(for: .milliseconds(100))
        let start = Date()
        task.cancel()
        let result = await task.result
        XCTAssertLessThan(Date().timeIntervalSince(start), 5)
        if case .success = result { XCTFail("should have been cancelled") }
    }

    /// An actor method alone lets the next caller in while the first awaits.
    func testGateRunsOneCommandAtATime() async throws {
        actor Meter {
            var active = 0
            var peak = 0
            func enter() { active += 1; peak = max(peak, active) }
            func leave() { active -= 1 }
        }
        struct Failure: Error {}
        let gate = SerialCommandGate()
        let meter = Meter()
        await withTaskGroup(of: Void.self) { group in
            for index in 0..<6 {
                group.addTask {
                    _ = try? await gate.run {
                        await meter.enter()
                        try? await Task.sleep(for: .milliseconds(20))
                        await meter.leave()
                        // A failure must not block the commands behind it.
                        if index == 2 { throw Failure() }
                    }
                }
            }
        }
        let peak = await meter.peak
        XCTAssertEqual(peak, 1)
    }
}
