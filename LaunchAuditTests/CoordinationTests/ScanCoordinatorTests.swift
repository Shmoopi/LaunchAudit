import XCTest
@testable import LaunchAudit

/// Tests for scan orchestration.
///
/// These use **injected fake scanners** rather than running all 36 against the live
/// machine. The previous versions asserted things that could not fail
/// (`scanDuration > 0`, `slowest.count <= 5` on a `prefix(5)`, that `sorted` sorts)
/// and paid a full real scan three times over to do it — which also made them the
/// most likely source of spurious CI failures.
@MainActor
final class ScanCoordinatorTests: XCTestCase {

    // MARK: - Fakes

    private struct FakeScanner: PersistenceScanner {
        let category: PersistenceCategory
        var requiresPrivilege = false
        var scanPaths: [String] { [] }
        var itemNames: [String] = []
        var errors: [ScanError] = []
        var delay: Duration = .zero
        var thrownError: Error?

        func scan() async throws -> ScanOutcome {
            if delay > .zero { try? await Task.sleep(for: delay) }
            if let thrownError { throw thrownError }
            return ScanOutcome(
                items: itemNames.map {
                    PersistenceItem(category: category, name: $0)
                },
                errors: errors
            )
        }
    }

    private struct HangingScanner: PersistenceScanner {
        let category: PersistenceCategory
        let requiresPrivilege = false
        var scanPaths: [String] { [] }

        func scan() async throws -> ScanOutcome {
            // Simulates a blocking read on a FIFO or a stalled subprocess.
            try? await Task.sleep(for: .seconds(600))
            return .empty
        }
    }

    private struct FailingScanner: PersistenceScanner {
        let category: PersistenceCategory
        let requiresPrivilege = false
        var scanPaths: [String] { [] }

        struct Boom: Error, LocalizedError {
            var errorDescription: String? { "scanner exploded" }
        }

        func scan() async throws -> ScanOutcome { throw Boom() }
    }

    /// Depends on neither the network, the machine's name nor its software.
    private func makeCoordinator(
        _ scanners: [any PersistenceScanner],
        verification: @escaping ScanCoordinator.Verification = { _ in .unsigned }
    ) -> ScanCoordinator {
        ScanCoordinator(scanners: scanners, hostname: { "test-host" }, verification: verification)
    }

    /// Returns one item pointing at a real file.
    private struct ExecutableScanner: PersistenceScanner {
        var category: PersistenceCategory = .loginItems
        let requiresPrivilege = false
        var scanPaths: [String] { [] }
        let paths: [String]

        func scan() async throws -> ScanOutcome {
            ScanOutcome(items: paths.map {
                PersistenceItem(category: category, name: $0, configPath: "/x", executablePath: $0)
            })
        }
    }

    // MARK: - Aggregation

    func testAggregatesItemsAndErrorsFromEveryScanner() async {
        let coordinator = makeCoordinator([
            FakeScanner(category: .launchDaemons, itemNames: ["a", "b"]),
            FakeScanner(
                category: .cronJobs,
                itemNames: ["c"],
                errors: [ScanError(category: .cronJobs, message: "unreadable")]
            ),
        ])

        let result = await coordinator.performFullScan()

        XCTAssertEqual(result.items.count, 3)
        XCTAssertEqual(result.errors.count, 1)
        XCTAssertEqual(result.errors.first?.message, "unreadable")
    }

    /// The whole point of the error channel: an unreadable directory must be
    /// distinguishable from an empty one.
    func testScannerErrorsSurviveToTheResult() async {
        let coordinator = makeCoordinator([
            FakeScanner(
                category: .launchAgents,
                itemNames: [],
                errors: [ScanError(
                    category: .launchAgents,
                    path: "/Library/LaunchAgents",
                    message: "Permission denied",
                    isPermissionDenied: true
                )]
            ),
        ])

        let result = await coordinator.performFullScan()

        XCTAssertTrue(result.items.isEmpty)
        XCTAssertEqual(result.categoriesBlockedByPermissions, [.launchAgents])
        XCTAssertTrue(result.hasCoverageGaps)
    }

    func testThrowingScannerBecomesAnErrorNotACrash() async {
        let coordinator = makeCoordinator([
            FailingScanner(category: .pamModules),
            FakeScanner(category: .launchDaemons, itemNames: ["survivor"]),
        ])

        let result = await coordinator.performFullScan()

        // One scanner failing must not lose the others' results.
        XCTAssertEqual(result.items.map(\.name), ["survivor"])
        XCTAssertEqual(result.errors.count, 1)
        XCTAssertEqual(result.errors.first?.category, .pamModules)
    }

    // MARK: - Timeout isolation

    func testWedgedScannerTimesOutWithoutStallingTheScan() async {
        // An attacker who can plant a FIFO in $HOME could otherwise hang every
        // scan forever. One category degrades; the rest complete.
        let coordinator = makeCoordinator([
            HangingScanner(category: .shellProfiles),
            FakeScanner(category: .launchDaemons, itemNames: ["ok"]),
        ])

        let start = Date()
        let result = await coordinator.performFullScan(
            options: ScanOptions(perScannerTimeout: 1)
        )
        let elapsed = Date().timeIntervalSince(start)

        XCTAssertLessThan(elapsed, 20, "the hung scanner must not block the run")
        XCTAssertEqual(result.items.map(\.name), ["ok"])
        XCTAssertTrue(
            result.errors.contains { $0.category == .shellProfiles },
            "the timed-out category must be reported, not silently empty"
        )
    }

    // MARK: - Category scoping

    func testCategoryFilterRestrictsWhichScannersRun() async {
        // `--category` used to run all 36 scanners and filter afterwards.
        let coordinator = makeCoordinator([
            FakeScanner(category: .launchDaemons, itemNames: ["daemon"]),
            FakeScanner(category: .cronJobs, itemNames: ["cron"]),
        ])

        let result = await coordinator.performFullScan(
            options: ScanOptions(categories: [.cronJobs])
        )

        XCTAssertEqual(result.items.map(\.name), ["cron"])
        XCTAssertEqual(coordinator.progress.totalScanners, 1,
                       "only the requested category should have been scheduled")
    }

    // MARK: - Privilege reporting

    /// Privileged scanners must still be *run* when the process is unprivileged.
    ///
    /// The coordinator used to short-circuit them with a synthetic "requires root"
    /// error. That is why the privileged helper was unreachable from the GUI: the
    /// scanners that would have used it never executed. They now run and decide for
    /// themselves whether a route exists.
    func testPrivilegedScannerStillRunsWhenNotRoot() async throws {
        try XCTSkipIf(getuid() == 0, "this test describes the unprivileged case")

        let coordinator = makeCoordinator([
            FakeScanner(
                category: .backgroundTaskManagement,
                requiresPrivilege: true,
                itemNames: ["reached-via-helper"]
            ),
        ])

        let result = await coordinator.performFullScan()

        XCTAssertEqual(result.items.map(\.name), ["reached-via-helper"])
        XCTAssertTrue(result.errors.isEmpty,
                      "the coordinator must not invent a permission error for the scanner")
    }

    /// A privileged scanner that genuinely cannot proceed reports its own error.
    func testPrivilegedScannerReportsItsOwnCoverageGap() async {
        let coordinator = makeCoordinator([
            FakeScanner(
                category: .configurationProfiles,
                requiresPrivilege: true,
                itemNames: [],
                errors: [ScanError(
                    category: .configurationProfiles,
                    message: "needs root or an approved helper",
                    isPermissionDenied: true
                )]
            ),
        ])

        let result = await coordinator.performFullScan()

        XCTAssertTrue(result.items.isEmpty)
        XCTAssertEqual(result.categoriesBlockedByPermissions, [.configurationProfiles])
    }

    // MARK: - Reentrancy

    func testConcurrentScansDoNotInterleave() async {
        // Two scans on one coordinator used to interleave their progress counters,
        // and whichever finished first cleared `isScanning` while the other ran.
        let coordinator = makeCoordinator([
            FakeScanner(category: .launchDaemons, itemNames: ["a"], delay: .milliseconds(200)),
        ])

        async let first = coordinator.performFullScan()
        async let second = coordinator.performFullScan()
        let (one, two) = await (first, second)

        // The rejected call returns the existing result rather than starting a
        // second concurrent traversal.
        XCTAssertLessThanOrEqual(coordinator.progress.completedScanners,
                                 coordinator.progress.totalScanners,
                                 "progress must never exceed its own total")
        XCTAssertFalse(coordinator.isScanning)
        XCTAssertTrue(one.items.count == 1 || two.items.count == 1)
    }

    // MARK: - Progress reporting

    func testProgressReachesCompleteAndIsMonotonic() async {
        let coordinator = makeCoordinator([
            FakeScanner(category: .launchDaemons, itemNames: ["a"]),
            FakeScanner(category: .cronJobs, itemNames: ["b"]),
        ])

        _ = await coordinator.performFullScan()

        XCTAssertEqual(coordinator.progress.phase, .complete)
        XCTAssertEqual(coordinator.progress.fractionComplete, 1.0)
        XCTAssertEqual(coordinator.progress.completedScanners, 2)
    }

    /// The bar used to sit at a constant 0.9 through signature verification — the
    /// longest phase — and report 1.0 while risk analysis was still running.
    func testFractionCompleteIsHonestPerPhase() {
        var progress = ScanProgress(totalScanners: 10)

        progress.phase = .scanning
        progress.completedScanners = 5
        XCTAssertEqual(progress.fractionComplete, 0.35, accuracy: 0.001)

        progress.phase = .verifyingSignatures
        progress.verificationTotal = 100
        progress.verificationCompleted = 0
        let atStart = progress.fractionComplete
        progress.verificationCompleted = 50
        let atHalf = progress.fractionComplete
        progress.verificationCompleted = 100
        let atEnd = progress.fractionComplete
        XCTAssertLessThan(atStart, atHalf)
        XCTAssertLessThan(atHalf, atEnd)
        XCTAssertLessThan(atEnd, 1.0, "verification finishing is not the whole scan")

        progress.phase = .analyzingRisk
        progress.analysisTotal = 10
        progress.analysisCompleted = 5
        XCTAssertLessThan(progress.fractionComplete, 1.0,
                          "analysis in progress must not report 100%")

        progress.phase = .complete
        XCTAssertEqual(progress.fractionComplete, 1.0)
    }

    func testStatusTextNamesTheCurrentPhase() {
        var progress = ScanProgress(totalScanners: 4)
        progress.completedScanners = 2
        XCTAssertTrue(progress.statusText.contains("2/4"))

        progress.phase = .verifyingSignatures
        progress.verificationTotal = 20
        progress.verificationCompleted = 7
        XCTAssertTrue(progress.statusText.contains("7/20"),
                      "verification progress should be specific, not just 'Verifying…'")
    }

    // MARK: - Provenance

    func testResultRecordsWhetherItRanAsRoot() async {
        let coordinator = makeCoordinator([
            FakeScanner(category: .launchDaemons, itemNames: ["a"]),
        ])
        let result = await coordinator.performFullScan()

        XCTAssertEqual(result.ranAsRoot, getuid() == 0)
        XCTAssertEqual(result.schemaVersion, ScanResult.currentSchemaVersion)
        XCTAssertFalse(result.toolVersion.isEmpty)
    }

    func testHostnameIsInjected() async {
        let result = await makeCoordinator([]).performFullScan()
        XCTAssertEqual(result.hostname, "test-host")
    }

    // MARK: - Cancellation

    /// A cancelled scan returned its items unanalyzed, all labelled Medium, and
    /// claimed to have covered every category.
    func testCancelledScanIsAnalyzedAndMarkedPartial() async throws {
        let coordinator = makeCoordinator([
            ExecutableScanner(paths: ["/tmp/evil"]),
            HangingScanner(category: .cronJobs),
        ])
        let scan = Task { await coordinator.performFullScan() }
        while coordinator.progress.completedScanners < 1 {
            try await Task.sleep(for: .milliseconds(10))
        }
        let cancelled = Date()
        scan.cancel()
        let result = await scan.value

        XCTAssertLessThan(Date().timeIntervalSince(cancelled), 5,
                          "cancelling must not wait for the slowest scanner")
        XCTAssertTrue(result.isPartial)
        XCTAssertTrue(result.hasCoverageGaps)
        XCTAssertEqual(result.items.map(\.riskLevel), [.critical])
        XCTAssertEqual(result.scannedCategories, [.loginItems])
    }

    func testTimedOutScannerIsNotReportedAsCovered() async {
        let result = await makeCoordinator([
            HangingScanner(category: .shellProfiles),
            FakeScanner(category: .launchDaemons, itemNames: ["ok"]),
        ]).performFullScan(options: ScanOptions(perScannerTimeout: 0.2))
        XCTAssertEqual(result.scannedCategories, [.launchDaemons])
        XCTAssertFalse(result.isPartial, "it ran to the end; the gap is in `errors`")
    }

    func testPartialFlagSurvivesFilteringAndDecodesFromOldReports() throws {
        let result = ScanResult(
            hostname: "h", items: [], errors: [], scanDuration: 0, isPartial: true
        )
        XCTAssertTrue(result.filtered(items: [], describedBy: ["x"]).isPartial)

        let encoded = try JSONEncoder().encode(result)
        XCTAssertTrue(try JSONDecoder().decode(ScanResult.self, from: encoded).isPartial)

        var json = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
        json.removeValue(forKey: "isPartial")
        let old = try JSONSerialization.data(withJSONObject: json)
        XCTAssertFalse(try JSONDecoder().decode(ScanResult.self, from: old).isPartial)
    }

    // MARK: - Signature verification phase

    func testStuckVerificationTimesOutWithoutHoldingTheScan() async throws {
        let paths = try makeFiles(["stuck", "fine"])
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let coordinator = makeCoordinator([ExecutableScanner(paths: paths)]) { path in
            if path.hasSuffix("stuck") { release.wait() }
            return SigningInfo(isSigned: true, isAppleSigned: true)
        }
        let result = await coordinator.performFullScan(
            options: ScanOptions(perItemVerificationTimeout: 0.3)
        )
        let statuses = Dictionary(uniqueKeysWithValues: result.items.map {
            (($0.name as NSString).lastPathComponent, $0.signingInfo?.status)
        })
        XCTAssertEqual(statuses, ["stuck": .timedOut, "fine": .valid])
        XCTAssertEqual(result.unverifiedItems.count, 1)
        XCTAssertTrue(result.unsignedItems.isEmpty, "timed out is not the same as unsigned")
    }

    func testCancellationDuringVerificationReturnsPromptly() async throws {
        let paths = try makeFiles(["stuck"])
        let release = DispatchSemaphore(value: 0)
        defer { release.signal() }
        let coordinator = makeCoordinator([ExecutableScanner(paths: paths)]) { _ in
            release.wait()
            return .unsigned
        }
        let scan = Task { await coordinator.performFullScan() }
        while coordinator.progress.phase != .verifyingSignatures
                || coordinator.progress.verificationTotal == 0 {
            try await Task.sleep(for: .milliseconds(10))
        }
        let cancelled = Date()
        scan.cancel()
        let result = await scan.value
        XCTAssertLessThan(Date().timeIntervalSince(cancelled), 5)
        XCTAssertTrue(result.isPartial)
        XCTAssertEqual(result.items.count, 1)
        XCTAssertNil(result.items.first?.signingInfo)
    }

    /// The count sat at 0/N for the whole phase and jumped to N at the end.
    func testVerificationProgressIsPublishedWhileRunning() async throws {
        let paths = try makeFiles(["first", "second"])
        let release = DispatchSemaphore(value: 0)
        let coordinator = makeCoordinator([ExecutableScanner(paths: paths)]) { path in
            if path.hasSuffix("second") { release.wait() }
            return .unsigned
        }
        let scan = Task { await coordinator.performFullScan() }
        let deadline = Date().addingTimeInterval(10)
        while coordinator.progress.verificationCompleted == 0, Date() < deadline {
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(coordinator.progress.verificationCompleted, 1)
        XCTAssertEqual(coordinator.progress.verificationTotal, 2)
        XCTAssertEqual(coordinator.progress.phase, .verifyingSignatures)
        release.signal()
        _ = await scan.value
    }

    // MARK: - Timeout helper

    func testWithTimeoutReturnsAtOnceWhenCancelled() async {
        let task = Task {
            try await ScanCoordinator.withTimeout(seconds: 60) {
                // Ignores cancellation, as blocking code does.
                await withCheckedContinuation { (c: CheckedContinuation<Void, Never>) in
                    DispatchQueue.global().asyncAfter(deadline: .now() + 8) { c.resume() }
                }
            }
        }
        try? await Task.sleep(for: .milliseconds(50))
        let start = Date()
        task.cancel()
        let result = await task.result
        XCTAssertLessThan(Date().timeIntervalSince(start), 4)
        guard case .failure(let error) = result, error is CancellationError else {
            return XCTFail("expected cancellation, got \(result)")
        }
    }

    private func makeFiles(_ names: [String]) throws -> [String] {
        let directory = NSTemporaryDirectory() + "Verify-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(atPath: directory) }
        return try names.map {
            let path = directory + "/" + $0
            try Data("x".utf8).write(to: URL(fileURLWithPath: path))
            return path
        }
    }
}
