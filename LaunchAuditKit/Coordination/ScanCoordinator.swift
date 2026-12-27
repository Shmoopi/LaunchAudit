import Foundation

/// Options controlling a scan.
///
/// Replaces the previous `LAUNCHAUDIT_HEADLESS` environment-variable coupling,
/// which was read from three unrelated files and could not be exercised by a test.
public struct ScanOptions: Sendable {
    /// Restrict the scan to these categories. `nil` scans everything.
    ///
    /// Previously `--category` ran all 36 scanners and filtered afterwards, so a
    /// targeted scan cost the same as a full one.
    public var categories: Set<PersistenceCategory>?
    /// Suppress anything that could raise a GUI consent prompt (Apple Events,
    /// for instance). Set for CLI runs.
    public var avoidInteractivePrompts: Bool
    /// Hard ceiling per scanner. A wedged read degrades one category instead of
    /// hanging the whole run.
    public var perScannerTimeout: TimeInterval
    /// Ceiling for verifying one code signature. Generous, because validating a
    /// large app hashes every file in it. An item that exceeds it is reported as
    /// timed out rather than unsigned.
    public var perItemVerificationTimeout: TimeInterval

    public init(
        categories: Set<PersistenceCategory>? = nil,
        avoidInteractivePrompts: Bool = false,
        perScannerTimeout: TimeInterval = 30,
        perItemVerificationTimeout: TimeInterval = 60
    ) {
        self.categories = categories
        self.avoidInteractivePrompts = avoidInteractivePrompts
        self.perScannerTimeout = perScannerTimeout
        self.perItemVerificationTimeout = perItemVerificationTimeout
    }

    public static let `default` = ScanOptions()

    /// Options for a headless CLI run.
    public static func headless(
        categories: Set<PersistenceCategory>? = nil
    ) -> ScanOptions {
        ScanOptions(categories: categories, avoidInteractivePrompts: true)
    }
}

/// Orchestrates all scanners, runs them in parallel, and aggregates results.
@MainActor
public final class ScanCoordinator: ObservableObject {
    @Published public var isScanning = false
    @Published public var progress: ScanProgress = ScanProgress()
    @Published public var lastResult: ScanResult?

    /// Checks one signature. Blocking; called on a dedicated queue.
    typealias Verification = @Sendable (String) -> SigningInfo

    private let signingVerifier: SigningVerifier
    private let verification: Verification
    private let riskAnalyzer = RiskAnalyzer()
    private let hostname: @Sendable () -> String

    /// All registered scanners.
    public let scanners: [any PersistenceScanner]

    public convenience init(scanners: [any PersistenceScanner]? = nil) {
        self.init(scanners: scanners, hostname: { LocalHost.name() })
    }

    /// `hostname` and `verification` are injectable so tests depend on neither the
    /// machine's name nor its installed software.
    init(
        scanners: [any PersistenceScanner]?,
        hostname: @escaping @Sendable () -> String,
        verification: Verification? = nil
    ) {
        let verifier = SigningVerifier()
        self.scanners = scanners ?? Self.defaultScanners()
        self.hostname = hostname
        self.signingVerifier = verifier
        self.verification = verification ?? { verifier.verify(path: $0) }
    }

    /// The standard scanner set. Exposed so tests can build a coordinator around
    /// a subset instead of running every scanner against the live machine.
    public static func defaultScanners() -> [any PersistenceScanner] {
        [
            LaunchDaemonScanner(),
            LaunchAgentScanner(),
            LoginItemScanner(),
            BTMScanner(),
            CronScanner(),
            PeriodicScanner(),
            LoginHookScanner(),
            StartupItemScanner(),
            KextScanner(),
            SystemExtensionScanner(),
            AuthPluginScanner(),
            DirectoryServicesScanner(),
            PrivilegedHelperScanner(),
            ProfileScanner(),
            ScriptingAdditionScanner(),
            InputMethodScanner(),
            SpotlightScanner(),
            QuickLookScanner(),
            EmondScanner(),
            DylibInjectionScanner(),
            ShellProfileScanner(),
            FolderActionScanner(),
            RcScriptScanner(),
            PAMScanner(),
            NetworkScriptScanner(),
            XPCServiceScanner(),
            ScreenSaverScanner(),
            AudioPluginScanner(),
            PrinterPluginScanner(),
            ReopenAtLoginScanner(),
            AppExtensionScanner(),
            BrowserExtensionScanner(),
            AutomatorScanner(),
            WidgetScanner(),
            DockTilePluginScanner(),
            FilelessProcessScanner(),
        ]
    }

    /// Run a scan.
    ///
    /// Cancelling the task stops the scan promptly and still returns what was
    /// found, with `ScanResult.isPartial` set. Those items are risk-assessed like
    /// any other: returning them raw left a Critical finding labelled Medium.
    ///
    /// Re-entrant calls are rejected: two concurrent scans on one coordinator
    /// interleave their progress counters, and whichever finishes first clears
    /// `isScanning` while the other is still running.
    public func performFullScan(options: ScanOptions = .default) async -> ScanResult {
        guard !isScanning else {
            return lastResult ?? ScanResult(
                hostname: hostname(), items: [], errors: [], scanDuration: 0,
                scannedCategories: []
            )
        }
        isScanning = true
        defer { isScanning = false }

        ScanEnvironment.shared.apply(options)
        // This object, and the shared resolver, outlive a scan in the GUI. Anything
        // remembered from the last one may have changed since.
        LaunchdStateResolver.shared.reload()
        PathUtilities.clearResolutionCache()
        signingVerifier.clearCache()
        let startTime = Date()

        let active = scanners.filter { scanner in
            options.categories.map { $0.contains(scanner.category) } ?? true
        }
        progress = ScanProgress(totalScanners: active.count)

        var allItems: [PersistenceItem] = []
        var allErrors: [ScanError] = []

        let timeout = options.perScannerTimeout

        // Phase 1: run all scanners concurrently.
        //
        // Privileged scanners are **not** skipped when the process is unprivileged.
        // They route through `PrivilegedCommand`, which uses the approved root
        // helper when direct access is unavailable — skipping them here is what made
        // the helper unreachable from the GUI in the first place. Each scanner
        // reports its own coverage error if no route works.
        var perScannerTimings: [PersistenceCategory: TimeInterval] = [:]
        var covered: Set<PersistenceCategory> = []
        await withTaskGroup(of: ScannerOutput.self) { group in
            for scanner in active {
                group.addTask {
                    let started = Date()
                    do {
                        let outcome = try await Self.withTimeout(seconds: timeout) {
                            try await scanner.scan()
                        }
                        return ScannerOutput(
                            category: scanner.category,
                            items: outcome.items,
                            errors: outcome.errors,
                            duration: Date().timeIntervalSince(started),
                            didComplete: true
                        )
                    } catch is CancellationError {
                        // The result says it is partial; an error per unfinished
                        // scanner would bury the ones that mean something.
                        return ScannerOutput(
                            category: scanner.category,
                            items: [],
                            errors: [],
                            duration: Date().timeIntervalSince(started),
                            didComplete: false
                        )
                    } catch is ScanTimeout {
                        return ScannerOutput(
                            category: scanner.category,
                            items: [],
                            errors: [ScanError(
                                category: scanner.category,
                                message: "Timed out after \(Int(timeout))s — a path may be "
                                    + "unreadable or a special file (FIFO or device)",
                                isPermissionDenied: false,
                                lostCoverage: true
                            )],
                            duration: Date().timeIntervalSince(started),
                            didComplete: false
                        )
                    } catch {
                        let nsError = error as NSError
                        let scanError = ScanError(
                            category: scanner.category,
                            message: error.localizedDescription,
                            isPermissionDenied: nsError.code == Int(EACCES)
                                || nsError.code == NSFileReadNoPermissionError,
                            lostCoverage: true
                        )
                        return ScannerOutput(
                            category: scanner.category,
                            items: [],
                            errors: [scanError],
                            duration: Date().timeIntervalSince(started),
                            didComplete: false
                        )
                    }
                }
            }

            for await output in group {
                allItems.append(contentsOf: output.items)
                allErrors.append(contentsOf: output.errors)
                progress.completedScanners += 1
                if output.didComplete {
                    covered.insert(output.category)
                    progress.completedCategories.insert(output.category)
                }
                progress.itemsFound = allItems.count
                perScannerTimings[output.category] = output.duration
                if Task.isCancelled { group.cancelAll() }
            }
        }
        progress.scannerTimings = perScannerTimings

        // The helper has done its part; let it exit.
        await PrivilegeBroker.shared.disconnect()

        // Phase 2: verify code signatures in parallel.
        if !Task.isCancelled {
            progress.phase = .verifyingSignatures
            allItems = await verifySignatures(
                for: allItems, timeout: options.perItemVerificationTimeout
            )
        }

        // Sampled here: cancelling during the quick analysis below loses nothing.
        let wasCancelled = Task.isCancelled

        // Phase 3: analyze risk. Runs even after a cancel, when signatures not yet
        // checked count as unverified.
        progress.phase = .analyzingRisk
        progress.analysisTotal = allItems.count
        progress.analysisCompleted = 0
        let analyzed = await analyzeRisk(of: allItems)

        return finish(items: analyzed, errors: allErrors, start: startTime,
                      covered: covered, cancelled: wasCancelled)
    }

    /// Assess every item off the main actor: classification stats files, follows
    /// symlinks and reads directory permissions, which froze the window for the
    /// length of the phase.
    private func analyzeRisk(of items: [PersistenceItem]) async -> [PersistenceItem] {
        let analyzer = riskAnalyzer
        var analyzed: [PersistenceItem] = []
        analyzed.reserveCapacity(items.count)

        let batchSize = 100
        for start in stride(from: 0, to: items.count, by: batchSize) {
            let batch = Array(items[start..<min(start + batchSize, items.count)])
            analyzed += await Self.onBackgroundQueue { batch.map(analyzer.analyze) }
            progress.analysisCompleted = analyzed.count
        }
        return analyzed
    }

    /// Run blocking work on a dispatch thread rather than the main actor or the
    /// cooperative pool.
    private nonisolated static func onBackgroundQueue<T: Sendable>(
        _ work: @escaping @Sendable () -> T
    ) async -> T {
        await withCheckedContinuation { continuation in
            verificationQueue.async { continuation.resume(returning: work()) }
        }
    }

    private func finish(
        items: [PersistenceItem],
        errors: [ScanError],
        start: Date,
        covered: Set<PersistenceCategory>,
        cancelled: Bool
    ) -> ScanResult {
        var errors = errors
        if cancelled {
            errors.append(ScanError(
                category: nil,
                message: "Scan cancelled before completion — results are partial",
                isPermissionDenied: false,
                lostCoverage: true
            ))
        }
        let result = ScanResult(
            hostname: hostname(),
            items: items,
            errors: errors,
            scanDuration: Date().timeIntervalSince(start),
            ranAsRoot: PathUtilities.isRoot,
            // What was actually covered, not what was asked for. A scanner that
            // timed out or was cancelled looked at nothing dependable.
            scannedCategories: covered,
            hadAuthoritativeLaunchdState: LaunchdStateResolver.shared.hasAuthoritativeState,
            isPartial: cancelled
        )
        lastResult = result
        progress.phase = .complete
        return result
    }

    /// Verify code signatures for items that have something to verify.
    ///
    /// Work is deduplicated by path: many cron entries share `/usr/sbin/cron`, and
    /// many launchd jobs share an interpreter. The previous implementation built
    /// one job per item despite a comment claiming otherwise, so it also paid one
    /// `stat` per item.
    ///
    /// Each check has its own deadline and the phase observes cancellation, so
    /// neither a wedged file nor a slow one can hold the scan.
    private func verifySignatures(
        for items: [PersistenceItem], timeout: TimeInterval
    ) async -> [PersistenceItem] {
        let maxConcurrency = 12

        // path -> indices of every item that resolves to it.
        //
        // Verify the interpreted script when there is one, so a shell-fronted item
        // is judged on its payload rather than on /bin/sh; and the bundle itself
        // when it has no executable. Only absolute paths: a bare command name would
        // be looked up in whatever directory LaunchAudit was started from.
        let pathToIndices: [String: [Int]] = await Self.onBackgroundQueue {
            var map: [String: [Int]] = [:]
            for (index, item) in items.enumerated() {
                guard let path = item.signatureTargetPath, path.hasPrefix("/"),
                      PathUtilities.exists(path) else { continue }
                map[path, default: []].append(index)
            }
            return map
        }
        guard !pathToIndices.isEmpty else { return items }

        var results = items
        var pending = pathToIndices.keys.sorted().makeIterator()
        let verification = self.verification
        progress.verificationTotal = pathToIndices.count
        progress.verificationCompleted = 0

        await withTaskGroup(of: (String, SigningInfo?).self) { group in
            func startNext() {
                guard !Task.isCancelled, let path = pending.next() else { return }
                group.addTask {
                    (path, await Self.verify(path, using: verification, timeout: timeout))
                }
            }
            for _ in 0..<maxConcurrency { startNext() }
            for await (path, info) in group {
                if let info {
                    for index in pathToIndices[path] ?? [] { results[index].signingInfo = info }
                    progress.verificationCompleted += 1
                }
                startNext()
            }
        }
        return results
    }

    /// Check one signature, giving up at `timeout` or on cancellation (`nil`).
    ///
    /// The check itself runs on a dedicated dispatch queue, NOT on the Swift
    /// concurrency cooperative pool. `SecStaticCodeCheckValidity` blocks internally
    /// on a libdispatch group while it hashes and validates. Running it from a task
    /// put a blocking call on every cooperative thread at once, and
    /// Security.framework then could not get a worker thread to finish the work
    /// those threads were waiting on — a self-inflicted deadlock that hung the
    /// entire scan. Here the threads are ours to block, and the task only waits.
    ///
    /// Security.framework offers no way to interrupt a check, so one that overruns
    /// is abandoned on its thread.
    private nonisolated static func verify(
        _ path: String, using verification: @escaping Verification, timeout: TimeInterval
    ) async -> SigningInfo? {
        let once = ContinuationGuard<SigningInfo?>()
        let result = try? await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                once.install(continuation)
                verificationQueue.async {
                    once.resume(with: .success(verification(path)))
                }
                // A timer, not the concurrent queue: abandoned checks can use up
                // that queue's threads.
                verificationTimerQueue.asyncAfter(deadline: .now() + timeout) {
                    once.resume(with: .success(.failure(.timedOut)))
                }
            }
        } onCancel: {
            once.resume(with: .success(nil))
        }
        return result ?? nil
    }

    // MARK: - Timeout helper

    struct ScanTimeout: Error {}

    /// Run `work`, throwing `ScanTimeout` if it outlasts `seconds`.
    ///
    /// Deliberately **not** a task group racing the work against a sleep. A task
    /// group awaits all of its children when the scope exits, so if the work is
    /// stuck somewhere that does not observe cancellation — a blocking `read`, a
    /// subprocess that never exits, an XPC reply that never arrives — the group
    /// would wait for it forever and the timeout would accomplish nothing.
    ///
    /// Running the work as an unstructured task lets the timeout return while the
    /// stuck task is merely cancelled and abandoned. The same applies when the
    /// caller is cancelled: it gets `CancellationError` immediately, instead of
    /// waiting for the slowest scanner to notice.
    nonisolated static func withTimeout<T: Sendable>(
        seconds: TimeInterval,
        _ work: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        let once = ContinuationGuard<T>()
        let workTask = Task {
            do {
                once.resume(with: .success(try await work()))
            } catch {
                once.resume(with: .failure(error))
            }
        }
        // `ContinuationGuard` cancels this once there is a result; otherwise every
        // scanner left a task asleep for the rest of its timeout.
        once.setTimeout(Task {
            do {
                try await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            } catch { return }
            if once.resume(with: .failure(ScanTimeout())) { workTask.cancel() }
        })

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { once.install($0) }
        } onCancel: {
            once.resume(with: .failure(CancellationError()))
            workTask.cancel()
        }
    }
}

/// Dedicated pool for code-signature verification. See `verifySignatures`.
///
/// A file-scope constant rather than a `static` on the `@MainActor` coordinator, so
/// it can be referenced from the `Sendable` closures that do the work.
private let verificationQueue = DispatchQueue(
    label: "net.shmoopi.launchaudit.verification",
    qos: .userInitiated,
    attributes: .concurrent
)

/// Serial, so it has a thread of its own whatever `verificationQueue` is doing.
private let verificationTimerQueue = DispatchQueue(
    label: "net.shmoopi.launchaudit.verification-timer",
    qos: .userInitiated
)

private struct ScannerOutput: Sendable {
    let category: PersistenceCategory
    let items: [PersistenceItem]
    let errors: [ScanError]
    let duration: TimeInterval
    /// False when the scanner timed out, threw or was cancelled.
    let didComplete: Bool
}

public struct ScanProgress: Sendable {
    public var totalScanners: Int = 0
    public var completedScanners: Int = 0
    public var completedCategories: Set<PersistenceCategory> = []
    public var itemsFound: Int = 0
    public var phase: ScanPhase = .scanning
    public var verificationTotal: Int = 0
    public var verificationCompleted: Int = 0
    public var analysisTotal: Int = 0
    public var analysisCompleted: Int = 0
    /// Per-scanner wall-clock duration. Populated after Phase 1 completes.
    /// Useful for spotting the slowest scanners on a given system without
    /// requiring an external profiler.
    public var scannerTimings: [PersistenceCategory: TimeInterval] = [:]

    /// Fraction of the whole scan completed.
    ///
    /// Each phase now reports its own real progress. Previously signature
    /// verification — usually the longest phase — returned a constant 0.9, and
    /// risk analysis returned 1.0 while still running.
    public var fractionComplete: Double {
        guard totalScanners > 0 else { return 0 }
        let scanShare = 0.7, verifyShare = 0.25, analyzeShare = 0.05

        switch phase {
        case .scanning:
            return Double(completedScanners) / Double(totalScanners) * scanShare
        case .verifyingSignatures:
            guard verificationTotal > 0 else { return scanShare }
            let fraction = Double(verificationCompleted) / Double(verificationTotal)
            return scanShare + fraction * verifyShare
        case .analyzingRisk:
            guard analysisTotal > 0 else { return scanShare + verifyShare }
            let fraction = Double(analysisCompleted) / Double(analysisTotal)
            return scanShare + verifyShare + fraction * analyzeShare
        case .complete:
            return 1.0
        }
    }

    public var statusText: String {
        switch phase {
        case .scanning:
            return "Scanning persistence mechanisms (\(completedScanners)/\(totalScanners))…"
        case .verifyingSignatures:
            if verificationTotal > 0 {
                return "Verifying code signatures (\(verificationCompleted)/\(verificationTotal))…"
            }
            return "Verifying code signatures…"
        case .analyzingRisk:
            return "Analyzing risk levels…"
        case .complete:
            return "Scan complete — \(itemsFound) items found"
        }
    }
}

public enum ScanPhase: Sendable {
    case scanning
    case verifyingSignatures
    case analyzingRisk
    case complete
}
