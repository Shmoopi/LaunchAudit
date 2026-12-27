import XCTest
@testable import LaunchAudit

/// Filtering, the exit-status contract, and `export`.
final class CLIRunnerTests: XCTestCase {

    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("LaunchAuditCLI-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true
        )
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    private func config(_ args: String...) throws -> CLIConfig {
        try CLIParser.parse(["launchaudit", "scan"] + args)
    }

    private func item(
        _ name: String,
        _ category: PersistenceCategory = .launchAgents,
        risk: RiskLevel,
        signing: SigningInfo? = nil,
        source: ItemSource = .unknown
    ) -> PersistenceItem {
        PersistenceItem(category: category, name: name,
                        configPath: "/Library/LaunchAgents/\(name).plist",
                        signingInfo: signing, riskLevel: risk, source: source)
    }

    /// Apple software as `isVerifiedAppleSoftware` recognizes it.
    private func appleItem(_ name: String, risk: RiskLevel) -> PersistenceItem {
        PersistenceItem(category: .launchAgents, name: name,
                        configPath: "/System/Library/LaunchAgents/\(name).plist",
                        riskLevel: risk, source: .apple)
    }

    private func result(
        _ items: [PersistenceItem] = [],
        errors: [ScanError] = [],
        scanned: Set<PersistenceCategory> = Set(PersistenceCategory.allCases)
    ) -> ScanResult {
        ScanResult(hostname: "h", osVersion: "o", items: items, errors: errors,
                   scanDuration: 1, scannedCategories: scanned)
    }

    private func status(_ result: ScanResult, _ config: CLIConfig) throws -> Int32 {
        let allowed = try CLIRunner.resolveCategories(config)
        let scoped = CLIRunner.scopeResult(result, config: config, allowedCategories: allowed)
        return CLIRunner.exitCode(for: scoped, config: config, allowedCategories: allowed)
    }

    // MARK: - Exit status

    func testExitCodeIsZeroWithoutAGate() throws {
        let denied = ScanError(category: .cronJobs, message: "x", isPermissionDenied: true)
        XCTAssertEqual(try status(result([item("a", risk: .critical)], errors: [denied]),
                                  config()), 0)
    }

    func testExitCodeThreshold() throws {
        let scan = result([item("a", risk: .medium)])
        XCTAssertEqual(try status(scan, config("--fail-on", "medium")), 2)
        XCTAssertEqual(try status(scan, config("--fail-on", "high")), 0)
    }

    func testDisplayFiltersDoNotDefeatTheGate() throws {
        let signed = SigningInfo(isSigned: true, teamIdentifier: "T")
        let scan = result([item("a", risk: .high, signing: signed, source: .apple)])
        for filter in [["--min-risk", "critical"], ["--search", "nothing"],
                       ["--unsigned-only"], ["--third-party"]] {
            let config = try CLIParser.parse(
                ["launchaudit", "scan", "--fail-on", "high"] + filter
            )
            XCTAssertTrue(CLIRunner.filterResult(scan, config: config).items.isEmpty)
            XCTAssertEqual(try status(scan, config), 2, "\(filter)")
        }
    }

    func testScopeAppliesToTheGate() throws {
        let scan = result([item("a", .cronJobs, risk: .high)])
        XCTAssertEqual(
            try status(scan, config("--fail-on", "high", "--category", "launchAgents")), 0)
        XCTAssertEqual(
            try status(scan, config("--fail-on", "high", "--group", "scheduled tasks")), 2)
    }

    func testAppleItemsCountOnlyWhenShown() throws {
        let scan = result([appleItem("a", risk: .medium)])
        XCTAssertEqual(try status(scan, config("--fail-on", "low")), 0)
        XCTAssertEqual(try status(scan, config("--fail-on", "low", "--show-apple")), 2)
        // Never at the levels that matter.
        XCTAssertEqual(try status(result([appleItem("a", risk: .high)]),
                                  config("--fail-on", "high")), 2)
    }

    func testLostCoverageIsNotAPass() throws {
        let gate = try config("--fail-on", "high")
        let timeout = ScanError(category: .cronJobs, message: "Timed out after 30s")
        let denied = ScanError(category: .cronJobs, path: "/x.plist", message: "x",
                               isPermissionDenied: true)
        for error in [timeout, denied] {
            XCTAssertEqual(try status(result(errors: [error]), gate), 3, error.message)
        }
        // One malformed plist does not make a category unscanned.
        let malformed = ScanError(category: .launchAgents, path: "/x.plist",
                                  message: "not a dictionary", lostCoverage: false)
        XCTAssertEqual(try status(result(errors: [malformed]), gate), 0)
        // Findings win over blindness.
        XCTAssertEqual(try status(result([item("a", risk: .high)], errors: [timeout]), gate), 2)
        // Errors outside the selected categories do not count.
        XCTAssertEqual(try status(
            result(errors: [timeout]),
            config("--fail-on", "high", "--category", "launchAgents")), 0)
    }

    func testGateOnACategoryTheReportNeverCovered() throws {
        XCTAssertEqual(try status(
            result(scanned: [.launchAgents]),
            config("--fail-on", "high", "--category", "cronJobs")), 3)
    }

    /// The whole path from a FIFO posing as a job to a gate that does not pass.
    func testRefusedReadsCountAsLostCoverage() throws {
        XCTAssertEqual(mkfifo(directory.appendingPathComponent("x.plist").path, 0o600), 0)
        let (_, errors) = DirectoryPlistScanner().scanPlists(
            in: [directory.path], category: .launchAgents, owner: .system
        )
        XCTAssertEqual(errors.count, 1)
        XCTAssertEqual(try status(result(errors: errors), config("--fail-on", "high")), 3)
    }

    func testPartialScanIsKeptAndIsNotAPass() throws {
        let partial = ScanResult(items: [], errors: [], scanDuration: 1,
                                 scannedCategories: [.cronJobs], isPartial: true)
        let gate = try config("--fail-on", "high")
        let scoped = CLIRunner.scopeResult(partial, config: gate, allowedCategories: nil)
        XCTAssertTrue(scoped.isPartial)
        XCTAssertEqual(scoped.scannedCategories, [.cronJobs])
        XCTAssertEqual(try status(partial, gate), 3)
        XCTAssertTrue(Terminal.renderTableOutput(scoped, verbose: false).contains("PARTIAL SCAN"))
    }

    func testSignatureWordingSeparatesUnknownFromBad() {
        let offline = SigningInfo(isSigned: true, teamIdentifier: "T",
                                  notarization: .unknownOffline)
        XCTAssertFalse(Terminal.signatureText(offline).contains("not notarized"))
        XCTAssertTrue(Terminal.signatureText(offline).contains("not confirmed offline"))
        XCTAssertTrue(Terminal.signatureText(.failure(.timedOut)).hasPrefix("not verified"))
        XCTAssertTrue(Terminal.signatureText(.failure(.invalid)).contains("modified"))

        let claimed = SigningInfo(isSigned: true, isAdHocSigned: true,
                                  claimedTeamIdentifier: "FAKE")
        let text = Terminal.renderTableOutput(result([
            item("a", risk: .high, signing: claimed),
            item("b", risk: .high, signing: .failure(.unreadable)),
        ]), verbose: false)
        XCTAssertTrue(text.contains("FAKE (unverified)"))
        XCTAssertTrue(text.contains("Unsigned:       0"))
        XCTAssertTrue(text.contains("Not verified:   1"))
    }

    // MARK: - Filtering

    func testFilterResult() throws {
        let scan = result([
            item("alpha", risk: .low, signing: .unsigned),
            item("beta", risk: .high, signing: SigningInfo(isSigned: true),
                 source: .thirdParty("Dev")),
            item("gamma", risk: .critical, signing: SigningInfo(isSigned: true), source: .apple),
        ])
        func names(_ args: String...) throws -> [String] {
            let config = try CLIParser.parse(["launchaudit", "scan"] + args)
            return CLIRunner.filterResult(scan, config: config).items.map(\.name)
        }
        XCTAssertEqual(try names(), ["alpha", "beta", "gamma"])
        XCTAssertEqual(try names("--min-risk", "high"), ["beta", "gamma"])
        XCTAssertEqual(try names("--unsigned-only"), ["alpha"])
        XCTAssertEqual(try names("--third-party"), ["alpha", "beta"])
        XCTAssertEqual(try names("--search", "DEV"), ["beta"])
        XCTAssertTrue(CLIRunner.filterResult(scan, config: try config("--search", "q"))
            .appliedFilters.contains("search: q"))
    }

    func testResolveCategories() throws {
        XCTAssertNil(try CLIRunner.resolveCategories(config()))
        XCTAssertEqual(try CLIRunner.resolveCategories(
            config("--category", "launchdaemons", "--category", "Cron Jobs")),
            [.launchDaemons, .cronJobs])
        XCTAssertEqual(try CLIRunner.resolveCategories(config("--group", "deprecated/legacy")),
                       Set(CategoryGroup.deprecated.categories))
        XCTAssertThrowsError(try CLIRunner.resolveCategories(config("--category", "typo")))
    }

    func testUnknownGroupIsAnErrorThatListsTheValidOnes() async throws {
        let config = try CLIParser.parse(["launchaudit", "categories", "--group", "typo"])
        do {
            _ = try await CLIRunner.execute(config)
            XCTFail("expected an error")
        } catch let error as CLIError {
            XCTAssertTrue(error.message.contains("System Services"))
        }
    }

    // MARK: - Export

    private func export(_ args: String..., from scan: ScanResult) throws -> Int32 {
        let input = directory.appendingPathComponent("in.json").path
        try JSONExporter().export(scan).write(to: URL(fileURLWithPath: input))
        let config = try CLIParser.parse(["launchaudit", "export", input] + args)
        return try CLIRunner.executeExport(inputPath: input, config: config)
    }

    func testExportWritesATextFile() throws {
        let output = directory.appendingPathComponent("r.txt").path
        XCTAssertEqual(try export("-o", output, from: result([item("alpha", risk: .low)])), 0)
        XCTAssertTrue(try String(contentsOfFile: output, encoding: .utf8).contains("alpha"))
    }

    func testExportAppliesFiltersAndGate() throws {
        let scan = result([item("alpha", risk: .low), item("beta", .cronJobs, risk: .high),
                           appleItem("apple", risk: .high)])
        let output = directory.appendingPathComponent("r.csv").path
        let status = try export("-o", output, "--category", "cronJobs", "--quiet",
                                "--fail-on", "high", from: scan)
        XCTAssertEqual(status, 2)
        let csv = try String(contentsOfFile: output, encoding: .utf8)
        XCTAssertTrue(csv.contains("beta"))
        XCTAssertFalse(csv.contains("alpha"))
    }

    func testExportKeepsAppleItemsByDefault() throws {
        let scan = result([appleItem("com.apple.x", risk: .informational)])
        let output = directory.appendingPathComponent("r.csv").path
        _ = try export("-o", output, from: scan)
        XCTAssertTrue(try String(contentsOfFile: output, encoding: .utf8).contains("com.apple.x"))
        _ = try export("-o", output, "--hide-apple", from: scan)
        XCTAssertFalse(try String(contentsOfFile: output, encoding: .utf8).contains("com.apple.x"))
    }

    // MARK: - Writing files

    private func mode(_ path: String) throws -> Int {
        try XCTUnwrap(FileManager.default.attributesOfItem(atPath: path)[.posixPermissions] as? Int)
    }

    func testNewAndOverwrittenFilesAreOwnerOnly() throws {
        let path = directory.appendingPathComponent("r.json").path
        try OutputWriter.write(Data("new".utf8), to: .file(path))
        XCTAssertEqual(try mode(path), 0o600)

        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path)
        try OutputWriter.write(Data("x".utf8), to: .file(path))
        XCTAssertEqual(try mode(path), 0o600)
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), "x",
                       "the old contents must be truncated, and nothing appended")
    }

    func testRefusesLinksAndLeavesTheTargetAlone() throws {
        let target = directory.appendingPathComponent("target").path
        try "keep".write(toFile: target, atomically: true, encoding: .utf8)
        let symbolic = directory.appendingPathComponent("s.json").path
        let hard = directory.appendingPathComponent("h.json").path
        try FileManager.default.createSymbolicLink(atPath: symbolic, withDestinationPath: target)
        try FileManager.default.linkItem(atPath: target, toPath: hard)
        for path in [symbolic, hard] {
            XCTAssertThrowsError(try OutputWriter.write(Data("x".utf8), to: .file(path)))
        }
        XCTAssertEqual(try String(contentsOfFile: target, encoding: .utf8), "keep")
    }

    func testDevicesAreWrittenWithoutChangingThem() throws {
        XCTAssertNoThrow(try OutputWriter.write(Data("x".utf8), to: .file("/dev/null")))
    }

    func testInvokingUser() {
        let sudo = ["SUDO_UID": "501", "SUDO_GID": "20"]
        let owner = OutputWriter.invokingUser(environment: sudo, effectiveUID: 0)
        XCTAssertEqual(owner?.uid, 501)
        XCTAssertEqual(owner?.gid, 20)
        XCTAssertNil(OutputWriter.invokingUser(environment: sudo, effectiveUID: 501))
        XCTAssertNil(OutputWriter.invokingUser(environment: [:], effectiveUID: 0))
        XCTAssertNil(OutputWriter.invokingUser(
            environment: ["SUDO_UID": "-1", "SUDO_GID": "20"], effectiveUID: 0))
    }
}

/// Which mode a set of arguments starts.
final class LaunchModeTests: XCTestCase {

    private func detect(_ args: String..., gui: Bool = true) -> LaunchMode {
        LaunchMode.detect(arguments: args, canShowGUI: gui)
    }

    func testNoArguments() {
        XCTAssertEqual(detect(), .gui)
        XCTAssertEqual(detect(gui: false), .usage)
    }

    func testInjectedArgumentsOpenTheApp() {
        XCTAssertEqual(detect("-psn_0_12345"), .gui)
        XCTAssertEqual(detect("-NSDocumentRevisionsDebugMode", "YES"), .gui)
        XCTAssertEqual(detect("-AppleLanguages", "(en)", "-psn_0_1"), .gui)
    }

    func testRealArgumentsRunTheCLI() {
        XCTAssertEqual(detect("scan", gui: false), .cli(["scan"]))
        XCTAssertEqual(detect("-NSFoo", "YES", "scan", "-q"), .cli(["scan", "-q"]))
        XCTAssertEqual(detect("-NSFoo", "--help"), .cli(["--help"]))
    }
}
