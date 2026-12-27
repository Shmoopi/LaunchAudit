import XCTest
@testable import LaunchAudit

/// Fixture-based regressions for the smaller scanners.
final class ScannerRegressionTests: XCTestCase {

    // MARK: - pluginkit

    func testPluginkitRecordsWithEveryElectionMarker() {
        let output = """
        +    com.example.used(1.0)
        \t            Path = /Applications/A.app/Contents/PlugIns/a.appex
             com.example.undecided(1.0)
        \t            Path = /Applications/B.app/Contents/PlugIns/b.appex
        -    com.example.ignored(1.0)
        !    com.example.debug(1.0)
        =    com.example.superseded(1.0)
        ?    com.example.unknown(1.0)

         (6 plug-ins)
        """
        let items = AppExtensionScanner().parsePluginkitVerbose(output)
        XCTAssertEqual(items.compactMap(\.label), [
            "com.example.used", "com.example.undecided", "com.example.ignored",
            "com.example.debug", "com.example.superseded", "com.example.unknown",
        ])
        XCTAssertEqual(items.map(\.isEnabled), [true, true, false, true, false, true])
        // The undecided record used to be dropped and its path given to the one above.
        XCTAssertEqual(items[0].configPath, "/Applications/A.app/Contents/PlugIns/a.appex")
        XCTAssertEqual(items[1].configPath, "/Applications/B.app/Contents/PlugIns/b.appex")
    }

    func testPerUserInvocation() {
        XCTAssertEqual(
            UserCommand.invocation(
                tool: "/usr/bin/pluginkit", arguments: ["-m"], user: "alice", uid: 501, isRoot: false
            ),
            .init(executable: "/usr/bin/pluginkit", arguments: ["-m"])
        )
        XCTAssertEqual(
            UserCommand.invocation(
                tool: "/usr/bin/pluginkit", arguments: ["-m"], user: "alice", uid: 501, isRoot: true
            ),
            .init(executable: "/bin/launchctl", arguments: [
                "asuser", "501", "/usr/bin/sudo", "-n", "-H", "-u", "alice",
                "/usr/bin/pluginkit", "-m",
            ])
        )
    }

    func testHomeOwnershipMatchesWholeComponents() {
        let homes: [ScannedHome] = [("al", "/Users/al"), ("alice", "/Users/alice")]
        XCTAssertEqual(homes.owner(ofPath: "/Users/alice/x"), .user("alice"))
        XCTAssertEqual(homes.owner(ofPath: "/Library/x"), .system)
    }

    // MARK: - Login hooks

    func testUnreadableRootDomainIsReportedEvenWhenTheSharedOneIsReadable() async throws {
        let fixture = try ScannerFixture()
        let rootDomain = try fixture.plist("root/loginwindow.plist", ["LoginHook": "/x.sh"])
        let shared = try fixture.plist("shared.plist", ["Other": 1])
        try fixture.makeUnreadable("root")

        let blind = try await LoginHookScanner(
            domains: [rootDomain, shared],
            privilegedRead: { _ in throw PrivilegeBrokerError.requiresApproval }
        ).scan()
        XCTAssertTrue(blind.items.isEmpty)
        XCTAssertEqual(blind.errors.map(\.isPermissionDenied), [true])
        XCTAssertEqual(blind.errors.map(\.lostCoverage), [true])
        XCTAssertEqual(blind.errors.map(\.path), [rootDomain])
        XCTAssertTrue(blind.errors[0].message.contains("helper"))

        let data = try PropertyListSerialization.data(
            fromPropertyList: ["LoginHook": "/x.sh"], format: .xml, options: 0
        )
        let routed = try await LoginHookScanner(
            domains: [rootDomain, shared], privilegedRead: { _ in data }
        ).scan()
        XCTAssertTrue(routed.errors.isEmpty)
        XCTAssertEqual(routed.items.map(\.executablePath), ["/x.sh"])

        // The helper reporting "no such file" is a clean answer.
        let absent = try await LoginHookScanner(
            domains: [rootDomain, shared], privilegedRead: { _ in nil }
        ).scan()
        XCTAssertTrue(absent.errors.isEmpty && absent.items.isEmpty)
    }

    // MARK: - Folder Actions

    private func archive(_ value: Any) throws -> Data {
        try NSKeyedArchiver.archivedData(withRootObject: value, requiringSecureCoding: false)
    }

    func testFolderActionArchiveIsDecoded() throws {
        let fixture = try ScannerFixture()
        let folder = try fixture.directory("Drop Box")
        let bookmark = try URL(fileURLWithPath: folder).bookmarkData()
        let data = try archive([[
            "bookmark": bookmark, "name": "Drop Box", "enabled": true,
            "scripts": [
                ["url": URL(fileURLWithPath: "/Users/a/evil.scpt"), "enabled": true],
                ["name": "other.scpt", "enabled": false],
            ],
        ] as [String: Any]])

        let bindings = try FolderActionScanner.parseBindings(data)
        XCTAssertEqual(bindings, [.init(
            folder: folder, scripts: ["/Users/a/evil.scpt", "other.scpt"], isEnabled: true
        )])
    }

    func testEmptyFolderActionArchiveIsClean() throws {
        XCTAssertEqual(try FolderActionScanner.parseBindings(archive([Any]())), [])
        XCTAssertEqual(try FolderActionScanner.parseBindings(nil), [])
    }

    func testUnrecognizedFolderActionDataIsAnError() {
        XCTAssertThrowsError(try FolderActionScanner.parseBindings(Data("junk".utf8)))
    }

    func testRecordThatNamesNothingIsStillReturned() throws {
        let bindings = try FolderActionScanner.parseBindings(archive([["mystery": 1]]))
        XCTAssertEqual(bindings, [.init(folder: nil, scripts: [], isEnabled: true)])
    }

    func testFolderActionScriptsAreEnabledOnlyWhenAttached() async throws {
        let fixture = try ScannerFixture()
        let scripts = "home/Library/Scripts/Folder Action Scripts"
        let used = try fixture.file("\(scripts)/used.scpt")
        try fixture.file("\(scripts)/unused.scpt")
        try fixture.file("system/stock.scpt")
        try fixture.file("system/stock.scpt~orig")
        try fixture.plist("home/Library/Preferences/com.apple.FolderActionsDispatcher.plist", [
            "folderActionsEnabled": true,
            "folderActions": archive([["path": "/Users/a/In", "scripts": [["path": used]]]]),
        ] as [String: Any])

        let outcome = try await FolderActionScanner(
            homes: [("a", fixture.path("home"))], systemScriptDirectory: fixture.path("system")
        ).scan()
        XCTAssertTrue(outcome.errors.isEmpty)
        let enabled = Dictionary(uniqueKeysWithValues: outcome.items.map { ($0.name, $0.isEnabled) })
        XCTAssertEqual(enabled, [
            "Folder Action: In": true, "used.scpt": true, "unused.scpt": false, "stock.scpt": false,
        ])
    }

    // MARK: - Per-user scanners

    func testReopenAtLoginCoversEveryHome() async throws {
        let fixture = try ScannerFixture()
        for user in ["a", "b"] {
            try fixture.plist(
                "\(user)/Library/Preferences/ByHost/com.apple.loginwindow.X.plist",
                ["TALAppsToRelaunchAtLogin": [["BundleID": "com.\(user)", "Path": "/x"]]]
            )
        }
        let outcome = try await ReopenAtLoginScanner(
            homes: [("a", fixture.path("a")), ("b", fixture.path("b"))]
        ).scan()
        XCTAssertEqual(outcome.items.map(\.owner), [.user("a"), .user("b")])
    }

    func testDylibInjectionCoversEveryHome() async throws {
        let fixture = try ScannerFixture()
        let environment = ["DYLD_INSERT_LIBRARIES": "/tmp/x.dylib"]
        try fixture.plist("a/.MacOSX/environment.plist", environment)
        try fixture.plist(
            "b/Library/LaunchAgents/.hidden.plist",
            ["Label": "h", "EnvironmentVariables": environment] as [String: Any]
        )
        let conf = try fixture.directory("launchd.conf")
        let outcome = try await DylibInjectionScanner(
            homes: [("a", fixture.path("a")), ("b", fixture.path("b"))],
            launchdConf: conf, systemLaunchdDirectories: []
        ).scan()
        XCTAssertEqual(outcome.items.map(\.owner), [.user("a"), .user("b")])
        XCTAssertEqual(outcome.items.map(\.riskLevel), [.critical, .critical])
        XCTAssertEqual(outcome.errors.map(\.path), [conf], "a non-regular file is reported")
    }

    // MARK: - launchd plists

    func testDotPrefixedPlistsAreIncluded() throws {
        let fixture = try ScannerFixture()
        try fixture.plist(".com.evil.plist", ["Label": "com.evil"])
        try fixture.file("._com.other.plist", "\u{0}\u{5}AppleDouble")
        let (items, errors) = DirectoryPlistScanner().scanPlists(
            in: [fixture.root], category: .launchAgents, owner: .system
        )
        XCTAssertEqual(items.map(\.label), ["com.evil"])
        XCTAssertTrue(items[0].riskReasons.contains { $0.contains("Dot-prefixed") })
        XCTAssertTrue(errors.isEmpty)
    }

    func testUnsearchableDirectoryIsAnErrorNotAnAbsence() throws {
        let fixture = try ScannerFixture()
        try fixture.directory("locked/LaunchAgents")
        try fixture.makeUnreadable("locked")
        let (items, errors) = DirectoryPlistScanner().scanPlists(
            in: [fixture.path("locked/LaunchAgents"), fixture.path("absent")],
            category: .launchAgents, owner: .system
        )
        XCTAssertTrue(items.isEmpty)
        XCTAssertEqual(errors.map(\.isPermissionDenied), [true])
    }

    // MARK: - periodic

    func testPeriodicScriptsAreInertWithoutTheTool() async throws {
        let fixture = try ScannerFixture()
        try fixture.file("etc/periodic/daily/500.old")
        try fixture.file("etc/weekly.local")
        try fixture.file("etc/periodic.conf")

        let inert = try await PeriodicScanner(root: fixture.root).scan()
        XCTAssertEqual(Set(inert.items.map(\.name)), ["500.old", "weekly.local", "periodic.conf"])
        XCTAssertTrue(inert.items.allSatisfy { !$0.isEnabled && !$0.riskMitigations.isEmpty })

        try fixture.file("usr/sbin/periodic")
        let live = try await PeriodicScanner(root: fixture.root).scan()
        XCTAssertTrue(live.items.allSatisfy(\.isEnabled))
    }

    // MARK: - Bundles

    func testFrameworkXPCServicesAreFoundOnce() throws {
        let fixture = try ScannerFixture()
        let services = try fixture.directory("F.framework/Versions/A/XPCServices")
        let framework = fixture.path("F.framework")
        try FileManager.default.createSymbolicLink(
            atPath: framework + "/Versions/Current", withDestinationPath: "A")
        try FileManager.default.createSymbolicLink(
            atPath: framework + "/XPCServices", withDestinationPath: "Versions/Current/XPCServices")
        let found = XPCServiceScanner.embeddedServiceDirectories(in: framework)
        XCTAssertEqual(found.map { ($0 as NSString).resolvingSymlinksInPath },
                       [(services as NSString).resolvingSymlinksInPath])
    }

    func testPrinterBundlesAtAnyDepthAreReportedOnce() async throws {
        let fixture = try ScannerFixture()
        for bundle in [
            "Top.plugin", "Other.bundle", "Canon/BJPrinter/Filters/Command.bundle",
            "Canon/BJPrinter/Filters/Raster/Raster.bundle", "Icons/Not.bundle",
            "Canon/A.app/Contents/PlugIns/Nested.bundle",
        ] {
            try fixture.directory(bundle)
        }
        let outcome = try await PrinterPluginScanner(vendorRoot: fixture.root).scan()
        let names = outcome.items
            .filter { ($0.configPath ?? "").hasPrefix(fixture.root) }.map(\.name)
        XCTAssertEqual(names.sorted(), ["A", "Command", "Other", "Raster", "Top"])
    }

    func testStagedKextMergesOnlyWithAnIdenticalVersion() {
        func kext(_ path: String, _ version: String) -> PersistenceItem {
            PersistenceItem(
                category: .kernelExtensions, name: "K", label: "com.k", configPath: path,
                rawMetadata: ["CFBundleVersion": .string(version)]
            )
        }
        let original = "/Library/Extensions/K.kext"
        let staged = "/Library/StagedExtensions" + original
        let merged = KextScanner.mergingStagedCopies([kext(original, "1"), kext(staged, "1")])
        XCTAssertEqual(merged.map(\.configPath), [original])
        XCTAssertEqual(merged[0].rawMetadata["StagedCopy"]?.stringValue, staged)

        let stale = KextScanner.mergingStagedCopies([kext(original, "2"), kext(staged, "1")])
        XCTAssertEqual(stale.map(\.configPath), [original, staged])
    }

    func testSystemExtensionBundleMatchesTheListedVersion() throws {
        let fixture = try ScannerFixture()
        for (container, short) in [("A", "1.0"), ("B", "2.0")] {
            try fixture.plist("\(container)/com.x.ext.systemextension/Contents/Info.plist", [
                "CFBundleShortVersionString": short, "CFBundleVersion": "7",
                "CFBundleExecutable": "ext",
            ])
        }
        func locate(_ version: String) -> String? {
            SystemExtensionScanner().parseSystemExtensionsList(
                "*\t*\tTEAM\tcom.x.ext (\(version))\tX\t[activated enabled]", root: fixture.root
            ).first?.configPath
        }
        XCTAssertEqual(locate("2.0/7"), fixture.path("B/com.x.ext.systemextension"))
        XCTAssertEqual(locate("1.0/7"), fixture.path("A/com.x.ext.systemextension"))
        XCTAssertNil(locate("3.0/7"))
    }

    // MARK: - Login items

    func testSlowAnswerIsNotReportedAsDenial() {
        let scanner = LoginItemScanner()
        let timeout = scanner.systemEventsError(ProcessRunnerError.timeout)
        XCTAssertFalse(timeout.isPermissionDenied)
        XCTAssertTrue(timeout.lostCoverage)
        XCTAssertTrue(timeout.message.contains("timed out waiting for permission"))
        XCTAssertTrue(scanner.systemEventsError(ProcessRunnerError.nonZeroExit(
            status: 1, stderr: "Not authorized to send Apple events to System Events. (-1743)"
        )).isPermissionDenied)
    }

    func testSystemEventsItemsBelongToTheAccountThatWasAsked() {
        let items = LoginItemScanner().parseSystemEventsOutput("App\t/x/App.app", user: "alice")
        XCTAssertEqual(items.map(\.owner), [.user("alice")])
        XCTAssertEqual(items.map(\.configPath), ["/x/App.app"])
    }

    // MARK: - Coverage flag

    func testMalformedJobIsNotLostCoverageButUnreadableOnesAre() throws {
        let fixture = try ScannerFixture()
        try fixture.file("bad.plist", "not a plist")
        XCTAssertEqual(mkfifo(fixture.path("fifo.plist"), 0o600), 0)
        try FileManager.default.createSymbolicLink(
            atPath: fixture.path("dangling.plist"), withDestinationPath: "/nonexistent/x"
        )
        let (_, errors) = DirectoryPlistScanner().scanPlists(
            in: [fixture.root], category: .launchAgents, owner: .system
        )
        let lost = Dictionary(uniqueKeysWithValues: errors.map {
            (($0.path! as NSString).lastPathComponent, $0.lostCoverage)
        })
        XCTAssertEqual(lost, ["bad.plist": false, "fifo.plist": true, "dangling.plist": false])
    }

    func testMalformedOnlySourceIsLostCoverage() async throws {
        let fixture = try ScannerFixture()
        let domain = try fixture.file("loginwindow.plist", "not a plist")
        let outcome = try await LoginHookScanner(
            domains: [domain], privilegedRead: { _ in nil }
        ).scan()
        XCTAssertEqual(outcome.errors.map(\.lostCoverage), [true])
        XCTAssertEqual(outcome.errors.map(\.isPermissionDenied), [false])
        XCTAssertThrowsError(try ProfileScanner().parseProfilesXML("<plist"))
    }

    /// Agents in /Library/LaunchAgents are disabled per user, not system-wide.
    func testGlobalAgentScanUsesPerUserOverrides() throws {
        let fixture = try ScannerFixture()
        try fixture.plist("db/disabled.plist", ["agent": false])
        try fixture.plist("db/disabled.501.plist", ["agent": true])
        let agents = try fixture.directory("agents")
        try fixture.plist("agents/agent.plist", ["Label": "agent", "ProgramArguments": ["/x"]])
        let scanner = DirectoryPlistScanner(overrides: LaunchdStateResolver(
            databaseDirectory: fixture.path("db"),
            accounts: { [.init(name: "alice", uid: 501)] }
        ))
        func isEnabled(_ category: PersistenceCategory) -> Bool? {
            scanner.scanPlists(in: [agents], category: category, owner: .system)
                .0.first?.isEnabled
        }
        XCTAssertEqual(isEnabled(.launchAgents), false)
        XCTAssertEqual(isEnabled(.launchDaemons), true)
    }
}
