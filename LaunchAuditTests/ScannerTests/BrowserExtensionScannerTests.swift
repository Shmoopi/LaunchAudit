import XCTest
@testable import LaunchAudit

final class BrowserExtensionScannerTests: XCTestCase {

    private func scan(_ fixture: ScannerFixture, users: [String] = ["alice"]) async throws
        -> ScanOutcome {
        let homes = users.map { (user: $0, home: fixture.path($0)) }
        var outcome = try await BrowserExtensionScanner(homes: homes).scan()
        // Machine-wide locations are read from the host; ignore them.
        outcome.items.removeAll { !($0.configPath ?? "").hasPrefix(fixture.root) }
        outcome.errors.removeAll { !($0.path ?? "").hasPrefix(fixture.root) }
        return outcome
    }

    private let chrome = "Library/Application Support/Google/Chrome"

    private func addChromeExtension(
        _ fixture: ScannerFixture, user: String, manifest: String, messages: String? = nil
    ) throws {
        let version = "\(user)/\(chrome)/Default/Extensions/abcdef/1.0_0"
        try fixture.file("\(version)/manifest.json", manifest)
        if let messages { try fixture.file("\(version)/_locales/en/messages.json", messages) }
    }

    func testAbsentBrowsersAreClean() async throws {
        let fixture = try ScannerFixture()
        try fixture.directory("alice")
        let outcome = try await scan(fixture)
        XCTAssertTrue(outcome.items.isEmpty)
        XCTAssertTrue(outcome.errors.isEmpty)
    }

    func testEveryHomeIsScannedWithItsOwnOwner() async throws {
        let fixture = try ScannerFixture()
        for user in ["alice", "bob"] {
            try addChromeExtension(fixture, user: user, manifest: #"{"name":"X","version":"1"}"#)
        }
        let outcome = try await scan(fixture, users: ["alice", "bob"])
        XCTAssertEqual(Set(outcome.items.map(\.owner)), [.user("alice"), .user("bob")])
    }

    func testLocalizedNameIsResolved() async throws {
        let fixture = try ScannerFixture()
        try addChromeExtension(
            fixture, user: "alice",
            manifest: #"{"name":"__MSG_appName__","version":"1","default_locale":"en"}"#,
            messages: #"{"appname":{"message":"Real Name"}}"#
        )
        let outcome = try await scan(fixture)
        XCTAssertEqual(outcome.items.map(\.name), ["Chrome: Real Name"])
    }

    func testMissingLocalizationFallsBackToTheKey() {
        XCTAssertEqual(
            BrowserExtensionScanner.resolveChromiumText("__MSG_app_name__", messages: [:]), "App Name"
        )
        XCTAssertEqual(BrowserExtensionScanner.resolveChromiumText("Plain", messages: [:]), "Plain")
    }

    func testUnreadableLocationsAreReportedAsDenied() async throws {
        let fixture = try ScannerFixture()
        let locations = [
            "alice/Library/Safari", "alice/\(chrome)",
            "alice/Library/Application Support/Firefox/Profiles",
        ]
        for location in locations {
            try fixture.directory(location)
            try fixture.makeUnreadable(location)
        }
        let outcome = try await scan(fixture)
        let denied = Set(outcome.errors.filter(\.isPermissionDenied).compactMap(\.path))
        XCTAssertTrue(denied.isSuperset(of: locations.map(fixture.path)), "\(denied)")
    }

    func testMalformedFilesAreReported() async throws {
        let fixture = try ScannerFixture()
        try addChromeExtension(fixture, user: "alice", manifest: "not json")
        try fixture.file(
            "alice/Library/Application Support/Firefox/Profiles/p.default/extensions.json", "{}"
        )
        let outcome = try await scan(fixture)
        XCTAssertEqual(outcome.items.count, 1, "the extension folder is still listed")
        XCTAssertEqual(outcome.errors.count, 2)
    }

    func testFIFOIsRefusedRatherThanHangingTheScan() async throws {
        let fixture = try ScannerFixture()
        let profile = try fixture.directory(
            "alice/Library/Application Support/Firefox/Profiles/p.default"
        )
        XCTAssertEqual(mkfifo(profile + "/extensions.json", 0o644), 0)
        let outcome = try await scan(fixture)
        XCTAssertEqual(outcome.errors.count, 1)
    }

    func testPrivacyDenialPointsAtFullDiskAccessNotSudo() {
        let foundation = NSError(
            domain: NSCocoaErrorDomain, code: NSFileReadNoPermissionError,
            userInfo: [NSUnderlyingErrorKey: NSError(domain: NSPOSIXErrorDomain, code: Int(EPERM))]
        )
        let direct = SafeRead.Failure.cannotOpen(path: "/x", errno: EPERM)
        for error in [foundation as Error, direct] {
            let result = ScanErrorFactory.make(error, category: .browserExtensions)
            XCTAssertTrue(result.isPermissionDenied)
            XCTAssertTrue(result.message.contains("Full Disk Access"))
            XCTAssertFalse(result.message.contains("sudo"))
        }
        let ordinary = ScanErrorFactory.make(errno: EACCES, category: .cronJobs, path: "/x")
        XCTAssertTrue(ordinary.isPermissionDenied)
        XCTAssertFalse(ordinary.message.contains("Full Disk Access"))
    }
}
