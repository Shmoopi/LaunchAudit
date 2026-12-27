import XCTest
@testable import LaunchAudit

final class LaunchdStateResolverTests: XCTestCase {

    private var database: String!

    override func setUpWithError() throws {
        database = NSTemporaryDirectory() + "launchd-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: database, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(atPath: database)
    }

    private func write(_ overrides: [String: Bool], to name: String) throws {
        try PropertyListSerialization.data(fromPropertyList: overrides, format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: database + "/" + name))
    }

    private func makeResolver() -> LaunchdStateResolver {
        LaunchdStateResolver(databaseDirectory: database) {
            [.init(name: "alice", uid: 501), .init(name: "bob", uid: 502)]
        }
    }

    func testDomainFollowsWhereTheJobRuns() {
        XCTAssertEqual(LaunchdDomain(category: .launchDaemons, owner: .system), .system)
        XCTAssertEqual(LaunchdDomain(category: .launchAgents, owner: .system), .everyUser)
        XCTAssertEqual(LaunchdDomain(category: .launchAgents, owner: .user("a")), .user("a"))
    }

    /// Agents in /Library/LaunchAgents were looked up in the system file, where
    /// their overrides never are.
    func testGlobalAgentUsesPerUserOverrides() throws {
        try write([:], to: "disabled.plist")
        try write(["agent": true], to: "disabled.501.plist")
        try write(["agent": true], to: "disabled.502.plist")
        let resolver = makeResolver()

        XCTAssertFalse(resolver.isEnabled(
            label: "agent", plistDisabledKey: false, domain: .everyUser
        ).isEnabled)
        XCTAssertTrue(resolver.isEnabled(
            label: "agent", plistDisabledKey: false, domain: .system
        ).isEnabled)
    }

    func testGlobalAgentDisabledForOneUserStillRunsForTheOther() throws {
        try write([:], to: "disabled.plist")
        try write(["agent": true], to: "disabled.501.plist")
        let state = makeResolver().isEnabled(
            label: "agent", plistDisabledKey: false, domain: .everyUser
        )
        XCTAssertTrue(state.isEnabled)
        XCTAssertEqual(state.note, "Disabled for alice but still runs for bob")
    }

    func testUserDomainIgnoresTheSystemFile() throws {
        try write(["job": true], to: "disabled.plist")
        XCTAssertTrue(makeResolver().isEnabled(
            label: "job", plistDisabledKey: false, domain: .user("alice")
        ).isEnabled)
    }

    func testOverrideContradictingThePlistIsNoted() throws {
        try write(["job": false], to: "disabled.plist")
        let state = makeResolver().isEnabled(label: "job", plistDisabledKey: true, domain: .system)
        XCTAssertTrue(state.isEnabled)
        XCTAssertNotNil(state.note)
    }

    func testReloadSeesChanges() throws {
        try write([:], to: "disabled.plist")
        let resolver = makeResolver()
        XCTAssertTrue(resolver.isEnabled(
            label: "job", plistDisabledKey: false, domain: .system
        ).isEnabled)
        try write(["job": true], to: "disabled.plist")
        resolver.reload()
        XCTAssertFalse(resolver.isEnabled(
            label: "job", plistDisabledKey: false, domain: .system
        ).isEnabled)
    }

    func testAuthorityRequiresReadableFiles() throws {
        XCTAssertFalse(makeResolver().hasAuthoritativeState, "no system file at all")
        try write([:], to: "disabled.plist")
        XCTAssertTrue(makeResolver().hasAuthoritativeState,
                      "a user with no overrides has no file, which is an answer")
        try Data("not a plist".utf8)
            .write(to: URL(fileURLWithPath: database + "/disabled.501.plist"))
        XCTAssertFalse(makeResolver().hasAuthoritativeState)
    }
}
