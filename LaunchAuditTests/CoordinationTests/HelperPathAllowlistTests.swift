import Security
import XCTest
@testable import LaunchAudit

/// Tests for the privileged helper's only authorization boundary on file reads.
///
/// Two defects are pinned here:
///
/// 1. `NSString.standardizingPath` strips a leading `/private` when the result still
///    resolves, so `/private/var/at/jobs` became `/var/at/jobs` and matched none of
///    the allowlist entries — the read failed with "not in allowlist" and the
///    affected scanner silently reported nothing. The behaviour was also
///    *existence-dependent*, so the same logical path passed or failed depending on
///    whether the file happened to exist.
/// 2. `hasPrefix` with no component boundary let `/private/var/attacker` match the
///    `/private/var/at` entry.
final class HelperPathAllowlistTests: XCTestCase {

    func testAllowsEachDeclaredDirectory() {
        // Every entry must pass its own check. This is the assertion that would
        // have caught the `/private`-stripping bug immediately.
        for directory in HelperConstants.allowedPaths {
            XCTAssertTrue(
                HelperConstants.isPathAllowed(directory),
                "allowlist entry \(directory) does not satisfy its own check"
            )
        }
    }

    func testAllowsOnlyTheFilesScannersNeed() {
        XCTAssertTrue(HelperConstants.isPathAllowed("/private/var/at/tabs/root"))
        XCTAssertTrue(HelperConstants.isPathAllowed(
            "/private/var/root/Library/Preferences/com.apple.loginwindow.plist"
        ))
    }

    /// The list used to cover all of root's Preferences and several databases no
    /// caller asked for.
    func testRejectsNeighboursOfAllowedFiles() {
        for path in [
            "/private/var/root/Library/Preferences",
            "/private/var/root/Library/Preferences/com.apple.security.plist",
            "/private/var/root/.ssh/id_rsa",
            "/private/var/at",
            "/private/var/at/jobs",
            "/private/var/at/tabs/nested/file",
            "/private/var/db/ConfigurationProfiles/Settings",
            "/private/var/db/com.apple.backgroundtaskmanagement",
            "/private/var/db/com.apple.xpc.launchd/disabled.plist",
        ] {
            XCTAssertFalse(HelperConstants.isPathAllowed(path), path)
        }
    }

    func testAllowsEquivalentPathSpelling() {
        // `/var` is a symlink to `private/var`, so both spellings name the same
        // directory and both must be accepted.
        XCTAssertTrue(HelperConstants.isPathAllowed("/var/at/tabs/alice"))
        XCTAssertTrue(HelperConstants.isPathAllowed("/private/var/at/tabs/alice"))
    }

    func testRejectsSiblingDirectoryWithSharedPrefix() {
        // The component-boundary bug: these share a string prefix with
        // `/private/var/at` but are different directories.
        XCTAssertFalse(HelperConstants.isPathAllowed("/private/var/attacker/evil"))
        XCTAssertFalse(HelperConstants.isPathAllowed("/private/var/atlas"))
        XCTAssertFalse(HelperConstants.isPathAllowed("/var/attacker/payload"))
    }

    func testRejectsTraversalOutOfAllowedDirectory() {
        XCTAssertFalse(
            HelperConstants.isPathAllowed("/private/var/at/tabs/../../../../etc/master.passwd")
        )
        XCTAssertFalse(HelperConstants.isPathAllowed("/private/var/at/tabs/../jobs"))
    }

    func testRejectsUnrelatedSensitivePaths() {
        for path in ["/etc/master.passwd", "/etc/sudoers", "/Users", "/",
                     "/Library/Keychains/System.keychain"] {
            XCTAssertFalse(
                HelperConstants.isPathAllowed(path),
                "\(path) must not be readable through the helper"
            )
        }
    }

    func testRejectsEmptyAndRelativePaths() {
        XCTAssertFalse(HelperConstants.isPathAllowed(""))
        XCTAssertFalse(HelperConstants.isPathAllowed("var/at/tabs/root"))
        XCTAssertFalse(HelperConstants.isPathAllowed("../../etc/passwd"))
    }

    /// A symlink planted inside an allowed directory must not widen the boundary.
    /// Uses a temporary directory as the allowed one, so it needs no privileges.
    func testRejectsSymlinkEscapeFromAllowedDirectory() throws {
        let root = try makeTemporaryDirectory()
        let allowed = root + "/tabs"
        try FileManager.default.createDirectory(atPath: allowed, withIntermediateDirectories: true)
        try Data("secret".utf8).write(to: URL(fileURLWithPath: root + "/secret"))
        try Data("ok".utf8).write(to: URL(fileURLWithPath: allowed + "/alice"))
        try FileManager.default.createSymbolicLink(
            atPath: allowed + "/link", withDestinationPath: root + "/secret"
        )

        func isAllowed(_ path: String) -> Bool {
            HelperConstants.isPathAllowed(path, files: [], directories: [allowed])
        }
        XCTAssertTrue(isAllowed(allowed + "/alice"))
        XCTAssertFalse(isAllowed(allowed + "/link"),
                       "realpath must resolve the symlink and reject the escape")

        // And the read itself, which is what closes the gap between check and use.
        let validator: (String) -> Bool = {
            HelperConstants.isListed(HelperConstants.normalize($0), files: [], directories: [allowed])
        }
        XCTAssertEqual(
            try SafeRead.data(atPath: allowed + "/alice", whereRealPath: validator), Data("ok".utf8)
        )
        XCTAssertThrowsError(try SafeRead.data(atPath: allowed + "/link", whereRealPath: validator))
        XCTAssertThrowsError(try SafeRead.data(atPath: root + "/secret", whereRealPath: validator),
                             "a real file outside the list is refused on its actual location")
    }

    func testDirectoryListingRefusesASymlinkedDirectory() throws {
        let root = try makeTemporaryDirectory()
        try FileManager.default.createDirectory(
            atPath: root + "/real", withIntermediateDirectories: true
        )
        try Data().write(to: URL(fileURLWithPath: root + "/real/alice"))
        try Data().write(to: URL(fileURLWithPath: root + "/real/.hidden"))
        try FileManager.default.createSymbolicLink(
            atPath: root + "/link", withDestinationPath: root + "/real"
        )
        XCTAssertEqual(
            try SafeRead.directoryEntries(atPath: root + "/real") { $0 == root + "/real" }, ["alice"]
        )
        XCTAssertThrowsError(
            try SafeRead.directoryEntries(atPath: root + "/link") { _ in true }
        )
    }

    /// Canonical, because the checks compare real paths.
    private func makeTemporaryDirectory() throws -> String {
        let path = NSTemporaryDirectory() + "Allowlist-\(UUID().uuidString)"
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(atPath: path) }
        return PathUtilities.resolvedPath(path)
    }

    // MARK: - Peer requirements

    func testRequirementPinsTeamAndDeveloperID() throws {
        let text = try XCTUnwrap(HelperTrust.requirement(
            identifier: HelperConstants.appBundleID, teamID: "ABCDE12345", requiresDeveloperID: true
        ))
        XCTAssertTrue(text.contains("certificate leaf[field.1.2.840.113635.100.6.1.13]"))
        XCTAssertTrue(text.contains("certificate 1[field.1.2.840.113635.100.6.2.6]"))
        XCTAssertTrue(text.contains("certificate leaf[subject.OU] = \"ABCDE12345\""))

        // `setCodeSigningRequirement` raises for text that does not parse.
        var requirement: SecRequirement?
        XCTAssertEqual(
            SecRequirementCreateWithString(text as CFString, SecCSFlags(), &requirement), errSecSuccess
        )

        // Debug builds are signed for development: same team, no Developer ID.
        let debug = try XCTUnwrap(HelperTrust.requirement(
            identifier: HelperConstants.appBundleID, teamID: "ABCDE12345", requiresDeveloperID: false
        ))
        XCTAssertFalse(debug.contains("field."))
        XCTAssertTrue(debug.contains("subject.OU"))
    }

    func testRequirementRefusesUnexpectedValues() {
        for team in ["", "abc", "X\" or anchor apple", "ABCDE12345 "] {
            XCTAssertNil(HelperTrust.requirement(
                identifier: HelperConstants.appBundleID, teamID: team, requiresDeveloperID: true
            ))
        }
    }

    /// An account name becomes part of a path that root opens.
    func testCrontabReaderRefusesNamesThatAreNotAccounts() async {
        for name in ["", ".", "..", "../../etc/hosts", ".hidden", "a/b"] {
            do {
                _ = try await PrivilegedCommand.readCrontab(user: name)
                XCTFail("accepted \(name)")
            } catch {}
        }
        XCTAssertFalse(HelperConstants.isPathAllowed("/etc/hosts"))
    }
}
